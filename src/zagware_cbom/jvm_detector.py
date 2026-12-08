"""CBOM detector for Java/Kotlin source and java.security files
(docs/specs/cbom.md §7 Phase 3).

Source files are tokenized with :mod:`zagware_cbom.clike` (scanned code is
never compiled, loaded or executed) and matched against the data-driven rules
in ``rules/jvm.json``: JCA factories (``Cipher.getInstance("AES/ECB/...")``
and friends), key sizes set later through ``initialize``/``init`` on the
same variable, enabled TLS protocol lists and BouncyCastle lightweight-API
classes. Class names resolve through the file's imports (explicit, wildcard,
Kotlin ``as`` aliases) or an in-place fully-qualified name, so an unrelated
``Calendar.getInstance()`` or a project class called ``Cipher`` is never a
match. ``java.security`` files are parsed as java.util.Properties and report
what the JDK still *permits*.

Scanned trees are attacker-authored: symlinks are never followed, only
regular files up to ``MAX_FILE_BYTES`` are read, files that cannot match are
never tokenized, and a detection carries no source text: ``evidence`` is the
matched API symbol or property name, and parameters/modes come from rule
tables or small integer literals.
"""
from __future__ import annotations

import bisect
import hashlib
import json
import re
from collections.abc import Callable
from pathlib import Path

from .clike import Token, closing, literal, next_index, partners, tokenize
from .clike_context import Context
from .common import ASSET_TYPES, FAMILIES, MAX_FILE_BYTES, PRIMITIVES, finalize, run_file, walk

DETECTOR = "zagware:jvm"

_RULES_PATH = Path(__file__).with_name("rules") / "jvm.json"

_FIELDS = ("asset_type", "primitive", "family", "parameter", "mode", "oid")
_CONTEXT_FAMILIES = frozenset(("MD5", "SHA-1"))
_RULE_ID = re.compile(r"ZCB-JV-\d{4}\Z")
_NON_ALNUM = re.compile(r"[^a-z0-9]")
# Literal ints accepted as parameters (key sizes); bigger ones are not sizes.
_MAX_INT_PARAM = 1_000_000
# Longer string literals are not algorithm names and are never normalised.
_MAX_STR_LITERAL = 64
_SOURCE_LANGS = {".java": "java", ".kt": "kotlin", ".kts": "kotlin"}

# kind -> (required table roles, optional table roles)
_KINDS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "call": (frozenset(), frozenset()),
    "cipher": (frozenset({"algorithm", "mode"}), frozenset()),
    "pbe": (frozenset({"prf", "cipher"}), frozenset()),
    "signature": (frozenset({"key", "digest"}), frozenset()),
    "signature_digest": (frozenset(), frozenset()),
    "protocols": (frozenset({"protocol"}), frozenset()),
    "system_property": (frozenset({"protocol"}), frozenset()),
    "bc": (frozenset({"classes"}), frozenset({"mode", "digest"})),
    "security_disabled": (frozenset({"algorithm"}), frozenset()),
    "security_legacy": (frozenset({"algorithm"}), frozenset()),
    "constructor_arg": (frozenset({"key", "digest", "mac", "cipher", "mode"}), frozenset()),
}
_SYMBOL_KINDS = frozenset({"call", "cipher", "signature", "system_property"})
_REFERENCED_KINDS = frozenset({"pbe", "signature_digest"})
# Kotlin: `fun X(`, `class X(` ... declare X rather than construct it.
_KOTLIN_DECL = frozenset({"fun", "class", "interface", "object", "typealias", "constructor"})
_SCOPE_FUNS = frozenset({"apply", "also", "run", "let"})
_COMPOUND_OPS = frozenset("+-*/%&|^")
# Longest `a + b + ...` concatenation (operands) resolved to a string.
_MAX_CONCAT = 8
# String literals shaped like a complete JCA Signature, Mac or Cipher name
# (also the halves of a concatenation): lets a file whose only crypto is a
# name handed to a constructor through the byte prefilter.
_NAME_LITERAL = rb'"(?:[\w-]*with[\w-]+|Hmac[\w-]*|RSASSA-PSS|AESWrap\w*|[\w-]+/[\w-]+/[\w-]+)"'


def _norm(text: str) -> str:
    return _NON_ALNUM.sub("", text.lower())


def _simple(fq: str) -> str:
    return fq.rpartition(".")[2]


def _signature_key(tables: list["_Table"], key: str) -> dict | None:
    """Key-algorithm entry of the part of a Signature name after 'with'
    ('RSAandMGF1' is RSASSA-PSS; other 'and...' suffixes are dropped)."""
    key, sep, rest = key.partition("and")
    if sep and rest.startswith("mgf1") and _norm(key) == "rsa":
        key = "rsassapss"
    return _lookup(tables, key)


def _symbol_class(symbol: str) -> str:
    """``pkg.Class`` of a rule symbol (``new pkg.Class`` or ``pkg.Class.method``)."""
    return symbol[4:] if symbol.startswith("new ") else symbol.rpartition(".")[0]


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------

class _Table:
    __slots__ = ("name", "entries", "strings")

    def __init__(self, name: str, spec: dict) -> None:
        self.name = name
        self.entries: dict[str, dict] = spec["entries"]
        self.strings: dict[str, str] = spec.get("strings", {})
        if not spec.get("note"):
            raise ValueError(f"table {name}: needs a note")
        for key in (*self.entries, *self.strings):
            if _norm(key) != key:
                raise ValueError(f"table {name}: key {key!r} is not normalised")
        for key, target in self.strings.items():
            if target not in self.entries:
                raise ValueError(f"table {name}: {key!r} -> unknown entry {target!r}")
        for key, entry in self.entries.items():
            if "family" in entry and entry["family"] not in FAMILIES:
                raise ValueError(f"table {name}: entry {key!r} family not in vocabulary")
            if "primitive" in entry and entry["primitive"] not in PRIMITIVES:
                raise ValueError(f"table {name}: entry {key!r} primitive not recognised")
            if "asset_type" in entry and entry["asset_type"] not in ASSET_TYPES:
                raise ValueError(f"table {name}: entry {key!r} asset_type not recognised")
            if entry.get("size", "bits") not in ("bits", "curve"):
                raise ValueError(f"table {name}: entry {key!r} size must be bits or curve")
            if "family" not in entry and "mode" not in entry:
                raise ValueError(f"table {name}: entry {key!r} sets neither family nor mode")
            for dis in entry.get("disabled_by", ()):
                if _norm(dis) != dis:
                    raise ValueError(f"table {name}: entry {key!r} disabled_by {dis!r} not normalised")

    def get(self, key: str) -> dict | None:
        return self.entries.get(self.strings.get(key, key))


def _lookup(tables: list[_Table], value: object) -> dict | None:
    """Entry for a literal through ``tables`` in order (ints by their decimal text)."""
    if type(value) is int:
        if not 0 < value <= _MAX_INT_PARAM:
            return None
        key = str(value)
    elif type(value) is str and len(value) <= _MAX_STR_LITERAL:
        key = _norm(value)
    else:
        return None
    for table in tables:
        entry = table.get(key)
        if entry is not None:
            return entry
    return None


class _Rule:
    __slots__ = ("id", "kind", "symbols", "base", "tables", "arg_pos", "arg_int", "arg_tables",
                 "init_methods", "init_curves", "pbe_rule", "digest_rule", "spec", "methods",
                 "properties", "property", "check", "disabled_property", "bare", "context")

    def __init__(self, spec: dict, tables: dict[str, _Table]) -> None:
        rid = spec.get("id", "")
        if not _RULE_ID.match(rid) or not spec.get("note"):
            raise ValueError(f"rule {rid!r}: needs a ZCB-JV-NNNN id and a note")
        self.id: str = rid
        self.kind: str = spec.get("kind", "")
        if self.kind not in _KINDS:
            raise ValueError(f"{rid}: unknown kind {self.kind!r}")
        self.symbols: list[str] = spec.get("symbols", [])
        if (self.kind in _SYMBOL_KINDS) != bool(self.symbols):
            raise ValueError(f"{rid}: symbols are required for (and only for) {sorted(_SYMBOL_KINDS)}")
        self.base = {f: spec.get(f, "") for f in _FIELDS}
        if self.base["asset_type"] not in ASSET_TYPES:
            raise ValueError(f"{rid}: bad asset_type")
        if self.base["family"] and self.base["family"] not in FAMILIES:
            raise ValueError(f"{rid}: family not in vocabulary")
        if self.base["primitive"] and self.base["primitive"] not in PRIMITIVES:
            raise ValueError(f"{rid}: primitive not recognised")

        def resolve(names: list[str]) -> list[_Table]:
            if not names or any(n not in tables for n in names):
                raise ValueError(f"{rid}: unknown table in {names!r}")
            return [tables[n] for n in names]

        roles = spec.get("tables", {})
        required, optional = _KINDS[self.kind]
        if not required <= set(roles) <= required | optional:
            raise ValueError(f"{rid}: kind {self.kind} needs table roles {sorted(required)}")
        self.tables: dict[str, list[_Table]] = {role: resolve(names) for role, names in roles.items()}

        arg = spec.get("arg")
        self.arg_pos: int | None = None
        self.arg_int = False
        self.arg_tables: list[_Table] = []
        if arg is not None:
            if self.kind != "call" or type(arg.get("pos")) is not int:
                raise ValueError(f"{rid}: 'arg' needs kind call and an int pos")
            self.arg_pos = arg["pos"]
            self.arg_int = bool(arg.get("int"))
            if self.arg_int == ("tables" in arg):
                raise ValueError(f"{rid}: 'arg' takes either int or tables")
            if not self.arg_int:
                self.arg_tables = resolve(arg["tables"])
        if self.kind == "call" and not self.base["family"] and not self.arg_tables:
            raise ValueError(f"{rid}: no family and nothing extracts one")

        init = spec.get("init")
        self.init_methods: frozenset[str] = frozenset(init["methods"]) if init else frozenset()
        self.init_curves: list[_Table] = resolve(init["curves"]) if init else []
        if init and (self.arg_pos is None or not self.init_methods):
            raise ValueError(f"{rid}: 'init' needs an algorithm argument and methods")
        self.spec = bool(spec.get("spec"))
        if self.spec and (self.kind != "call" or self.arg_pos is None
                          or not all(s.startswith("new ") for s in self.symbols)):
            raise ValueError(f"{rid}: a spec rule is a constructor with an argument")
        self.pbe_rule: str = spec.get("pbe_rule", "")
        self.digest_rule: str = spec.get("digest_rule", "")
        self.methods: list[str] = spec.get("methods", [])
        self.properties: list[str] = spec.get("properties", [])
        if (self.kind in ("protocols", "system_property")) != bool(self.properties):
            raise ValueError(f"{rid}: 'properties' is required for (and only for) protocol rules")
        self.property: str = spec.get("property", "")
        self.check: list[str] = spec.get("check", [])
        self.disabled_property: str = spec.get("disabled_property", "")
        if self.kind.startswith("security_") != bool(self.property):
            raise ValueError(f"{rid}: 'property' is required for (and only for) java.security rules")
        if self.kind.startswith("security_") and any(
                "disabled_by" not in e or "family" not in e for t in self.tables["algorithm"] for e in t.entries.values()):
            raise ValueError(f"{rid}: java.security table entries need a family and disabled_by")
        if self.kind == "security_disabled":
            entries = self.tables["algorithm"][0].entries
            if not self.check or any(c not in entries for c in self.check):
                raise ValueError(f"{rid}: 'check' names must be entries of its table")
        if (self.kind == "security_legacy") != bool(self.disabled_property):
            raise ValueError(f"{rid}: 'disabled_property' is required for (and only for) legacy rules")
        # constructor_arg: table role -> entry keys accepted as a whole bare name
        self.bare: dict[str, frozenset[str]] = {r: frozenset(n) for r, n in spec.get("bare", {}).items()}
        if self.bare and (self.kind != "constructor_arg" or any(
                r not in self.tables or any(n not in self.tables[r][0].entries for n in names)
                for r, names in self.bare.items())):
            raise ValueError(f"{rid}: 'bare' names must be table entries of a constructor_arg rule")
        # Digest calls whose MD5 / SHA-1 value the non-security heuristic follows
        # (docs/cbom/classification.md §Non-security hashing).
        self.context = spec.get("context", False)
        if type(self.context) is not bool or (self.context and (self.kind != "call"
                                                                or self.base["primitive"] != "hash")):
            raise ValueError(f"{rid}: 'context' is a bool for hash call rules")


class _Rules:
    def __init__(self) -> None:
        raw = _RULES_PATH.read_bytes()
        doc = json.loads(raw)
        if doc.get("schema") != 1 or not doc.get("about") or not doc.get("attribution"):
            raise ValueError("jvm.json: needs schema 1, about and attribution")
        tables = {name: _Table(name, spec) for name, spec in doc["tables"].items()}
        self.by_id: dict[str, _Rule] = {}
        self.symbols: dict[str, _Rule] = {}
        self.protocol_methods: dict[str, _Rule] = {}
        self.protocol_props: dict[str, _Rule] = {}
        self.bc_classes: dict[str, tuple[_Rule, dict]] = {}
        self.bc_modes: dict[str, dict] = {}
        self.security: list[_Rule] = []
        self.ctor_arg: _Rule | None = None
        words: set[str] = {"bouncycastle"}
        for spec in doc["rules"]:
            rule = _Rule(spec, tables)
            if rule.id in self.by_id:
                raise ValueError(f"duplicate rule id {rule.id}")
            self.by_id[rule.id] = rule
            for symbol in rule.symbols:
                if symbol in self.symbols:
                    raise ValueError(f"{symbol} matched by {self.symbols[symbol].id} and {rule.id}")
                self.symbols[symbol] = rule
                if rule.kind != "system_property":
                    words.add(_simple(_symbol_class(symbol)))
            if rule.kind == "protocols":
                for name, index in ((rule.methods, self.protocol_methods), (rule.properties, self.protocol_props)):
                    for n in name:
                        index[n] = rule
                        words.add(n)
            if rule.kind == "system_property":
                words.update(rule.properties)
            if rule.kind == "bc":
                for table in rule.tables["classes"]:
                    for key, entry in table.entries.items():
                        if key in self.bc_classes:
                            raise ValueError(f"BouncyCastle class {key} listed twice")
                        if "family" not in entry:
                            raise ValueError(f"{rule.id}: class {key} has no family")
                        self.bc_classes[key] = (rule, entry)
                for table in rule.tables.get("mode", ()):
                    self.bc_modes.update(table.entries)
            if rule.kind == "constructor_arg":
                if self.ctor_arg is not None:
                    raise ValueError(f"{rule.id}: only one constructor_arg rule")
                self.ctor_arg = rule
            if rule.kind.startswith("security_"):
                self.security.append(rule)
        for rule in self.by_id.values():
            for ref, kind in ((rule.pbe_rule, "pbe"), (rule.digest_rule, "signature_digest")):
                if ref and (ref not in self.by_id or self.by_id[ref].kind != kind):
                    raise ValueError(f"{rule.id}: {ref!r} is not a {kind} rule")
            if rule.kind in _REFERENCED_KINDS and not any(
                    rule.id in (r.pbe_rule, r.digest_rule) for r in self.by_id.values()):
                raise ValueError(f"{rule.id}: no rule reaches it")
            if rule.kind == "security_legacy" and not any(
                    r.property == rule.disabled_property for r in self.security):
                raise ValueError(f"{rule.id}: no rule reads {rule.disabled_property}")
        if self.bc_modes.keys() & self.bc_classes.keys():
            raise ValueError("a BouncyCastle class is both a mode and an algorithm")
        # Legacy rules dedupe against the disabled rule of the same file.
        self.security.sort(key=lambda r: r.kind == "security_legacy")
        self.classes = frozenset(_symbol_class(s) for s in self.symbols)
        self.init_methods = frozenset(m for r in self.by_id.values() for m in r.init_methods)
        self.version = hashlib.sha256(raw).hexdigest()[:12]
        self.prefilter = re.compile(
            rb"\b(?:" + b"|".join(re.escape(w.encode()) for w in sorted(words)) + rb")\b"
            + (b"|" + _NAME_LITERAL if self.ctor_arg is not None else b""))
        self.security_prefilter = re.compile(
            rb"(?:" + b"|".join(re.escape(r.property.encode()) for r in self.security) + rb")")


_RULES = _Rules()
RULES_VERSION = _RULES.version


# --------------------------------------------------------------------------
# Java/Kotlin source
# --------------------------------------------------------------------------

def _is(tok: Token | None, value: str) -> bool:
    return tok is not None and tok.kind == "punct" and tok.value == value


class _Generator:
    """A KeyPairGenerator/KeyGenerator detection bound to a variable, waiting
    for the init/initialize calls that set its size."""
    __slots__ = ("pos", "det", "entry", "rule", "sizes")

    def __init__(self, pos: int, det: dict, entry: dict, rule: _Rule) -> None:
        self.pos, self.det, self.entry, self.rule = pos, det, entry, rule
        self.sizes: list[str] = []


class _Source:
    def __init__(self, toks: list[Token], file_path: str, lang: str) -> None:
        self.t = toks
        self.n = len(toks)
        self.pair = partners(toks)
        self.nexts: dict[str, list[int]] = {}
        self.path = file_path
        self.kotlin = lang == "kotlin"
        self.lang = lang
        self.ctx: Context | None = None  # the non-security heuristic, built on first use
        self.out: list[dict] = []
        self.dropped: set[int] = set()
        self.consumed: set[int] = set()
        self.imports: dict[str, str] = {}
        self.wild: list[str] = []
        self.consts: dict[str, str | int] = {}
        self.generators: dict[str, list[_Generator]] = {}
        self.all_generators: list[_Generator] = []
        self.specs: dict[str, list[tuple[int, dict]]] = {}
        self.bc_mode_for: dict[int, dict] = {}

    def tok(self, k: int) -> Token | None:
        return self.t[k] if 0 <= k < self.n else None

    def match(self, k: int) -> int:
        """Index of the bracket closing the one at ``k``, or -1."""
        return closing(self.t, self.pair, k)

    def next_punct(self, value: str, k: int) -> int:
        """First index >= ``k`` of a ``value`` punct token (``n`` if none)."""
        found = self.nexts.get(value)
        if found is None:
            found = self.nexts[value] = next_index(self.t, value)
        return found[k]

    # ---- file-level facts ------------------------------------------------

    def header(self) -> None:
        """Imports and single-assignment constants: a literal, another
        constant or a `+` concatenation of those (``"HmacSHA" + BITS``)."""
        t = self.t
        assigned: dict[str, int] = {}
        literals: dict[str, str | int] = {}
        exprs: list[tuple[str, tuple[int, int]]] = []
        for k, tok in enumerate(t):
            if tok.kind == "ident" and tok.value == "import":
                self._import(k)
            elif tok.kind == "punct" and tok.value == "=":
                prev = self.tok(k - 1)
                if prev is not None and prev.kind == "punct" and prev.value in _COMPOUND_OPS:
                    target = self.tok(k - 2)
                    if target is not None and target.kind == "ident":
                        assigned[target.value] = assigned.get(target.value, 0) + 1
                    continue
                name = self._assigned_name(k)
                if name is None:
                    continue
                assigned[name] = assigned.get(name, 0) + 1
                end = self._operands(k + 1)
                if end is None:
                    continue
                after = self.tok(end)
                if after is None or _is(after, ";") or _is(after, "}") or (
                        after.line > t[end - 1].line and after.kind != "punct"):
                    lit = literal([t[k + 1]]) if end == k + 2 else None
                    if lit is not None:
                        literals[name] = lit
                    else:
                        exprs.append((name, (k + 1, end)))
        self.consts = {name: v for name, v in literals.items() if assigned.get(name) == 1}
        pending = [(name, rng) for name, rng in exprs if assigned.get(name) == 1]
        while pending:  # constants built from constants, in any declaration order
            left = []
            for name, rng in pending:
                v = self.value(rng)
                if v is None:
                    left.append((name, rng))
                else:
                    self.consts[name] = v
            if len(left) == len(pending):
                break
            pending = left

    def _operands(self, s: int) -> int | None:
        """End (exclusive) of an ``a + b + ...`` run of literals and plain
        identifiers starting at ``s``; None if ``s`` starts none."""
        t = self.t
        k = s
        while k < self.n and t[k].kind in ("string", "number", "ident") and k - s < 2 * _MAX_CONCAT:
            if not (k + 2 < self.n and _is(t[k + 1], "+") and t[k + 2].kind in ("string", "number", "ident")):
                return k + 1
            k += 2
        return None

    def _import(self, k: int) -> None:
        t = self.t
        j = k + 1
        if j < self.n and t[j].kind == "ident" and t[j].value == "static":
            return
        parts: list[str] = []
        while j < self.n and t[j].kind == "ident":
            parts.append(t[j].value)
            if j + 2 < self.n and _is(t[j + 1], ".") and t[j + 2].kind == "ident":
                j += 2
                continue
            break
        if not parts:
            return
        if j + 2 < self.n and _is(t[j + 1], ".") and _is(t[j + 2], "*"):
            self.wild.append(".".join(parts))
            return
        alias = parts[-1]
        if j + 2 < self.n and t[j + 1].kind == "ident" and t[j + 1].value == "as" and t[j + 2].kind == "ident":
            alias = t[j + 2].value
        self.imports[alias] = ".".join(parts)

    def _assigned_name(self, k: int) -> str | None:
        """Variable assigned by the `=` at ``k`` (``x =``, ``Type x =``,
        Kotlin ``x: Type =`` / ``x: Type? =``), None for `==` or anything else."""
        nxt, prev = self.tok(k + 1), self.tok(k - 1)
        if _is(nxt, "=") or prev is None:
            return None
        if prev.kind == "ident":
            colon, name = self.tok(k - 2), self.tok(k - 3)
            if _is(colon, ":") and name is not None and name.kind == "ident":
                return name.value
            return prev.value
        if _is(prev, "?"):
            typ, colon, name = self.tok(k - 2), self.tok(k - 3), self.tok(k - 4)
            if typ is not None and typ.kind == "ident" and _is(colon, ":") and name is not None \
                    and name.kind == "ident":
                return name.value
        return None

    # ---- resolution ------------------------------------------------------

    def _known(self, fq: str) -> bool:
        if fq in _RULES.classes:
            return True
        if not fq.startswith("org.bouncycastle."):
            return False
        key = _norm(_simple(fq))
        return key in _RULES.bc_classes or key in _RULES.bc_modes

    def resolve(self, parts: list[str]) -> str | None:
        head = parts[0]
        if head in self.imports:
            fq = ".".join((self.imports[head], *parts[1:]))
        elif len(parts) == 1:
            for pkg in self.wild:
                if self._known(pkg + "." + head):
                    return pkg + "." + head
            fq = "java.lang." + head
        else:
            fq = ".".join(parts)
        return fq if self._known(fq) else None

    def chain(self, i: int) -> tuple[list[str], int]:
        """Dotted identifier chain ending at ``i`` and its first index."""
        t = self.t
        parts = [t[i].value]
        j = i
        while j >= 2 and _is(t[j - 1], ".") and t[j - 2].kind == "ident":
            parts.append(t[j - 2].value)
            j -= 2
        parts.reverse()
        return parts, j

    def args(self, open_i: int) -> tuple[list[tuple[int, int]], int]:
        """Top-level argument ranges [start, end) inside the bracket at ``open_i``."""
        close = self.match(open_i)
        if close < 0:
            return [], -1
        t, pair = self.t, self.pair
        out: list[tuple[int, int]] = []
        start = k = open_i + 1
        while k < close:
            tok = t[k]
            if tok.kind == "punct":
                if tok.value in "([{":
                    k = pair[k] + 1  # every bracket inside a matched pair has a partner
                    continue
                if tok.value == ",":
                    out.append((start, k))
                    start = k + 1
            k += 1
        if start < close:
            out.append((start, close))
        return out, close

    def value(self, rng: tuple[int, int] | None) -> str | int | None:
        """A literal or single-assignment constant filling the whole range, or a
        `+` concatenation of those that starts with a string (Java semantics)."""
        if rng is not None and rng[1] - rng[0] > 1:
            return self._concat(rng)
        if rng is None or rng[1] - rng[0] != 1:
            return None
        tok = self.t[rng[0]]
        if tok.kind == "ident":
            return self.consts.get(tok.value)
        return literal([tok])

    def _concat(self, rng: tuple[int, int]) -> str | None:
        s, e = rng
        if (e - s) % 2 == 0 or e - s > 2 * _MAX_CONCAT - 1:
            return None
        parts: list[str | int] = []
        for k in range(s, e, 2):
            if k > s and not _is(self.t[k - 1], "+"):
                return None
            v = self.value((k, k + 1))
            if v is None:
                return None
            parts.append(v)
        if type(parts[0]) is not str:
            return None
        return "".join(str(p) for p in parts)

    def call_ident(self, rng: tuple[int, int]) -> int | None:
        """Index of the identifier whose call spans the whole range
        (``new X(...)``, ``X(...)``, ``X.newInstance(...)``)."""
        s, e = rng
        for k in range(s, e):
            tok = self.t[k]
            if tok.kind == "punct" and tok.value in "([{":
                if tok.value == "(" and k > s and self.t[k - 1].kind == "ident" and self.match(k) == e - 1:
                    return k - 1
                return None
        return None

    # ---- emitting --------------------------------------------------------

    def emit(self, rule: _Rule, line: int, evidence: str, *entries: dict | None, **over: str) -> dict | None:
        det = dict(rule.base)
        for entry in entries:
            if entry:
                for f in _FIELDS:
                    if f in entry:
                        det[f] = entry[f]
        det.update(over)
        if not det["family"]:
            return None
        det.update(file_path=self.path, line=line, rule_id=rule.id, evidence=evidence, detector=DETECTOR)
        self.out.append(det)
        return det

    # ---- matching --------------------------------------------------------

    def run(self) -> list[dict]:
        self.header()
        t = self.t
        for i in range(self.n - 1):
            tok = t[i]
            if tok.kind != "ident":
                continue
            nxt = t[i + 1]
            if nxt.kind != "punct":
                continue
            if nxt.value == "(":
                if i not in self.consumed:
                    self.call(i)
            elif nxt.value == "=" and tok.value in _RULES.protocol_props and not _is(self.tok(i + 2), "="):
                rule = _RULES.protocol_props[tok.value]
                rng = self._expr_range(i + 2)
                if rng is not None:
                    self.protocols(rule, tok.line, tok.value, rng)
        for gen in self.all_generators:
            sizes = list(dict.fromkeys(s for s in gen.sizes if s)) or gen.sizes[:1]
            if sizes:
                gen.det["parameter"] = sizes[0]
                for size in sizes[1:]:
                    self.out.append({**gen.det, "parameter": size})
        return [d for d in self.out if id(d) not in self.dropped]

    def _expr_range(self, s: int) -> tuple[int, int] | None:
        """Range of a Kotlin `arrayOf(...)` call or single literal starting at ``s``."""
        tok = self.tok(s)
        if tok is None:
            return None
        if tok.kind == "ident" and _is(self.tok(s + 1), "("):
            close = self.match(s + 1)
            return (s, close + 1) if close > 0 else None
        return (s, s + 1)

    def call(self, i: int) -> None:
        parts, j = self.chain(i)
        prev = self.tok(j - 1)
        is_new = prev is not None and prev.kind == "ident" and prev.value == "new"
        after_dot = _is(prev, ".")
        if is_new:
            fq = self.resolve(parts)
            if fq is None:
                self.name_args(i)
            else:
                self.ctor(i, j, fq)
            return
        if not after_dot and len(parts) == 1 and parts[0] in ("this", "super"):
            self.name_args(i)
            return
        if not after_dot and len(parts) >= 2:
            cls = self.resolve(parts[:-1])
            if cls is not None:
                self.static(i, j, cls, parts[-1])
                return
        if self.kotlin and not after_dot and not _is(prev, "@") and not (
                prev is not None and prev.kind == "ident" and prev.value in _KOTLIN_DECL):
            fq = self.resolve(parts)
            if fq is None and len(parts) == 1 and parts[0][:1].isupper():
                self.name_args(i)
                return
            if fq is not None:
                self.ctor(i, j, fq)
                return
        name = parts[-1]
        if name in _RULES.init_methods:
            self.init_call(i, j, parts)
        elif name in _RULES.protocol_methods:
            args, _ = self.args(i + 1)
            if args:
                self.protocols(_RULES.protocol_methods[name], self.t[i].line, name, args[0])

    def name_args(self, i: int) -> None:
        """Arguments of a project constructor (``new X(...)``, ``this(...)``,
        ``super(...)``, a capitalised Kotlin call) that are complete JCA names."""
        rule = _RULES.ctor_arg
        if rule is None:
            return
        args, _ = self.args(i + 1)
        line = self.t[i].line
        for rng in args:
            value = self.value(rng)
            if type(value) is str and len(value) <= _MAX_STR_LITERAL:
                self.jca_name(rule, value, line)

    def jca_name(self, rule: _Rule, value: str, line: int) -> None:
        """Report ``value`` only when it is a whole Cipher transformation
        (``ALG/MODE/...Padding``), Signature name (``<DIGEST>with<KEY>``) or
        Mac name (``Hmac<DIGEST>``) whose every part is in the tables, or a
        bare scheme name the rule lists (``RSASSA-PSS``)."""
        low = value.lower()
        evidence = "constructor argument"
        tables = rule.tables
        if "/" in low:
            parts = low.split("/")
            if len(parts) != 3 or not parts[2].endswith("padding"):
                return
            alg, mode = _lookup(tables["cipher"], parts[0]), _lookup(tables["mode"], parts[1])
            if alg is not None and mode is not None:
                self.emit(rule, line, evidence, alg, mode if alg.get("modes") else None)
            return
        digest, sep, key = low.partition("with")
        if sep:
            key_entry, digest_entry = _signature_key(tables["key"], key), _lookup(tables["digest"], digest)
            if key_entry is not None and digest_entry is not None:
                self.emit(rule, line, evidence, key_entry)
                self.emit(rule, line, evidence, digest_entry)
            return
        if low.startswith("hmac"):
            self.emit(rule, line, evidence, _lookup(tables["mac"], low))
            return
        norm = _norm(low)
        for role, names in rule.bare.items():
            table = tables[role][0]
            key = table.strings.get(norm, norm)
            if key in names:
                self.emit(rule, line, evidence, table.entries[key])
                return

    def ctor(self, i: int, j: int, fq: str) -> None:
        rule = _RULES.symbols.get("new " + fq)
        if rule is not None:
            self.dispatch(rule, i, j, "new " + _simple(fq))
        elif fq.startswith("org.bouncycastle."):
            self.bc(i, fq, None)

    def static(self, i: int, j: int, cls: str, method: str) -> None:
        rule = _RULES.symbols.get(cls + "." + method)
        if rule is not None:
            self.dispatch(rule, i, j, _simple(cls) + "." + method)
        elif cls.startswith("org.bouncycastle."):
            self.bc(i, cls, method)

    def dispatch(self, rule: _Rule, i: int, j: int, evidence: str) -> None:
        args, close = self.args(i + 1)
        line = self.t[i].line
        if rule.kind == "call":
            self.generic(rule, i, j, args, close, line, evidence)
        elif rule.kind == "cipher":
            self.cipher(rule, args, line, evidence)
        elif rule.kind == "signature":
            self.signature(rule, args, line, evidence)
        elif rule.kind == "system_property":
            self.system_property(rule, args, line)

    def generic(self, rule: _Rule, i: int, j: int, args: list[tuple[int, int]], close: int,
                line: int, evidence: str) -> None:
        entry: dict | None = None
        over: dict[str, str] = {}
        if rule.arg_pos is not None:
            value = self.value(args[rule.arg_pos]) if rule.arg_pos < len(args) else None
            if type(value) is str and rule.pbe_rule and value.lower().startswith("pbewith"):
                self.pbe(_RULES.by_id[rule.pbe_rule], value, line, evidence)
                return
            if rule.arg_int:
                if type(value) is int and 0 < value <= _MAX_INT_PARAM:
                    over["parameter"] = str(value)
            else:
                entry = _lookup(rule.arg_tables, value)
                if entry is None and not rule.base["family"]:
                    return
        det = self.emit(rule, line, evidence, entry, **over)
        if det is None:
            return
        if rule.context and det["family"] in _CONTEXT_FAMILIES:
            if self.ctx is None:
                self.ctx = Context(self.t, self.lang, self.pair, self.n)
            if self.ctx.non_security(i):
                det["context"] = "non-security"
        before = self.tok(j - 1)
        eq = j - 2 if before is not None and before.kind == "ident" and before.value == "new" else j - 1
        name = self._assigned_name(eq) if _is(self.tok(eq), "=") else None
        if rule.spec and name is not None:
            self.specs.setdefault(name, []).append((i, det))
        if rule.init_methods and entry is not None:
            gen = _Generator(i, det, entry, rule)
            self.all_generators.append(gen)
            if name is not None:
                self.generators.setdefault(name, []).append(gen)
            self._scope_block(gen, close)

    def _scope_block(self, gen: _Generator, close: int) -> None:
        """Kotlin `getInstance(...).apply { initialize(n) }` (also/run/let with `it.`)."""
        if close < 0 or not _is(self.tok(close + 1), "."):
            return
        fun = self.tok(close + 2)
        if fun is None or fun.kind != "ident" or fun.value not in _SCOPE_FUNS or not _is(self.tok(close + 3), "{"):
            return
        end = self.match(close + 3)
        for k in range(close + 4, end if end > 0 else close + 4):
            tok = self.t[k]
            if tok.kind != "ident" or tok.value not in gen.rule.init_methods or not _is(self.tok(k + 1), "("):
                continue
            prev = self.tok(k - 1)
            recv = self.tok(k - 2)
            if _is(prev, ".") and not (recv is not None and recv.kind == "ident" and recv.value in ("this", "it")):
                continue
            self.consumed.add(k)
            args, _ = self.args(k + 1)
            if args:
                size = self._size(gen, args[0])
                if size is not None:
                    gen.sizes.append(size)

    def init_call(self, i: int, j: int, parts: list[str]) -> None:
        if len(parts) >= 2:
            receiver = parts[-2]
        else:
            k = j - 1
            if not _is(self.tok(k), "."):
                return
            k -= 1
            while _is(self.tok(k), "?") or _is(self.tok(k), "!"):
                k -= 1
            tok = self.tok(k)
            if tok is None or tok.kind != "ident":
                return
            receiver = tok.value
        cands = self.generators.get(receiver, ())
        found = bisect.bisect_left(cands, i, key=lambda g: g.pos)  # appended in source order
        gen = cands[found - 1] if found else None
        if gen is None or parts[-1] not in gen.rule.init_methods:
            return
        args, _ = self.args(i + 1)
        if args:
            size = self._size(gen, args[0])
            if size is not None:
                gen.sizes.append(size)

    def _size(self, gen: _Generator, rng: tuple[int, int]) -> str | None:
        """Parameter an init argument gives the generator; None if it sets none."""
        kind = gen.entry.get("size")
        if kind is None:
            return None
        value = self.value(rng)
        if type(value) is int:
            if kind == "bits":
                return str(value) if 0 < value <= _MAX_INT_PARAM else ""
            curve = _lookup(gen.rule.init_curves, value)
            return curve["parameter"] if curve else ""
        k = self.call_ident(rng)
        if k is not None:
            param = self._spec_param(k)
            if param is not None:
                self.consumed.add(k)
                return param
        tok = self.t[rng[0]]
        if rng[1] - rng[0] == 1 and tok.kind == "ident":
            bound = None
            specs = self.specs.get(tok.value, ())
            found = bisect.bisect_left(specs, rng[0], key=lambda p: p[0])  # appended in source order
            if found:
                bound = specs[found - 1][1]
            if bound is not None:
                self.dropped.add(id(bound))
                return bound["parameter"]
        return ""

    def _spec_param(self, k: int) -> str | None:
        """Parameter of a parameter-spec constructor at ``k``, None if it is not one."""
        parts, j = self.chain(k)
        prev = self.tok(j - 1)
        if not (prev is not None and prev.kind == "ident" and prev.value == "new") and not (
                self.kotlin and not _is(prev, ".")):
            return None
        fq = self.resolve(parts)
        rule = _RULES.symbols.get("new " + fq) if fq else None
        if rule is None or not rule.spec:
            return None
        args, _ = self.args(k + 1)
        value = self.value(args[rule.arg_pos]) if rule.arg_pos < len(args) else None
        if rule.arg_int:
            return str(value) if type(value) is int and 0 < value <= _MAX_INT_PARAM else ""
        entry = _lookup(rule.arg_tables, value)
        return entry["parameter"] if entry else ""

    def cipher(self, rule: _Rule, args: list[tuple[int, int]], line: int, evidence: str) -> None:
        value = self.value(args[0]) if args else None
        if type(value) is not str or len(value) > _MAX_STR_LITERAL:
            return
        parts = value.split("/")
        if rule.pbe_rule and parts[0].lower().startswith("pbewith"):
            self.pbe(_RULES.by_id[rule.pbe_rule], parts[0], line, evidence)
            return
        entry = _lookup(rule.tables["algorithm"], parts[0])
        if entry is None:
            return
        mode_entry: dict | None = None
        if entry.get("modes") and len(parts) > 1:
            mode_entry = _lookup(rule.tables["mode"], parts[1]) or {"mode": ""}
        self.emit(rule, line, evidence, entry, mode_entry)

    def pbe(self, rule: _Rule, value: str, line: int, evidence: str) -> None:
        body = value.split("/")[0].lower()[len("pbewith"):]
        prf, sep, cipher = body.partition("and")
        if not sep:
            return
        self.emit(rule, line, evidence, _lookup(rule.tables["cipher"], cipher))
        self.emit(rule, line, evidence, _lookup(rule.tables["prf"], prf))

    def signature(self, rule: _Rule, args: list[tuple[int, int]], line: int, evidence: str) -> None:
        value = self.value(args[0]) if args else None
        if type(value) is not str or len(value) > _MAX_STR_LITERAL:
            return
        low = value.lower()
        digest, sep, key = low.partition("with")
        if not sep:
            digest, key = "", low
        self.emit(rule, line, evidence, _signature_key(rule.tables["key"], key))
        if digest:
            self.emit(_RULES.by_id[rule.digest_rule], line, evidence, _lookup(rule.tables["digest"], digest))

    def system_property(self, rule: _Rule, args: list[tuple[int, int]], line: int) -> None:
        if len(args) < 2:
            return
        key = self.value(args[0])
        if key not in rule.properties:
            return
        value = self.value(args[1])
        if type(value) is not str:
            return
        for item in value.split(","):
            self.emit(rule, line, key, _lookup(rule.tables["protocol"], item.strip()))

    def protocols(self, rule: _Rule, line: int, evidence: str, rng: tuple[int, int]) -> None:
        t = self.t
        s, e = rng
        elems: list[tuple[int, int]] = []
        head = t[s]
        if head.kind == "ident" and head.value == "new":
            k = self.next_punct("{", s)
            if k < e and self.match(k) == e - 1:
                elems, _ = self.args(k)
        elif head.kind == "ident" and head.value == "arrayOf":
            k = s + 1
            if _is(self.tok(k), "<"):
                k = min(self.next_punct(">", k), e) + 1
            if k < e and _is(t[k], "(") and self.match(k) == e - 1:
                elems, _ = self.args(k)
        else:
            elems = [rng]
        for elem in elems:
            value = self.value(elem)
            if type(value) is str:
                self.emit(rule, line, evidence, _lookup(rule.tables["protocol"], value))

    def bc(self, i: int, cls: str, method: str | None) -> None:
        name = _simple(cls)
        key = _norm(name)
        as_ctor = method is None or method == "newInstance"
        evidence = f"new {name}" if method is None else f"{name}.{method}"
        args, _ = self.args(i + 1)
        if key in _RULES.bc_modes:
            if as_ctor and args:
                k = self.call_ident(args[0])
                if k is not None:
                    self.bc_mode_for[k] = _RULES.bc_modes[key]
            return
        hit = _RULES.bc_classes.get(key)
        if hit is None:
            return
        rule, entry = hit
        static = entry.get("static")
        if (static is None) != as_ctor or (static is not None and method not in static):
            return
        over: dict[str, str] = {}
        if entry.get("size") and args:
            value = self.value(args[0])
            if type(value) is int and 0 < value <= _MAX_INT_PARAM:
                over["parameter"] = str(value)
        if entry.get("digest_arg") and args:
            over["parameter"] = ""
            k = self.call_ident(args[0])
            if k is not None:
                digest = self._bc_digest(k, rule)
                if digest is not None:
                    self.consumed.add(k)
                    over["parameter"] = digest.get("display", "")
        self.emit(rule, self.t[i].line, evidence, entry, self.bc_mode_for.get(i), **over)

    def _bc_digest(self, k: int, rule: _Rule) -> dict | None:
        parts, _ = self.chain(k)
        if parts[-1] == "newInstance" and len(parts) >= 2:
            parts = parts[:-1]
        fq = self.resolve(parts)
        if fq is None or not fq.startswith("org.bouncycastle."):
            return None
        return _lookup(rule.tables.get("digest", []), _simple(fq))


# --------------------------------------------------------------------------
# java.security
# --------------------------------------------------------------------------

_PROP_ESCAPES = {"t": "\t", "n": "\n", "r": "\r", "f": "\f"}


def _unescape(text: str) -> str:
    if "\\" not in text:
        return text
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c != "\\" or i + 1 == n:
            out.append(c)
            i += 1
            continue
        nxt = text[i + 1]
        hex4 = text[i + 2:i + 6]
        if nxt == "u" and len(hex4) == 4 and all(h in "0123456789abcdefABCDEF" for h in hex4):
            out.append(chr(int(hex4, 16)))
            i += 6
        else:
            out.append(_PROP_ESCAPES.get(nxt, nxt))
            i += 2
    return "".join(out)


def _continues(line: str) -> bool:
    return (len(line) - len(line.rstrip("\\"))) % 2 == 1


def _properties(text: str) -> dict[str, tuple[str, int]]:
    """java.util.Properties.load semantics: name -> (value, first line);
    the last definition of a name wins."""
    lines = text.splitlines()
    props: dict[str, tuple[str, int]] = {}
    i = 0
    while i < len(lines):
        start = i + 1
        logical = lines[i].lstrip(" \t\f")
        i += 1
        if not logical or logical[0] in "#!":
            continue
        while _continues(logical) and i < len(lines):
            logical = logical[:-1] + lines[i].lstrip(" \t\f")
            i += 1
        if _continues(logical):
            logical = logical[:-1]
        k, n = 0, len(logical)
        while k < n and logical[k] not in "=: \t\f":
            k += 2 if logical[k] == "\\" else 1
        key = logical[:min(k, n)]
        k = min(k, n)
        while k < n and logical[k] in " \t\f":
            k += 1
        if k < n and logical[k] in "=:":
            k += 1
        while k < n and logical[k] in " \t\f":
            k += 1
        props[_unescape(key)] = (_unescape(logical[k:]), start)
    return props


def _listed(value: str) -> set[str]:
    """Normalised algorithm names of a disabledAlgorithms list (constraints dropped)."""
    return {_norm(item.split()[0]) for item in value.split(",") if item.strip()}


def _security(text: str, file_path: str) -> list[dict]:
    props = _properties(text)
    out: list[dict] = []
    reported: dict[str, set[tuple[str, str]]] = {}
    for rule in _RULES.security:
        if rule.property not in props:
            continue
        value, line = props[rule.property]
        table = rule.tables["algorithm"]
        if rule.kind == "security_disabled":
            listed = _listed(value)
            names = rule.check
            seen = reported.setdefault(rule.property, set())
        else:
            if rule.disabled_property not in props:
                continue
            listed = _listed(props[rule.disabled_property][0])
            names = [item.split()[0] for item in value.split(",") if item.strip()]
            seen = reported.setdefault(rule.disabled_property, set())
        for name in names:
            entry = _lookup(table, name)
            if entry is None or listed & set(entry["disabled_by"]):
                continue
            key = (entry["family"], entry["parameter"])
            if rule.kind == "security_legacy" and key in seen:
                continue
            seen.add(key)
            det = dict(rule.base)
            det.update({f: entry[f] for f in _FIELDS if f in entry})
            det.update(file_path=file_path, line=line, rule_id=rule.id, evidence=rule.property,
                       detector=DETECTOR)
            out.append(det)
    return out


# --------------------------------------------------------------------------
# Entry points
# --------------------------------------------------------------------------

def detect_source(src: str, file_path: str, lang: str) -> list[dict]:
    """Detections for one file's text (unsorted). ``lang`` is ``java``,
    ``kotlin`` or ``security`` (a java.security properties file)."""
    if lang == "security":
        return _security(src, file_path)
    if lang not in ("java", "kotlin"):
        raise ValueError(f"unknown language {lang!r}")
    return _Source(tokenize(src, lang), file_path, lang).run()


def _kind(name: str) -> str | None:
    if name == "java.security" or name.endswith(".security"):
        return "security"
    return _SOURCE_LANGS.get(name[name.rfind("."):]) if "." in name else None


def scan(root: str, is_excluded: Callable[[str], bool], stats: dict | None = None) -> list[dict]:
    """Detections for every ``*.java``, ``*.kt``, ``*.kts`` and
    ``java.security`` / ``*.security`` file under ``root``, sorted by
    (file_path, line, rule_id, ...). ``is_excluded`` gets repo-relative POSIX
    paths of directories (no trailing slash; True prunes the subtree) and of
    files. ``.git`` is always skipped and symlinks are never followed.
    ``stats``, if given, receives counters: files_seen, files_parsed (files
    that passed the byte prefilter and were tokenized or parsed),
    files_skipped (not regular / too large / unreadable) and
    files_prefiltered (could not match, never tokenized)."""
    counts = {"files_seen": 0, "files_parsed": 0, "files_skipped": 0, "files_prefiltered": 0}
    found: list[dict] = []
    for rel, data in walk(root, is_excluded, lambda name: _kind(name) is not None, counts):
        lang = _kind(rel.rpartition("/")[2])
        prefilter = _RULES.security_prefilter if lang == "security" else _RULES.prefilter
        if not prefilter.search(data):
            counts["files_prefiltered"] += 1
            continue
        counts["files_parsed"] += 1
        found.extend(run_file(counts, rel, lambda: detect_source(data.decode("utf-8", errors="replace"), rel, lang)))
    if stats is not None:
        stats.update(counts)
    return finalize(found)

