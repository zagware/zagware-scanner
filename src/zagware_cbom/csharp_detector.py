"""CBOM detector for C# source (docs/specs/cbom.md §7 Phase 4).

Files are tokenized with :mod:`zagware_cbom.lex_csharp` (scanned code is never
compiled, loaded or executed) and matched against the data-driven rules in
``rules/csharp.json``: System.Security.Cryptography classes (hash, HMAC,
symmetric, AEAD, RSA/DSA/EC keys, PBKDF2/HKDF, CSPRNG, ML-KEM/ML-DSA/SLH-DSA),
cipher modes and key sizes set later on the same variable (``aes.Mode =
CipherMode.ECB``, ``aes.KeySize = 128``, ``EncryptEcb``), pinned TLS versions
(``SslProtocols``, ``SecurityProtocolType``), JWT algorithms
(``SecurityAlgorithms``, ``SigningCredentials``, ``ValidAlgorithms``) and
BouncyCastle .NET. Type names resolve through the file's ``using``
directives (plain, alias, ``static``), ``global using`` directives and
``<Using>`` items anywhere in the scanned tree, enclosing namespaces, or an
in-place fully-qualified name, so a project class called ``MD5`` is never a
match.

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

from .clike import Token, closing, literal, next_index, partners
from .clike_context import Context
from .common import (
    ASSET_TYPES, FAMILIES, MAX_FILE_BYTES, PRIMITIVES, UNREADABLE, finalize, not_inspected, read_regular, run_file,
    walk,
)
from .lex_csharp import tokenize

DETECTOR = "zagware:csharp"

_RULES_PATH = Path(__file__).with_name("rules") / "csharp.json"

_FIELDS = ("asset_type", "primitive", "family", "parameter", "mode", "oid")
_RULE_ID = re.compile(r"ZCB-CS-\d{4}\Z")
_NON_ALNUM = re.compile(r"[^a-z0-9]")
# Literal ints accepted as parameters (key sizes); bigger ones are not sizes.
_MAX_INT_PARAM = 1_000_000
# Longer string literals are not algorithm names and are never normalised.
_MAX_STR_LITERAL = 64
_GENERATED = (".designer.cs", ".g.cs", ".g.i.cs")
# Digests the non-security hashing heuristic applies to (docs/cbom/classification.md).
_CONTEXT_FAMILIES = frozenset({"MD5", "SHA-1"})
_PROJECT_FILES = ("Directory.Build.props",)

# kind -> (required table roles, optional table roles)
_KINDS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "class": (frozenset({"classes"}), frozenset()),
    "call": (frozenset(), frozenset()),
    "member": (frozenset({"members"}), frozenset()),
    "property": (frozenset({"values"}), frozenset()),
    "method": (frozenset({"values"}), frozenset()),
    "cipher": (frozenset({"algorithm", "mode"}), frozenset()),
    "signature": (frozenset({"key", "digest"}), frozenset()),
    "signature_digest": (frozenset(), frozenset()),
    "bc": (frozenset({"classes"}), frozenset({"mode", "digest"})),
    "keyop": (frozenset({"key"}), frozenset()),
}
_SYMBOL_KINDS = frozenset({"call", "cipher", "signature"})
_USES = frozenset({"entry", "parameter", "display"})
_COMPOUND_OPS = frozenset("+-*/%&|^?<>")
# Keywords after which a bare name is an expression, not a declaration.
_EXPR_KEYWORDS = frozenset({"return", "await", "yield", "throw", "in", "else", "case", "when", "and", "or", "not"})
_TYPE_DECL = frozenset({"class", "struct", "interface", "enum", "record"})
# Words before ``a b`` that make ``b`` something other than a declared name.
_NOT_A_TYPE = _EXPR_KEYWORDS | _TYPE_DECL | frozenset({
    "new", "is", "as", "out", "ref", "goto", "namespace", "using", "typeof", "sizeof", "nameof", "default"})
_GLOBAL_USING = re.compile(rb"^(?:\xef\xbb\xbf)?[ \t]*global[ \t]+using[ \t]+([^;\r\n]+);", re.M)
_MSBUILD_USING = re.compile(rb"<Using\s+([^>]*?)/?>")
_XML_ATTR = re.compile(rb'(\w+)\s*=\s*"([^"]*)"')
_DOTTED = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\Z")


def _norm(text: str) -> str:
    return _NON_ALNUM.sub("", text.lower())


def _simple(fq: str) -> str:
    return fq.rpartition(".")[2]


def _within(ns: str, namespaces: list[str]) -> bool:
    return any(ns == n or ns.startswith(n + ".") for n in namespaces)


def _type_like(name: str) -> bool:
    """Class names are matched case-insensitively against the tables (``Des``,
    ``DES``), but a C# type name starts upper-case; ``des`` and ``_des`` are
    locals and fields, which must not resolve to the ``DES`` class."""
    return name[:1].isupper()


def _symbol_class(symbol: str) -> str:
    """``Ns.Type`` of a rule symbol (``new Ns.Type`` or ``Ns.Type.Method``)."""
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


class _Arg:
    """How a rule reads one argument (see the rules file's ``about``)."""
    __slots__ = ("pos", "any", "int", "tables", "values_id", "values", "use", "default", "default_entry",
                 "default_max_args")

    def __init__(self, rid: str, spec: dict, resolve: Callable[[list[str]], list[_Table]]) -> None:
        self.pos: int | None = spec.get("pos")
        self.any = bool(spec.get("any"))
        if (self.pos is None) == (not self.any) or (self.pos is not None and type(self.pos) is not int):
            raise ValueError(f"{rid}: 'arg' needs exactly one of an int pos and any")
        self.int = bool(spec.get("int"))
        self.tables: list[_Table] = resolve(spec["tables"]) if "tables" in spec else []
        self.values_id: str = spec.get("values", "")
        self.values: _Rule | None = None
        self.use: str = spec.get("use", "")
        if self.use not in _USES:
            raise ValueError(f"{rid}: 'arg' use must be one of {sorted(_USES)}")
        if not (self.int or self.tables or self.values_id) or (self.int and self.use != "parameter"):
            raise ValueError(f"{rid}: 'arg' reads nothing (int needs use parameter)")
        self.default: str = spec.get("default", "")
        self.default_entry: dict | None = None
        self.default_max_args: int = spec.get("default_max_args", -1)
        if bool(self.default) != ("default_max_args" in spec):
            raise ValueError(f"{rid}: 'default' and 'default_max_args' go together")

    def link(self, rid: str, by_id: dict[str, _Rule]) -> None:
        if self.values_id:
            target = by_id.get(self.values_id)
            if target is None or target.kind != "member":
                raise ValueError(f"{rid}: values {self.values_id!r} is not a member rule")
            self.values = target
        if self.default:
            tables = self.tables + (self.values.tables["members"] if self.values else [])
            self.default_entry = next((t.get(self.default) for t in tables if t.get(self.default)), None)
            if self.default_entry is None:
                raise ValueError(f"{rid}: default {self.default!r} is not a key of its tables")


class _Track:
    """What later statements on a variable can set (mode, key size or curve)."""
    __slots__ = ("mode_property", "mode_type", "modes", "oneshot", "size_property", "init_methods")

    def __init__(self, rid: str, spec: dict, resolve: Callable[[list[str]], list[_Table]]) -> None:
        self.mode_property: str = spec.get("mode_property", "")
        self.mode_type: str = spec.get("mode_type", "")
        self.modes: list[_Table] = resolve(spec["modes"]) if "modes" in spec else []
        self.oneshot: list[_Table] = resolve(spec["oneshot"]) if "oneshot" in spec else []
        self.size_property: str = spec.get("size_property", "")
        self.init_methods: frozenset[str] = frozenset(spec.get("init_methods", ()))
        if bool(self.mode_property) != bool(self.mode_type) or bool(self.mode_property) != bool(self.modes):
            raise ValueError(f"{rid}: 'track' needs mode_property, mode_type and modes together")
        if not (self.mode_property or self.size_property or self.init_methods):
            raise ValueError(f"{rid}: 'track' tracks nothing")


class _Rule:
    __slots__ = ("id", "kind", "base", "tables", "symbols", "namespace", "ctor", "static", "arg", "track",
                 "types", "factories", "properties", "namespaces", "methods", "digest_rule", "operations",
                 "getters", "padding_rule", "context")

    def __init__(self, spec: dict, tables: dict[str, _Table]) -> None:
        rid = spec.get("id", "")
        if not _RULE_ID.match(rid) or not spec.get("note"):
            raise ValueError(f"rule {rid!r}: needs a ZCB-CS-NNNN id and a note")
        self.id: str = rid
        self.kind: str = spec.get("kind", "")
        if self.kind not in _KINDS:
            raise ValueError(f"{rid}: unknown kind {self.kind!r}")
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

        self.symbols: list[str] = spec.get("symbols", [])
        if (self.kind in _SYMBOL_KINDS) != bool(self.symbols):
            raise ValueError(f"{rid}: symbols are required for (and only for) {sorted(_SYMBOL_KINDS)}")
        self.namespace: str = spec.get("namespace", "")
        self.ctor = bool(spec.get("ctor"))
        self.static: frozenset[str] = frozenset(spec.get("static", ()))
        if (self.kind in ("class", "keyop")) != bool(self.namespace) or (
                self.kind == "class" and not (self.ctor or self.static)):
            raise ValueError(f"{rid}: a class rule needs a namespace and ctor or static methods")
        self.arg = _Arg(rid, spec["arg"], resolve) if "arg" in spec else None
        if self.arg and self.kind not in ("class", "call"):
            raise ValueError(f"{rid}: 'arg' needs kind class or call")
        self.track = _Track(rid, spec["track"], resolve) if "track" in spec else None
        if self.track and self.kind not in ("class", "call"):
            raise ValueError(f"{rid}: 'track' needs kind class or call")
        self.types: list[str] = spec.get("types", [])
        self.factories: list[str] = spec.get("factories", [])
        if (self.kind == "member") != bool(self.types):
            raise ValueError(f"{rid}: 'types' is required for (and only for) member rules")
        self.properties: list[str] = spec.get("properties", [])
        self.methods: dict[str, int] = spec.get("methods", {})
        self.namespaces: list[str] = spec.get("namespaces", [])
        if (self.kind == "property") != bool(self.properties) or (self.kind == "method") != bool(self.methods):
            raise ValueError(f"{rid}: 'properties'/'methods' belong to property/method rules")
        # property/method rules are gated on these namespaces; bc rules list
        # theirs so files importing them pass the prefilter.
        if self.kind in ("property", "method") and not self.namespaces:
            raise ValueError(f"{rid}: property and method rules need gating namespaces")
        if self.namespaces and self.kind not in ("property", "method", "bc"):
            raise ValueError(f"{rid}: 'namespaces' belong to property, method and bc rules")
        if any(type(p) is not int or p < 0 for p in self.methods.values()):
            raise ValueError(f"{rid}: method argument positions must be ints")
        self.digest_rule: str = spec.get("digest_rule", "")
        if (self.kind == "signature") != bool(self.digest_rule):
            raise ValueError(f"{rid}: 'digest_rule' is required for (and only for) signature rules")
        self.operations: frozenset[str] = frozenset(spec.get("operations", ()))
        self.getters: dict[str, str] = spec.get("getters", {})
        self.padding_rule: str = spec.get("padding_rule", "")
        self.context = spec.get("context", False)
        if type(self.context) is not bool or (self.context and (
                self.kind not in ("class", "call") or self.base["primitive"] != "hash")):
            raise ValueError(f"{rid}: 'context' is a bool for hash class/call rules")
        if (self.kind == "keyop") != bool(self.operations):
            raise ValueError(f"{rid}: 'operations' is required for (and only for) keyop rules")
        if (self.getters or self.padding_rule) and self.kind != "keyop":
            raise ValueError(f"{rid}: 'getters' and 'padding_rule' belong to keyop rules")
        if any(not _DOTTED.match(c) or not any(t.get(_norm(c)) for t in self.tables["key"])
               for c in self.getters.values()):
            raise ValueError(f"{rid}: a getter's key class is not in the key tables")
        if self.kind == "call" and not self.base["family"] and not (self.arg and self.arg.use == "entry"):
            raise ValueError(f"{rid}: no family and nothing extracts one")


class _Rules:
    def __init__(self) -> None:
        raw = _RULES_PATH.read_bytes()
        doc = json.loads(raw)
        if doc.get("schema") != 1 or not doc.get("about") or not doc.get("attribution"):
            raise ValueError("csharp.json: needs schema 1, about and attribution")
        tables = {name: _Table(name, spec) for name, spec in doc["tables"].items()}
        self.by_id: dict[str, _Rule] = {}
        self.symbols: dict[str, _Rule] = {}
        self.classes: dict[tuple[str, str], tuple[_Rule, dict]] = {}
        self.member_types: dict[str, tuple[_Rule, str]] = {}
        self.factories: dict[str, _Rule] = {}
        self.properties: dict[str, _Rule] = {}
        self.methods: dict[str, tuple[_Rule, int]] = {}
        self.bc_classes: dict[str, tuple[_Rule, dict]] = {}
        self.bc_modes: dict[str, dict] = {}
        self.bc_mode_namespaces: list[str] = []
        self.keyops: dict[str, _Rule] = {}
        self.keyop_rule: _Rule | None = None
        self.types: set[str] = set()        # every exact type a rule names
        self.outer: set[str] = set()        # enclosing types of nested types
        self.namespaces: set[str] = {"Org.BouncyCastle"}
        words: set[str] = {"Org.BouncyCastle"}

        def add_type(fq: str) -> str:
            outer, _, inner = fq.partition("+")
            if inner:
                self.outer.add(outer)
            fq = fq.replace("+", ".")
            self.types.add(fq)
            self.namespaces.add(outer.rpartition(".")[0])
            return fq

        for spec in doc["rules"]:
            rule = _Rule(spec, tables)
            if rule.id in self.by_id:
                raise ValueError(f"duplicate rule id {rule.id}")
            self.by_id[rule.id] = rule
            for symbol in rule.symbols:
                if symbol in self.symbols:
                    raise ValueError(f"{symbol} matched by {self.symbols[symbol].id} and {rule.id}")
                self.symbols[symbol] = rule
                words.add(add_type(_symbol_class(symbol)).rpartition(".")[0])
            for op in rule.operations:
                if op in self.keyops:
                    raise ValueError(f"{rule.id}: operation {op} listed twice")
                self.keyops[op] = rule
            if rule.kind == "keyop":
                if self.keyop_rule is not None:
                    raise ValueError(f"{rule.id}: only one keyop rule")
                self.keyop_rule = rule
                words.add(rule.namespace)
            if rule.kind == "class":
                self.namespaces.add(rule.namespace)
                words.add(rule.namespace)
                for table in rule.tables["classes"]:
                    for key in (*table.entries, *table.strings):
                        if (rule.namespace, key) in self.classes:
                            raise ValueError(f"{rule.id}: class {key} listed twice in {rule.namespace}")
                        self.classes[(rule.namespace, key)] = (rule, table.get(key))
            if rule.track and rule.track.mode_type:
                add_type(rule.track.mode_type)
            for t in rule.types:
                outer = t.partition("+")[0]
                fq = add_type(t)
                if fq in self.member_types:
                    raise ValueError(f"{rule.id}: type {t} listed twice")
                display = fq[len(outer.rpartition(".")[0]) + 1:]
                self.member_types[fq] = (rule, display)
                words.add(_simple(outer))
            for symbol in rule.factories:
                if symbol in self.factories or symbol in self.symbols:
                    raise ValueError(f"{rule.id}: factory {symbol} listed twice")
                self.factories[symbol] = rule
                add_type(_symbol_class(symbol))
            for prop in rule.properties:
                self.properties[prop] = rule
            for name, pos in rule.methods.items():
                self.methods[name] = (rule, pos)
            for ns in rule.namespaces:
                self.namespaces.add(ns)
                words.add(ns)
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
                    self.bc_mode_namespaces.extend(rule.namespaces)
        for rule in self.by_id.values():
            for sub in (rule.arg,):
                if sub is not None:
                    sub.link(rule.id, self.by_id)
            if rule.digest_rule and (rule.digest_rule not in self.by_id
                                     or self.by_id[rule.digest_rule].kind != "signature_digest"):
                raise ValueError(f"{rule.id}: {rule.digest_rule!r} is not a signature_digest rule")
            if rule.padding_rule and (rule.padding_rule not in self.by_id
                                      or self.by_id[rule.padding_rule].kind != "member"):
                raise ValueError(f"{rule.id}: padding_rule {rule.padding_rule!r} is not a member rule")
            if rule.kind == "signature_digest" and not any(r.digest_rule == rule.id for r in self.by_id.values()):
                raise ValueError(f"{rule.id}: no rule reaches it")
        if self.bc_modes.keys() & self.bc_classes.keys():
            raise ValueError("a BouncyCastle class is both a mode and an algorithm")
        # One-shot and init methods of every tracking rule (instance calls checked per variable).
        self.oneshot: list[_Table] = [t for r in self.by_id.values() if r.track for t in r.track.oneshot]
        self.init_methods = frozenset(m for r in self.by_id.values() if r.track for m in r.track.init_methods)
        self.track_props = frozenset(p for r in self.by_id.values() if r.track
                                     for p in (r.track.mode_property, r.track.size_property) if p)
        # A file can only match if it names one of these (or a global using
        # elsewhere in the tree imports a crypto namespace for it).
        self.version = hashlib.sha256(raw).hexdigest()[:12]
        self.prefilter = re.compile(b"|".join(re.escape(w.encode()) for w in sorted(words)))

    def known(self, fq: str) -> bool:
        if fq in self.types or fq in self.outer:
            return True
        ns, _, simple = fq.rpartition(".")
        if not _type_like(simple):
            return False
        if (ns, _norm(simple)) in self.classes:
            return True
        if fq.startswith("Org.BouncyCastle."):
            # A BouncyCastle class only counts in its own namespace (or below,
            # for Pqc.Crypto.*), so `using Org.BouncyCastle;` alone binds nothing.
            key = _norm(simple)
            hit = self.bc_classes.get(key)
            if hit is not None:
                return _within(ns, hit[0].namespaces)
            return key in self.bc_modes and _within(ns, self.bc_mode_namespaces)
        return False

    def class_hit(self, fq: str) -> tuple[_Rule, dict] | None:
        ns, _, simple = fq.rpartition(".")
        return self.classes.get((ns, _norm(simple))) if _type_like(simple) else None

    def relevant_namespace(self, ns: str) -> bool:
        return ns in self.namespaces or ns.startswith("Org.BouncyCastle.")


_RULES = _Rules()
RULES_VERSION = _RULES.version


# --------------------------------------------------------------------------
# Using directives
# --------------------------------------------------------------------------

class Usings:
    """Namespaces, aliases and static-imported types in scope."""
    __slots__ = ("namespaces", "aliases", "statics")

    def __init__(self) -> None:
        self.namespaces: list[str] = []
        self.aliases: dict[str, str] = {}
        self.statics: list[str] = []

    def add(self, kind: str, target: str, alias: str = "") -> None:
        target = target.removeprefix("global::")
        if not _DOTTED.match(target):
            return
        if kind == "alias":
            self.aliases.setdefault(alias, target)
        elif kind == "static":
            if target not in self.statics:
                self.statics.append(target)
        elif target not in self.namespaces:
            self.namespaces.append(target)

    def merge(self, other: Usings) -> None:
        for ns in other.namespaces:
            self.add("namespace", ns)
        for st in other.statics:
            self.add("static", st)
        for alias, target in other.aliases.items():
            self.add("alias", target, alias)

    def relevant(self) -> bool:
        """Could these usings make a crypto type resolvable without its namespace in the file?"""
        return (any(_RULES.relevant_namespace(ns) for ns in self.namespaces)
                or any(_RULES.known(t) or _RULES.relevant_namespace(t) for t in self.statics)
                or any(_RULES.known(t) or _RULES.relevant_namespace(t) or _RULES.relevant_namespace(t.rpartition(".")[0])
                       for t in self.aliases.values()))

    def parse_global(self, data: bytes) -> None:
        """``global using`` directives of a C# file (text after the keywords)."""
        for m in _GLOBAL_USING.finditer(data):
            text = m.group(1).decode("utf-8", errors="replace").strip()
            if text.startswith("static "):
                self.add("static", text[7:].strip())
            elif "=" in text:
                alias, _, target = text.partition("=")
                if _DOTTED.match(alias.strip()):
                    self.add("alias", target.strip(), alias.strip())
            else:
                self.add("namespace", text)

    def parse_msbuild(self, data: bytes) -> bool:
        """``<Using Include="..." [Alias="..."] [Static="true"] />`` items; True if any."""
        found = False
        for m in _MSBUILD_USING.finditer(data):
            attrs = {k.decode().lower(): v.decode("utf-8", errors="replace").strip()
                     for k, v in _XML_ATTR.findall(m.group(1))}
            target = attrs.get("include", "")
            if not target:
                continue
            found = True
            if attrs.get("static", "").lower() == "true":
                self.add("static", target)
            elif attrs.get("alias"):
                if _DOTTED.match(attrs["alias"]):
                    self.add("alias", target, attrs["alias"])
            else:
                self.add("namespace", target)
        return found


# --------------------------------------------------------------------------
# Source matching
# --------------------------------------------------------------------------

def _is(tok: Token | None, value: str) -> bool:
    return tok is not None and tok.kind == "punct" and tok.value == value


def _ident(tok: Token | None, value: str | None = None) -> bool:
    return tok is not None and tok.kind == "ident" and (value is None or tok.value == value)


class _Prod:
    """A value referenced in the code (a HashAlgorithmName, a curve, a TLS
    version ...), reported by its member rule unless a call consumes it."""
    __slots__ = ("start", "end", "rule", "entry", "line", "evidence", "consumed", "skip")

    def __init__(self, start: int, end: int, rule: _Rule, entry: dict, line: int, evidence: str, skip: bool) -> None:
        self.start, self.end, self.rule, self.entry = start, end, rule, entry
        self.line, self.evidence, self.skip = line, evidence, skip
        self.consumed = False


class _Tracked:
    """A detection bound to a variable, waiting for the statements that set
    its mode or key size."""
    __slots__ = ("pos", "det", "entry", "rule", "sizes", "modes")

    def __init__(self, pos: int, det: dict, entry: dict, rule: _Rule) -> None:
        self.pos, self.det, self.entry, self.rule = pos, det, entry, rule
        self.sizes: list[str] = []
        self.modes: list[str] = []


class _Source:
    def __init__(self, src: str, toks: list[Token], file_path: str, global_usings: Usings | None) -> None:
        self.src = src
        self.t = toks
        self.n = len(toks)
        self.pair = partners(toks)
        self.nexts: dict[str, list[int]] = {}
        self.expr_ends: list[int] | None = None
        self.imported: dict[tuple[str, ...], bool] = {}
        self.path = file_path
        self.out: list[dict] = []
        self.usings = Usings()
        if global_usings is not None:
            self.usings.merge(global_usings)
        self.enclosing: list[str] = []
        self.declared_types: set[str] = set()
        self.consts: dict[str, str | int] = {}
        self.prods: dict[int, _Prod] = {}
        self.bindings: dict[str, list[tuple[int, _Prod]]] = {}
        self.tracked: dict[str, list[_Tracked]] = {}
        self.all_tracked: list[_Tracked] = []
        self.declared_vars: dict[str, tuple[_Rule, dict, str]] = {}
        self.lazy: dict[str, _Tracked] = {}
        self.consumed: set[int] = set()
        self.bc_mode_for: dict[int, dict] = {}
        self.declared_names: set[str] = set()
        self.typed: dict[str, str | None] = {}
        self.key_bases: list[tuple[int, int, str]] = []
        self.ctx: Context | None = None

    def context(self) -> Context:
        """The file's non-security hashing heuristic, built on first use."""
        if self.ctx is None:
            self.ctx = Context(self.t, "csharp", self.pair, self.n)
        return self.ctx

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
        """Using directives, namespaces, declared types and single-assignment literal constants."""
        t = self.t
        assigned: dict[str, int] = {}
        literals: dict[str, str | int] = {}
        for k, tok in enumerate(t):
            if tok.kind == "ident":
                if tok.value == "using" and self._directive_position(k):
                    self._using(k)
                elif tok.value == "namespace":
                    parts, _ = self.forward(k + 1)
                    for m in range(len(parts), 0, -1):
                        ns = ".".join(parts[:m])
                        if ns not in self.enclosing:
                            self.enclosing.append(ns)
                elif tok.value in _TYPE_DECL and _ident(self.tok(k + 1)):
                    self.declared_types.add(t[k + 1].value)
                continue
            if tok.kind != "punct" or tok.value != "=":
                continue
            prev = self.tok(k - 1)
            if prev is not None and prev.kind == "punct" and prev.value in _COMPOUND_OPS:
                target = self.tok(k - 2)
                if _ident(target) and not _is(self.tok(k + 1), "="):
                    assigned[target.value] = assigned.get(target.value, 0) + 1
                continue
            name = self.assigned_name(k)
            if name is None:
                continue
            assigned[name] = assigned.get(name, 0) + 1
            value, after = self.tok(k + 1), self.tok(k + 2)
            if value is not None and value.kind in ("string", "number") and (_is(after, ";") or _is(after, ",")):
                lit = literal([value])
                if lit is not None:
                    literals[name] = lit
        self.consts = {name: v for name, v in literals.items() if assigned.get(name) == 1}

    def _directive_position(self, k: int) -> bool:
        prev = self.tok(k - 1)
        if _ident(prev, "global"):
            prev = self.tok(k - 2)
        return prev is None or (prev.kind == "punct" and prev.value in ";{}]")

    def _using(self, k: int) -> None:
        j = k + 1
        kind = "namespace"
        alias = ""
        if _ident(self.tok(j), "static"):
            kind, j = "static", j + 1
        elif _ident(self.tok(j)) and _is(self.tok(j + 1), "="):
            kind, alias, j = "alias", self.t[j].value, j + 2
        if _ident(self.tok(j), "global") and _is(self.tok(j + 1), ":") and _is(self.tok(j + 2), ":"):
            j += 3
        parts, end = self.forward(j)
        if parts and _is(self.tok(end + 1), ";"):
            self.usings.add(kind, ".".join(parts), alias)

    def forward(self, j: int) -> tuple[list[str], int]:
        """Dotted identifier chain starting at ``j`` and the index of its last identifier."""
        parts: list[str] = []
        while _ident(self.tok(j)):
            parts.append(self.t[j].value)
            if _is(self.tok(j + 1), ".") and _ident(self.tok(j + 2)):
                j += 2
                continue
            break
        return parts, j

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

    def global_prefix(self, j: int) -> tuple[bool, int]:
        """(written with ``global::``, index where the expression starts) for a chain starting at ``j``."""
        if _is(self.tok(j - 1), ":") and _is(self.tok(j - 2), ":") and _ident(self.tok(j - 3), "global"):
            return True, j - 3
        return False, j

    def assigned_name(self, k: int) -> str | None:
        """Variable assigned by the `=` at ``k`` (``x =``, ``Type x =``, ``this.x =``);
        None for ``==``, ``=>`` or anything else."""
        nxt, prev = self.tok(k + 1), self.tok(k - 1)
        if _is(nxt, "=") or _is(nxt, ">") or not _ident(prev):
            return None
        return prev.value

    # ---- resolution ------------------------------------------------------

    def resolve(self, parts: list[str], fq_only: bool = False) -> str | None:
        joined = ".".join(parts)
        if fq_only:
            return joined if _RULES.known(joined) else None
        head = parts[0]
        aliases = self.usings.aliases
        if head in aliases:
            fq = ".".join((aliases[head], *parts[1:]))
            return fq if _RULES.known(fq) else None
        if head in self.declared_types:
            return None
        for ns in self.enclosing:
            if _RULES.known(ns + "." + joined):
                return ns + "." + joined
        for ns in self.usings.namespaces:
            if _RULES.known(ns + "." + head) and _RULES.known(ns + "." + joined):
                return ns + "." + joined
        return joined if _RULES.known(joined) else None

    def imports(self, namespaces: list[str]) -> bool:
        key = tuple(namespaces)
        hit = self.imported.get(key)
        if hit is None:
            u = self.usings
            hit = self.imported[key] = any(
                ns in u.namespaces or any(e == ns or e.startswith(ns + ".") for e in self.enclosing)
                or any(a.startswith(ns + ".") for a in u.aliases.values())
                or (ns + ".") in self.src for ns in namespaces)
        return hit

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

    def expr(self, s: int) -> tuple[int, int]:
        """Range of the expression starting at ``s`` up to a top-level ; , ) ] or }
        (the end of the file past an unclosed bracket)."""
        ends = self.expr_ends
        if ends is None:
            t, pair, n = self.t, self.pair, self.n
            ends = [n] * (n + 1)
            for k in range(n - 1, -1, -1):
                tok = t[k]
                if tok.kind != "punct":
                    ends[k] = ends[k + 1]
                elif tok.value in "([{":
                    ends[k] = ends[pair[k] + 1] if pair[k] > k else n
                elif tok.value in ")]};,":
                    ends[k] = k
                else:
                    ends[k] = ends[k + 1]
            self.expr_ends = ends
        return s, ends[min(s, self.n)]

    def value(self, rng: tuple[int, int] | None) -> str | int | None:
        """A literal (or single-assignment constant) filling the whole range."""
        if rng is None or rng[1] - rng[0] != 1:
            return None
        tok = self.t[rng[0]]
        if tok.kind == "ident":
            return self.consts.get(tok.value)
        return literal([tok])

    def call_ident(self, rng: tuple[int, int]) -> int | None:
        """Index of the identifier whose call spans the whole range (``new X(...)``, ``X.Create(...)``)."""
        s, e = rng
        for k in range(s, e):
            tok = self.t[k]
            if tok.kind == "punct" and tok.value in "([{":
                if tok.value == "(" and k > s and self.t[k - 1].kind == "ident" and self.match(k) == e - 1:
                    return k - 1
                return None
        return None

    def member_of(self, rng: tuple[int, int], type_fq: str) -> str | None:
        """Member name if the range is exactly ``Type.Member`` (or a bare member
        of a static-imported ``Type``) for ``type_fq``."""
        s, e = rng
        fq_only, start = False, s
        if _ident(self.tok(s), "global") and _is(self.tok(s + 1), ":") and _is(self.tok(s + 2), ":"):
            fq_only, start = True, s + 3
        parts, last = self.forward(start)
        if not parts or last != e - 1:
            return None
        if len(parts) == 1:
            return parts[0] if not fq_only and type_fq in self.usings.statics else None
        return parts[-1] if self.resolve(parts[:-1], fq_only) == type_fq else None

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

    # ---- driver ----------------------------------------------------------

    def run(self) -> list[dict]:
        self.header()
        self.producers()
        self.declarations()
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
                    self.call(i, paren=True)
            elif nxt.value == "{":
                self.call(i, paren=False)
            elif nxt.value == "=" and not _is(self.tok(i + 2), "=") and not _is(self.tok(i + 2), ">"):
                self.assignment(i)
        for prod in self.prods.values():
            if not prod.consumed and not prod.skip:
                self.emit(prod.rule, prod.line, prod.evidence, prod.entry)
        for tr in self.all_tracked:
            sizes = list(dict.fromkeys(s for s in tr.sizes if s)) or tr.sizes[:1] or [tr.det["parameter"]]
            modes = list(dict.fromkeys(m for m in tr.modes if m)) or tr.modes[:1] or [tr.det["mode"]]
            first = True
            for size in sizes:
                for mode in modes:
                    if first:
                        tr.det.update(parameter=size, mode=mode)
                        first = False
                    else:
                        self.out.append({**tr.det, "parameter": size, "mode": mode})
        return self.out

    # ---- values referenced in place (member rules) -----------------------

    def producers(self) -> None:
        t = self.t
        statics = [(st, _RULES.member_types[st]) for st in self.usings.statics if st in _RULES.member_types]
        for k in range(self.n):
            tok = t[k]
            if tok.kind != "ident" or _is(self.tok(k - 1), "."):
                continue
            fq_only, start = self.global_prefix(k)
            parts, last = self.forward(k)
            after = self.tok(last + 1)
            prod: _Prod | None = None
            if _is(after, "("):
                prod = self.factory(k, start, parts, last, fq_only)
            elif len(parts) >= 2:
                for m in range(1, len(parts)):
                    fq = self.resolve(parts[:m], fq_only)
                    hit = _RULES.member_types.get(fq) if fq is not None else None
                    if hit is None:
                        continue
                    if not _is(self.tok(k + 2 * m + 1), "("):
                        rule, display = hit
                        entry = _lookup(rule.tables["members"], parts[m])
                        if entry is not None:
                            end = k + 2 * m
                            prod = _Prod(start, end, rule, entry, t[end].line, f"{display}.{parts[m]}",
                                         self.not_a_setting(start, end))
                    break
            elif statics and not fq_only:
                prev = self.tok(k - 1)
                if not (prev is not None and prev.kind == "ident" and prev.value not in _EXPR_KEYWORDS):
                    for _, (rule, display) in statics:
                        entry = _lookup(rule.tables["members"], parts[0])
                        if entry is not None:
                            prod = _Prod(k, k, rule, entry, tok.line, f"{display}.{parts[0]}",
                                         self.not_a_setting(k, k))
                            break
            if prod is None:
                continue
            self.prods[prod.start] = prod
            if _is(self.tok(prod.start - 1), "=") and self.tok(prod.end + 1) is not None \
                    and self.t[prod.end + 1].kind == "punct" and self.t[prod.end + 1].value in ";,)":
                name = self.assigned_name(prod.start - 1)
                if name is not None:
                    self.bindings.setdefault(name, []).append((prod.start, prod))

    def factory(self, k: int, start: int, parts: list[str], last: int, fq_only: bool) -> _Prod | None:
        """A member-rule factory call (``new HashAlgorithmName("SHA1")``, ``ECCurve.CreateFromValue(oid)``)."""
        if _ident(self.tok(start - 1), "new"):
            fq = self.resolve(parts, fq_only)
            symbol = "new " + fq if fq else ""
            start -= 1
            evidence = "new " + _simple(fq) if fq else ""
        elif len(parts) >= 2:
            cls = self.resolve(parts[:-1], fq_only)
            symbol = cls + "." + parts[-1] if cls else ""
            evidence = _simple(cls) + "." + parts[-1] if cls else ""
        else:
            return None
        rule = _RULES.factories.get(symbol)
        if rule is None:
            return None
        args, close = self.args(last + 1)
        if close < 0:
            return None
        entry = _lookup(rule.tables["members"], self.value(args[0]) if args else None)
        if entry is None:
            return None
        return _Prod(start, close, rule, entry, self.t[last].line, evidence, self.not_a_setting(start, close))

    def not_a_setting(self, s: int, e: int) -> bool:
        """The value at [s, e] is compared, removed, tested or a case label, not chosen."""
        p1, p2 = self.tok(s - 1), self.tok(s - 2)
        if _is(p1, "~") or (_is(p1, "=") and p2 is not None and p2.kind == "punct" and p2.value in "=!<>"):
            return True
        if p1 is not None and p1.kind == "ident" and p1.value in ("case", "is", "not"):
            return True
        if _is(p1, "(") and _ident(p2, "HasFlag"):
            return True
        n1, n2 = self.tok(e + 1), self.tok(e + 2)
        return (n1 is not None and n1.kind == "punct" and n1.value in "=!" and _is(n2, "=")) or (
            _is(n1, "=") and _is(n2, ">"))

    def arg_value(self, arg: _Arg, rng: tuple[int, int]) -> tuple[dict | None, _Prod | None]:
        """Entry an argument range resolves to through ``arg``, and the value it consumes."""
        s, e = rng
        if arg.values is not None:
            prod = self.prods.get(s)
            if prod is not None and prod.end == e - 1 and prod.rule is arg.values:
                return prod.entry, prod
            if e - s == 1 and _ident(self.t[s]):
                bound = None
                for pos, cand in self.bindings.get(self.t[s].value, ()):
                    if pos < s and cand.rule is arg.values:
                        bound = cand
                if bound is not None:
                    return bound.entry, bound
        if arg.int or arg.tables:
            value = self.value(rng)
            if arg.int:
                if type(value) is int and 0 < value <= _MAX_INT_PARAM:
                    return {"parameter": str(value)}, None
            else:
                entry = _lookup(arg.tables, value)
                if entry is not None:
                    return entry, None
        return None, None

    def apply_arg(self, arg: _Arg | None, args: list[tuple[int, int]]) -> tuple[dict | None, dict[str, str]]:
        """(entry to merge, field overrides) a rule's argument gives a call."""
        if arg is None:
            return None, {}
        if arg.pos is not None:
            cands = [args[arg.pos]] if arg.pos < len(args) else []
        else:
            cands = args
        hit: dict | None = None
        for rng in cands:
            entry, prod = self.arg_value(arg, rng)
            if entry is not None:
                hit = entry
                if prod is not None:
                    prod.consumed = True
                break
        if hit is None and arg.default_entry is not None and len(args) <= arg.default_max_args:
            hit = arg.default_entry
        if hit is None:
            return None, ({"parameter": ""} if args and arg.use != "entry" else {})
        if arg.use == "entry":
            return hit, {}
        return None, {"parameter": hit.get(arg.use, "")}

    # ---- variables declared with a tracked type --------------------------

    def declarations(self) -> None:
        """``Aes aes`` parameters, fields and locals: settings on them count even
        when the creation is not in sight."""
        t = self.t
        for k in range(self.n):
            if t[k].kind != "ident" or _is(self.tok(k - 1), "."):
                continue
            fq_only, _ = self.global_prefix(k)
            parts, last = self.forward(k)
            j = last + 1
            if _is(self.tok(j), "?"):
                j += 1
            name, after = self.tok(j), self.tok(j + 1)
            if not _ident(name) or after is None or after.kind != "punct" or after.value not in "=;,){":
                continue
            if parts[0] in _NOT_A_TYPE:
                continue
            self.declared_names.add(name.value)
            fq = self.resolve(parts, fq_only)
            if fq is None and parts == ["var"] and after.value == "=":
                fq = self.getter_type(self.expr(j + 2))
            if fq is not None:
                seen = self.typed.setdefault(name.value, fq)
                if seen != fq:
                    self.typed[name.value] = None  # two types under one name: unknown
            hit = _RULES.class_hit(fq) if fq else None
            if hit is not None and hit[0].track and (hit[1].get("modes") or hit[1].get("size")):
                self.declared_vars.setdefault(name.value, (hit[0], hit[1], _simple(fq)))
        for k in range(self.n - 2):
            tok = t[k]
            if tok.kind == "ident" and tok.value in ("class", "struct", "record") and _ident(t[k + 1]) \
                    and t[k + 2].kind == "punct" and t[k + 2].value in "<:":
                self.generic_base(k)
        self.key_bases.sort(key=lambda b: b[0])

    def generic_base(self, k: int) -> None:
        """``class X : Base<ECDsa>``: inherited members of X may hold an ECDsa key."""
        body = self.next_punct("{", k)
        if self.next_punct(";", k) < body or body >= self.n:
            return
        close = self.match(body)
        if close < 0:
            return
        colon = -1
        for m in range(k + 2, body):
            if _ident(self.t[m], "where"):
                return
            if _is(self.t[m], ":"):
                colon = m
                break
        if colon < 0:
            return
        entries: dict[str, str] = {}
        depth = 0
        m = colon + 1
        while m < body and not _ident(self.t[m], "where"):
            tok = self.t[m]
            if _is(tok, "<"):
                depth += 1
            elif _is(tok, ">"):
                depth -= 1
            elif depth > 0 and tok.kind == "ident" and not _is(self.tok(m - 1), "."):
                parts, last = self.forward(m)
                fq = self.resolve(parts)
                entry = self.key_entry(fq)
                if fq is not None and entry is not None:
                    entries[entry["family"]] = fq
                m = last
            m += 1
        if len(entries) == 1:
            self.key_bases.append((body, close, next(iter(entries.values()))))

    def key_entry(self, fq: str | None) -> dict | None:
        """``sign_key`` entry of a key class (``ECDsa``, ``RSACng`` ...)."""
        rule = _RULES.keyop_rule
        if rule is None or fq is None:
            return None
        ns, _, simple = fq.rpartition(".")
        if ns != rule.namespace or not _type_like(simple):
            return None
        return _lookup(rule.tables["key"], simple)

    def getter_type(self, rng: tuple[int, int]) -> str | None:
        """Key class of ``cert.GetECDsaPrivateKey()`` filling the range."""
        k = self.call_ident(rng)
        return self.getter_at(k) if k is not None else None

    def getter_at(self, k: int) -> str | None:
        rule = _RULES.keyop_rule
        if rule is None or not _is(self.tok(k - 1), "."):
            return None
        key = rule.getters.get(self.t[k].value)
        if key is None or not self.imports([rule.namespace + ".X509Certificates"]):
            return None
        return f"{rule.namespace}.{key}"

    # ---- calls -----------------------------------------------------------

    def call(self, i: int, paren: bool) -> None:
        parts, j = self.chain(i)
        fq_only, start = self.global_prefix(j)
        prev = self.tok(start - 1)
        if _ident(prev, "new"):
            fq = self.resolve(parts, fq_only)
            if fq is not None:
                self.ctor(i, start - 1, fq, paren)
            return
        if not paren:
            return
        after_dot = not fq_only and _is(self.tok(j - 1), ".")
        if not after_dot and len(parts) >= 2:
            cls = self.resolve(parts[:-1], fq_only)
            if cls is not None:
                self.static(i, start, cls, parts[-1])
                return
        if not after_dot and len(parts) == 1 and not fq_only and self.bare_call(start):
            for st in self.usings.statics:
                if self.static(i, start, st, parts[0]):
                    return
        name = parts[-1]
        if len(parts) >= 2:
            receiver: str | None = parts[-2]
        else:
            k = j - 1
            receiver = None
            if _is(self.tok(k), "."):
                k -= 1
                while _is(self.tok(k), "?") or _is(self.tok(k), "!"):
                    k -= 1
                if _ident(self.tok(k)):
                    receiver = self.t[k].value
        if receiver is not None and (name in _RULES.init_methods or _lookup(_RULES.oneshot, name) is not None):
            self.track_call(i, receiver, name)
        if name in _RULES.keyops and (after_dot or len(parts) >= 2):
            self.keyop(_RULES.keyops[name], i, parts, j, after_dot, receiver)
        if (after_dot or len(parts) >= 2) and name in _RULES.methods:
            rule, pos = _RULES.methods[name]
            if self.imports(rule.namespaces):
                args, _ = self.args(i + 1)
                if pos < len(args):
                    value = self.value(args[pos])
                    if type(value) is str:
                        self.emit(rule, self.t[i].line, name, _lookup(rule.tables["values"], value))

    def keyop(self, rule: _Rule, i: int, parts: list[str], j: int, after_dot: bool, receiver: str | None) -> None:
        """``key.SignData(...)`` on a key whose class this file shows (see ZCB-CS-0032)."""
        args, close = self.args(i + 1)
        if close < 0:
            return
        padding = _RULES.by_id[rule.padding_rule]
        for s, e in args:
            prod = self.prods.get(s)
            if prod is not None and prod.end == e - 1 and prod.rule is padding:
                return
            if e - s == 1 and _ident(self.t[s]) and any(
                    pos < s and cand.rule is padding for pos, cand in self.bindings.get(self.t[s].value, ())):
                return
        fq: str | None = None
        if after_dot and len(parts) == 1:
            k = j - 2
            while _is(self.tok(k), "?") or _is(self.tok(k), "!"):
                k -= 1
            if _is(self.tok(k), ")"):
                fq = self.cast_or_getter(k)
                receiver = None
            elif not _ident(self.tok(k)) or (_is(self.tok(k - 1), ".") and not self.self_member(k - 2)):
                receiver = None  # `a.b?.SignData`: b's declaring type is not in sight
        elif len(parts) > 2 and not (len(parts) == 3 and parts[0] in ("this", "base")):
            receiver = None
        elif after_dot:
            receiver = None
        if receiver is not None:
            if self.tracked.get(receiver) and self.tracked[receiver][0].pos < i:
                return  # the key's creation is in sight and reported already
            if receiver in self.typed:
                fq = self.typed[receiver]
            elif receiver not in self.declared_names:
                fq = next((b for s, e, b in reversed(self.key_bases) if s < i < e), None)
        entry = self.key_entry(fq)
        if fq is not None and entry is not None:
            self.emit(rule, self.t[i].line, f"{_simple(fq)}.{parts[-1]}", entry)

    def self_member(self, k: int) -> bool:
        """``this`` or ``base`` at ``k``, not itself a member of something."""
        return (_ident(self.tok(k), "this") or _ident(self.tok(k), "base")) and not _is(self.tok(k - 1), ".")

    def cast_or_getter(self, k: int) -> str | None:
        """Key class of ``((ECDsa)x)`` or ``cert.GetECDsaPrivateKey()`` closing at ``k``."""
        open_i = self.pair[k]
        if not 0 <= open_i < k:
            return None
        if _is(self.tok(open_i + 1), "("):
            inner = self.match(open_i + 1)
            parts, last = self.forward(open_i + 2)
            if parts and last == inner - 1 and inner < k - 1:
                return self.resolve(parts)
            return None
        return self.getter_at(open_i - 1) if _ident(self.tok(open_i - 1)) else None

    def bare_call(self, start: int) -> bool:
        """A bare ``Name(`` at ``start`` is a call (not a method declaration)."""
        prev = self.tok(start - 1)
        if prev is None:
            return True
        if prev.kind == "ident":
            return prev.value in _EXPR_KEYWORDS
        return prev.kind != "punct" or prev.value not in "]>."

    def ctor(self, i: int, new_i: int, fq: str, paren: bool) -> None:
        name = _simple(fq)
        rule = _RULES.symbols.get("new " + fq)
        if rule is not None:
            self.dispatch(rule, i, new_i, "new " + name, paren)
            return
        hit = _RULES.class_hit(fq)
        if hit is not None and hit[0].ctor:
            self.creation(hit[0], hit[1], i, new_i, "new " + name, paren)
        elif paren and fq.startswith("Org.BouncyCastle."):
            self.bc(i, fq, None)

    def static(self, i: int, start: int, cls: str, method: str) -> bool:
        rule = _RULES.symbols.get(cls + "." + method)
        evidence = _simple(cls) + "." + method
        if rule is not None:
            self.dispatch(rule, i, start, evidence, True)
            return True
        hit = _RULES.class_hit(cls)
        if hit is not None and method in hit[0].static:
            self.creation(hit[0], hit[1], i, start, evidence, True)
            return True
        if cls.startswith("Org.BouncyCastle."):
            self.bc(i, cls, method)
            return True
        return False

    def dispatch(self, rule: _Rule, i: int, start: int, evidence: str, paren: bool) -> None:
        if rule.kind == "call":
            self.creation(rule, None, i, start, evidence, paren)
            return
        args, _ = self.args(i + 1) if paren else ([], -1)
        line = self.t[i].line
        if rule.kind == "cipher":
            self.cipher(rule, args, line, evidence)
        elif rule.kind == "signature":
            self.signature(rule, args, line, evidence)

    def creation(self, rule: _Rule, entry: dict | None, i: int, start: int, evidence: str, paren: bool) -> None:
        """A class/call rule match: the detection, and its variable if the rule tracks settings."""
        args, close = self.args(i + 1) if paren else ([], i)
        if paren and close < 0:
            return
        arg_entry, over = self.apply_arg(rule.arg, args)
        det = self.emit(rule, self.t[i].line, evidence, entry, arg_entry, **over)
        if det is not None and rule.context and paren and det["family"] in _CONTEXT_FAMILIES \
                and self.context().non_security_span(start, close + 1):
            det["context"] = "non-security"
        if det is None or rule.track is None:
            return
        eff = arg_entry if arg_entry is not None else entry
        if eff is None or not (eff.get("modes") or eff.get("size")):
            return
        tr = _Tracked(i, det, eff, rule)
        self.all_tracked.append(tr)
        if _is(self.tok(start - 1), "="):
            name = self.assigned_name(start - 1)
            if name is not None:
                self.tracked.setdefault(name, []).append(tr)
        if _is(self.tok(close + 1), "{"):
            items, _ = self.args(close + 1)
            for s, e in items:
                prop = self.tok(s)
                if _ident(prop) and _is(self.tok(s + 1), "=") and not _is(self.tok(s + 2), "="):
                    self.setting(tr, prop.value, (s + 2, e))

    # ---- settings on tracked variables -----------------------------------

    def receiver(self, name: str, pos: int, line: int, member: str) -> _Tracked | None:
        """The tracked object a variable holds at ``pos``: the latest creation
        bound to it, or (for a parameter/field typed Aes ...) one made on first use."""
        cands = self.tracked.get(name, ())
        k = bisect.bisect_left(cands, pos, key=lambda c: c.pos)  # appended in source order
        if k:
            return cands[k - 1]
        if name in self.lazy:
            return self.lazy[name]
        decl = self.declared_vars.get(name)
        if decl is None:
            return None
        rule, entry, type_name = decl
        track = rule.track
        if track is None:
            return None
        wants_mode = member == track.mode_property or _lookup(track.oneshot, member) is not None
        if not (entry.get("modes") if wants_mode else entry.get("size")):
            return None
        det = self.emit(rule, line, f"{type_name}.{member}", entry, mode="", parameter="")
        if det is None:
            return None
        tr = _Tracked(pos, det, entry, rule)
        self.lazy[name] = tr
        self.all_tracked.append(tr)
        return tr

    def assignment(self, i: int) -> None:
        name = self.t[i].value
        rule = _RULES.properties.get(name)
        if rule is not None:
            if self.imports(rule.namespaces):
                self.property(rule, i)
            return
        if name not in _RULES.track_props or not _is(self.tok(i - 1), "."):
            return
        k = i - 2
        while _is(self.tok(k), "?") or _is(self.tok(k), "!"):
            k -= 1
        if not _ident(self.tok(k)):
            return
        tr = self.receiver(self.t[k].value, i, self.t[i].line, name)
        if tr is not None:
            self.setting(tr, name, self.expr(i + 2))

    def setting(self, tr: _Tracked, prop: str, rng: tuple[int, int]) -> None:
        track = tr.rule.track
        if track is None:
            return
        if prop == track.mode_property and tr.entry.get("modes"):
            member = self.member_of(rng, track.mode_type)
            entry = _lookup(track.modes, member) if member else None
            tr.modes.append(entry["mode"] if entry else "")
        elif prop == track.size_property and tr.entry.get("size"):
            tr.sizes.append(self.size(tr, rng))

    def size(self, tr: _Tracked, rng: tuple[int, int]) -> str:
        value = self.value(rng)
        if tr.entry.get("size") == "bits":
            return str(value) if type(value) is int and 0 < value <= _MAX_INT_PARAM else ""
        arg = tr.rule.arg
        if arg is None or arg.use != "parameter":
            return ""
        entry, prod = self.arg_value(arg, rng)
        if entry is None:
            return ""
        if prod is not None:
            prod.consumed = True
        return entry.get("parameter", "")

    def track_call(self, i: int, receiver: str, name: str) -> None:
        tr = self.receiver(receiver, i, self.t[i].line, name)
        if tr is None or tr.rule.track is None:
            return
        oneshot = _lookup(tr.rule.track.oneshot, name)
        if oneshot is not None and tr.entry.get("modes"):
            tr.modes.append(oneshot["mode"])
        elif name in tr.rule.track.init_methods and tr.entry.get("size"):
            args, _ = self.args(i + 1)
            if args:
                tr.sizes.append(self.size(tr, args[0]))

    def property(self, rule: _Rule, i: int) -> None:
        """``ValidAlgorithms = new[] { "none", ... }`` (array, list or collection expression)."""
        s, e = self.expr(i + 2)
        items: list[tuple[int, int]] = []
        if s < e and _is(self.t[s], "[") and self.match(s) == e - 1:
            items, _ = self.args(s)
        else:
            k = self.next_punct("{", s)
            if k < e and self.match(k) == e - 1:
                items, _ = self.args(k)
        for rng in items:
            value = self.value(rng)
            if type(value) is str:
                self.emit(rule, self.t[i].line, self.t[i].value, _lookup(rule.tables["values"], value))

    # ---- transformation and signer names (BouncyCastle utilities) --------

    def cipher(self, rule: _Rule, args: list[tuple[int, int]], line: int, evidence: str) -> None:
        value = self.value(args[0]) if args else None
        if type(value) is not str or len(value) > _MAX_STR_LITERAL:
            return
        parts = value.split("/")
        entry = _lookup(rule.tables["algorithm"], parts[0])
        if entry is None:
            return
        mode_entry: dict | None = None
        if entry.get("modes") and len(parts) > 1:
            mode_entry = _lookup(rule.tables["mode"], parts[1]) or {"mode": ""}
        self.emit(rule, line, evidence, entry, mode_entry)

    def signature(self, rule: _Rule, args: list[tuple[int, int]], line: int, evidence: str) -> None:
        value = self.value(args[0]) if args else None
        if type(value) is not str or len(value) > _MAX_STR_LITERAL:
            return
        low = value.lower()
        digest, sep, key = low.partition("with")
        if not sep:
            digest, key = "", low
        self.emit(rule, line, evidence, _lookup(rule.tables["key"], key))
        if digest:
            self.emit(_RULES.by_id[rule.digest_rule], line, evidence, _lookup(rule.tables["digest"], digest))

    # ---- BouncyCastle classes --------------------------------------------

    def bc(self, i: int, cls: str, method: str | None) -> None:
        name = _simple(cls)
        key = _norm(name)
        evidence = f"new {name}" if method is None else f"{name}.{method}"
        args, _ = self.args(i + 1)
        if key in _RULES.bc_modes:
            if method is None and args:
                k = self.call_ident(args[0])
                if k is not None:
                    self.bc_mode_for[k] = _RULES.bc_modes[key]
            return
        hit = _RULES.bc_classes.get(key)
        if hit is None:
            return
        rule, entry = hit
        static = entry.get("static")
        if (static is None) != (method is None) or (static is not None and method not in static):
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
        parts, j = self.chain(k)
        fq_only, start = self.global_prefix(j)
        if not _ident(self.tok(start - 1), "new"):
            return None
        fq = self.resolve(parts, fq_only)
        if fq is None or not fq.startswith("Org.BouncyCastle."):
            return None
        return _lookup(rule.tables.get("digest", []), _simple(fq))


# --------------------------------------------------------------------------
# Entry points
# --------------------------------------------------------------------------

def detect_source(src: str, file_path: str, global_usings: Usings | None = None) -> list[dict]:
    """Detections for one C# file's text (unsorted). ``global_usings`` are the
    ``global using`` directives and ``<Using>`` items of the rest of the tree."""
    return _Source(src, tokenize(src), file_path, global_usings).run()


def _is_source(name: str) -> bool:
    low = name.lower()
    return low.endswith(".cs") and not low.endswith(_GENERATED)


def _is_project(name: str) -> bool:
    return name.lower().endswith(".csproj") or name in _PROJECT_FILES


def scan(root: str, is_excluded: Callable[[str], bool], stats: dict | None = None) -> list[dict]:
    """Detections for every ``*.cs`` file under ``root`` (generated
    ``*.Designer.cs``, ``*.g.cs`` and ``*.g.i.cs`` skipped), sorted by
    (file_path, line, rule_id, ...). ``global using`` directives in any C#
    file and ``<Using>`` items in ``*.csproj`` / ``Directory.Build.props``
    apply to every file. ``is_excluded`` gets repo-relative POSIX paths of
    directories (no trailing slash; True prunes the subtree) and of files.
    ``.git`` is always skipped and symlinks are never followed. ``stats``, if
    given, receives counters: files_seen (C# and project files),
    files_parsed (tokenized, or project files with <Using> items),
    files_skipped (not regular / too large / unreadable) and
    files_prefiltered (could not match, never tokenized)."""
    counts = {"files_seen": 0, "files_parsed": 0, "files_skipped": 0, "files_prefiltered": 0}
    glob = Usings()
    paths: dict[str, str] = {}
    pending: list[str] = []
    deferred: list[str] = []
    for rel, data in walk(root, is_excluded, lambda name: _is_source(name) or _is_project(name), counts, paths):
        if _is_project(rel.rpartition("/")[2]):
            counts["files_parsed" if glob.parse_msbuild(data) else "files_prefiltered"] += 1
            continue
        if b"global" in data:
            glob.parse_global(data)
        (pending if _RULES.prefilter.search(data) else deferred).append(rel)
    if deferred and glob.relevant():
        # A global using makes crypto types resolvable without the file naming
        # their namespace, so the files the prefilter dropped must be read too.
        pending.extend(deferred)
        deferred = []
    counts["files_prefiltered"] += len(deferred)
    found: list[dict] = []
    # Only paths are kept until now, so memory does not grow with the tree.
    for rel in pending:
        try:
            data = read_regular(paths[rel])
        except OSError:
            data = None
        if data is None:
            counts["files_skipped"] += 1
            not_inspected(counts, rel, UNREADABLE)
            continue
        counts["files_parsed"] += 1
        text = data.decode("utf-8", errors="replace")
        del data
        found.extend(run_file(counts, rel, lambda: detect_source(text, rel, glob)))
    if stats is not None:
        stats.update(counts)
    return finalize(found)


__all__ = ["DETECTOR", "MAX_FILE_BYTES", "RULES_VERSION", "Usings", "detect_source", "scan"]
