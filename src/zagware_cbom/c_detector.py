"""CBOM detector for C, C++ and Objective-C source (docs/specs/cbom.md §7 Phase 4).

Source files are tokenized with :mod:`zagware_cbom.lex_c` (scanned code is
never preprocessed, compiled or executed) and matched against the
data-driven rules in ``rules/c.json``: OpenSSL (EVP digests and ciphers by
function or name, legacy low-level APIs, key generation, KDFs, HMAC, TLS
methods, protocol bounds, groups and cipher lists), libsodium, Mbed TLS,
Windows CNG / CryptoAPI and Apple CommonCrypto.

C has no imports, so a library's rules only run in a file that includes one
of its headers (``#include <openssl/evp.h>``, ``<sodium.h>``,
``<mbedtls/…>``…), directly or through headers of the scanned tree that
include it (``ngx_core.h`` including ``<openssl/ssl.h>``). A function named
``MD5`` in a file that never reaches an OpenSSL header is not OpenSSL's.
Calls must look like calls: a declaration (``int MD5(…);``), a member access
(``obj.MD5(…)``, ``p->MD5(…)``) or a name in another namespace
(``ns::MD5(…)``) is not a match. Values come from literals at the call, a
same-file single-assignment literal, or an object-like ``#define``. An EC
key is ECDSA unless key agreement (``SSL_CTX_set_tmp_ecdh``,
``EVP_PKEY_derive``…) is in its function, or in a file that never signs:
then it is ECDH (``key_agreement`` in the rules).

Scanned trees are attacker-authored: symlinks are never followed, only
regular files up to ``MAX_FILE_BYTES`` are read, files that cannot match are
never tokenized, and a detection carries no source text: ``evidence`` is the
matched API identifier (a rule symbol, a table-resolved ``EVP_*`` name or a
finite rule pattern), and parameters/modes come from rule tables or small
integer literals.
"""
from __future__ import annotations

import bisect
import hashlib
import json
import posixpath
import re
from collections.abc import Callable, Iterable
from pathlib import Path

from .clike import Token
from .common import (
    ASSET_TYPES, FAMILIES, MAX_FILE_BYTES, PRIMITIVES, UNREADABLE, finalize, not_inspected, read_regular, run_file,
    walk,
)
from .lex_c import Lexed, lex

DETECTOR = "zagware:c"

_RULES_PATH = Path(__file__).with_name("rules") / "c.json"

_FIELDS = ("asset_type", "primitive", "family", "parameter", "mode", "oid")
_ENTRY_KEYS = frozenset(_FIELDS) | {"display"}
_RULE_ID = re.compile(r"ZCB-CC-\d{4}\Z")
_NON_ALNUM = re.compile(r"[^a-z0-9]")
# A pattern regex must be a finite alternation, so a matched identifier
# (the evidence) is one of a fixed set of API names.
_UNBOUNDED = re.compile(r"[*+{}.]|\\[A-Za-z]")
_KINDS = frozenset({"call", "prefix", "pattern"})
# Literal ints accepted as parameters (key sizes); bigger ones are not sizes.
_MAX_INT_PARAM = 1_000_000
# Longer string literals are not algorithm names and are never normalised.
_MAX_STR_LITERAL = 64
_MAX_LIST_LITERAL = 2048
# One argument cannot fan out into more detections than this (list literals).
_MAX_ELEMENTS = 64
_EXTENSIONS = (".c", ".h", ".cc", ".cpp", ".cxx", ".c++", ".hh", ".hpp", ".hxx", ".inl", ".m", ".mm")
# Words that may directly precede a call in an expression; any other
# identifier before a name makes it a declaration (`int MD5(...)`).
_EXPR_KEYWORDS = frozenset({
    "return", "case", "else", "do", "throw", "co_return", "co_await", "co_yield", "not", "and", "or",
})
_DECL_QUALIFIERS = frozenset({"const", "volatile", "restrict", "__restrict", "constexpr"})
# A prefix/pattern name used without a call (function-pointer tables) must be
# followed by one of these.
_REF_FOLLOW = frozenset(",;)}]:?")
# String-literal wrappers that still make a literal (Windows TCHAR macros).
_STR_WRAPPERS = frozenset({"TEXT", "_T", "_TEXT", "__T"})
_CLOSE_OF_OPEN = {")": "(", "]": "[", "}": "{"}
_INCLUDE_RE = re.compile(rb'^[ \t]*#[ \t]*(?:include|include_next|import)[ \t]*[<"]([^>"\r\n]{1,256})[>"]', re.M)
# A bare include name that resolves to more files of the tree than this is
# ambiguous (config.h in every subproject) and links to none of them.
_MAX_INCLUDE_MATCHES = 8
_SUFFIX_PARTS = 4


def _norm(text: str) -> str:
    return _NON_ALNUM.sub("", text.lower())


def _accept(name: str) -> bool:
    return name.lower().endswith(_EXTENSIONS)


def _check_fields(where: str, fields: dict, keys: frozenset[str] = _ENTRY_KEYS) -> None:
    if not set(fields) <= keys or not all(type(v) is str for v in fields.values()):
        raise ValueError(f"{where}: fields must be string values of {sorted(keys)}")
    if "family" in fields and fields["family"] not in FAMILIES:
        raise ValueError(f"{where}: family not in vocabulary")
    if "primitive" in fields and fields["primitive"] not in PRIMITIVES:
        raise ValueError(f"{where}: primitive not recognised")
    if "asset_type" in fields and fields["asset_type"] not in ASSET_TYPES:
        raise ValueError(f"{where}: asset_type not recognised")


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------

class _Table:
    __slots__ = ("name", "entries", "order", "strings", "symbols", "prefixes", "patterns", "_spec")

    def __init__(self, name: str, spec: dict, earlier: dict[str, _Table]) -> None:
        self.name = name
        self._spec = spec
        if not spec.get("note") or not isinstance(spec.get("entries"), dict):
            raise ValueError(f"table {name}: needs a note and entries")
        self.entries: dict[str, dict] = {}
        base = spec.get("entries_from")
        if base is not None:
            if base not in earlier:
                raise ValueError(f"table {name}: entries_from {base!r} is not an earlier table")
            self.entries.update(earlier[base].entries)
        self.entries.update(spec["entries"])
        self.order = {key: i for i, key in enumerate(self.entries)}
        self.strings: dict[str, str] = spec.get("strings", {})
        self.symbols: dict[str, str] = spec.get("symbols", {})
        self.prefixes: tuple[str, ...] = tuple(spec.get("prefixes", ()))
        self.patterns: list[tuple[re.Pattern[str], dict, list[tuple]]] = []
        for key in (*spec["entries"], *self.strings):
            if _norm(key) != key:
                raise ValueError(f"table {name}: key {key!r} is not normalised")
        for mapping in (self.strings, self.symbols):
            for key, target in mapping.items():
                if target not in self.entries:
                    raise ValueError(f"table {name}: {key!r} -> unknown entry {target!r}")
        if not all(isinstance(p, str) and p for p in self.prefixes):
            raise ValueError(f"table {name}: prefixes must be non-empty strings")
        for key, entry in spec["entries"].items():
            _check_fields(f"table {name}: entry {key!r}", entry)

    def link(self, tables: dict[str, _Table]) -> None:
        """Compile the patterns, whose groups may name other tables."""
        for p in self._spec.get("patterns", ()):
            where = f"table {self.name}: pattern {p['regex']!r}"
            regex = re.compile(p["regex"])
            base = dict(p["base"])
            _check_fields(where, base)
            groups: list[tuple] = []
            for g in p["groups"]:
                if "field" in g:
                    if g["field"] not in _FIELDS:
                        raise ValueError(f"{where}: cannot set field {g['field']!r}")
                    groups.append(("field", g["field"]))
                    continue
                table = tables.get(g["table"])
                if table is None or table is self:
                    raise ValueError(f"{where}: bad group table {g['table']!r}")
                default = None
                if "default" in g:
                    default = table.by_string(g["default"])
                    if default is None:
                        raise ValueError(f"{where}: default {g['default']!r} does not resolve")
                groups.append(("table", table, default))
            if regex.groups != len(groups):
                raise ValueError(f"{where}: {regex.groups} groups but {len(groups)} group specs")
            self.patterns.append((regex, base, groups))

    def by_string(self, key: str) -> dict | None:
        """Entry for a normalised name."""
        entry = self.entries.get(self.strings.get(key, key))
        if entry is not None or not self.patterns:
            return entry
        for regex, base, groups in self.patterns:
            m = regex.fullmatch(key)
            if m is None:
                continue
            entry = dict(base)
            for index, group in enumerate(groups, 1):
                text = m.group(index)
                if group[0] == "field":
                    if text:
                        entry[group[1]] = text
                    continue
                sub = group[1].by_string(text) if text else group[2]
                if sub is not None:
                    entry.update(sub)
            return entry
        return None

    def by_ident(self, ident: str) -> dict | None:
        """Entry for an identifier: a listed symbol, or a known prefix + name."""
        target = self.symbols.get(ident)
        if target is not None:
            return self.entries[target]
        for prefix in self.prefixes:
            if ident.startswith(prefix) and len(ident) > len(prefix):
                return self.by_string(_norm(ident[len(prefix):]))
        return None

    def earliest(self, keys: Iterable[str]) -> dict | None:
        """The entry, among normalised *keys*, that comes first in the table."""
        best = None
        for key in keys:
            target = self.strings.get(key, key)
            if target in self.order and (best is None or self.order[target] < self.order[best]):
                best = target
        return None if best is None else self.entries[best]


class _ListSpec:
    __slots__ = ("split", "skip", "strip", "parts")

    def __init__(self, where: str, spec: dict) -> None:
        if not isinstance(spec.get("split"), str):
            raise ValueError(f"{where}: list needs a split regex")
        self.split = re.compile(spec["split"])
        self.skip: str = spec.get("skip", "")
        self.strip: str = spec.get("strip", "")
        self.parts: str = spec.get("parts", "")


class _Flag:
    __slots__ = ("idents", "set", "otherwise", "known", "display")

    def __init__(self, where: str, spec: dict) -> None:
        self.idents = frozenset(spec.get("idents", ()))
        if not self.idents:
            raise ValueError(f"{where}: flag needs idents")
        self.set: dict = spec.get("set", {})
        self.otherwise: dict | None = spec.get("else")
        self.known: str = spec.get("known", "")
        self.display: str = spec.get("display", "")
        _check_fields(where, self.set, frozenset(_FIELDS))
        if self.otherwise is not None:
            _check_fields(where, self.otherwise, frozenset(_FIELDS))
            if not self.known:
                raise ValueError(f"{where}: flag 'else' needs 'known'")
        if self.display and self.display not in _FIELDS:
            raise ValueError(f"{where}: flag display must name a field")


class _Arg:
    __slots__ = ("pos", "tables", "int_field", "allowed", "nested", "display", "required", "when_family",
                 "list", "flag")

    def __init__(self, rid: str, spec: dict, tables: dict[str, _Table]) -> None:
        where = f"{rid}: arg {spec!r}"
        self.pos = spec.get("pos")
        if type(self.pos) is not int or self.pos < 0:
            raise ValueError(f"{where}: needs a non-negative int pos")
        names = spec.get("tables")
        self.int_field: str = spec.get("int", "")
        self.flag = _Flag(where, spec["flag"]) if "flag" in spec else None
        if sum((names is not None, bool(self.int_field), self.flag is not None)) != 1:
            raise ValueError(f"{where}: takes exactly one of tables, int or flag")
        if names is not None and (not names or any(n not in tables for n in names)):
            raise ValueError(f"{where}: unknown table in {names!r}")
        self.tables: list[_Table] = [tables[n] for n in names or ()]
        if self.int_field and self.int_field not in _FIELDS:
            raise ValueError(f"{where}: int must name a field")
        self.allowed = frozenset(spec.get("allowed", ()))
        self.nested: bool = spec.get("nested", False) is True
        self.display: str = spec.get("display", "")
        if self.display and (self.display not in _FIELDS or not self.tables):
            raise ValueError(f"{where}: display must name a field of a table argument")
        self.required: bool = spec.get("required", False) is True
        when = spec.get("when_family")
        if when is not None and (not when or any(f not in FAMILIES for f in when)):
            raise ValueError(f"{where}: when_family must list vocabulary families")
        self.when_family = frozenset(when) if when is not None else None
        self.list = _ListSpec(where, spec["list"]) if "list" in spec else None
        if self.list is not None and (not self.tables or self.nested or self.display):
            raise ValueError(f"{where}: a list argument takes tables only")
        if self.nested and not self.tables:
            raise ValueError(f"{where}: nested needs tables")


class _Rule:
    __slots__ = ("id", "libraries", "kind", "symbols", "table", "prefix", "rest", "tables", "patterns", "base",
                 "args", "ec_key", "family_from")

    def __init__(self, spec: dict, tables: dict[str, _Table], libraries: dict) -> None:
        rid = spec.get("id", "")
        if not _RULE_ID.match(rid) or not spec.get("note"):
            raise ValueError(f"rule {rid!r}: needs a ZCB-CC-NNNN id and a note")
        self.id: str = rid
        libs = spec.get("libraries")
        if not libs or any(lib not in libraries for lib in libs):
            raise ValueError(f"{rid}: libraries must name known libraries")
        self.libraries = frozenset(libs)
        self.kind: str = spec.get("kind", "")
        if self.kind not in _KINDS:
            raise ValueError(f"{rid}: unknown kind {self.kind!r}")
        self.base = {f: spec[f] for f in _FIELDS if f in spec}
        _check_fields(rid, self.base, frozenset(_FIELDS))
        if "asset_type" not in self.base:
            raise ValueError(f"{rid}: needs an asset_type")
        self.args = [_Arg(rid, a, tables) for a in spec.get("args", ())]
        # ec_key: an ECDSA detection of this rule is an EC key, which key
        # agreement in its scope turns into ECDH (see _File._agreement).
        self.ec_key: bool = spec.get("ec_key", False) is True
        # family_from "key_agreement": the family is the file's one key-agreement key family.
        self.family_from: str = spec.get("family_from", "")
        if self.family_from not in ("", "key_agreement") or (self.family_from and (
                spec.get("kind") != "call" or "family" in spec or spec.get("args"))):
            raise ValueError(f"{rid}: family_from must be 'key_agreement', on a call rule without family or args")
        self.symbols: dict[str, int | None] = {}
        self.table: _Table | None = None
        self.prefix: str = spec.get("prefix", "")
        self.rest: re.Pattern[str] | None = None
        self.tables: list[_Table] = []
        self.patterns: list[tuple[re.Pattern[str], dict]] = []
        if self.kind == "call":
            symbols = spec.get("symbols")
            if isinstance(symbols, list):
                symbols = {s: 0 for s in symbols}
            if not symbols or not isinstance(symbols, dict) or not all(
                    v is None or (type(v) is int and v >= 0) for v in symbols.values()):
                raise ValueError(f"{rid}: symbols must be a list or a map name -> argument index or null")
            self.symbols = symbols
            if "table" in spec:
                self.table = tables.get(spec["table"])
                if self.table is None or any(self.table.by_ident(s) is None for s in symbols):
                    raise ValueError(f"{rid}: every symbol must resolve through table {spec['table']!r}")
            elif "family" not in self.base and not self.family_from and not any(
                    a.tables and not a.display for a in self.args):
                raise ValueError(f"{rid}: no family and nothing extracts one")
        else:
            if not self.prefix or self.args or "symbols" in spec:
                raise ValueError(f"{rid}: {self.kind} rules take a prefix and no symbols or args")
        if self.kind == "prefix":
            names = spec.get("tables", [])
            if not names or any(n not in tables for n in names) or not spec.get("rest"):
                raise ValueError(f"{rid}: prefix rules need tables and a rest regex")
            self.tables = [tables[n] for n in names]
            self.rest = re.compile(spec["rest"])
        if self.kind == "pattern":
            for p in spec.get("patterns", ()):
                regex = p.get("regex", "")
                if not regex.startswith(self.prefix) or _UNBOUNDED.search(regex):
                    raise ValueError(f"{rid}: pattern {regex!r} must start with the prefix and be finite")
                fields = p.get("fields", {})
                _check_fields(f"{rid}: pattern {regex!r}", fields, frozenset(_FIELDS))
                if "family" not in fields and "family" not in self.base:
                    raise ValueError(f"{rid}: pattern {regex!r} sets no family")
                self.patterns.append((re.compile(regex), fields))
            if not self.patterns:
                raise ValueError(f"{rid}: pattern rules need patterns")


class _Rules:
    def __init__(self) -> None:
        raw = _RULES_PATH.read_bytes()
        doc = json.loads(raw)
        if doc.get("schema") != 1 or not doc.get("about") or not doc.get("attribution"):
            raise ValueError("c.json: needs schema 1, about and attribution")
        self.libraries: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {}
        for name, spec in doc["libraries"].items():
            headers = spec.get("headers", [])
            if not spec.get("note") or not headers or any(h != h.lower() or not h for h in headers):
                raise ValueError(f"library {name}: needs a note and lower-case headers")
            self.libraries[name] = (tuple(h for h in headers if h.endswith("/")),
                                    tuple(h for h in headers if not h.endswith("/")))
        tables: dict[str, _Table] = {}
        for name, spec in doc["tables"].items():
            tables[name] = _Table(name, spec, tables)
        for table in tables.values():
            table.link(tables)
        self.by_id: dict[str, _Rule] = {}
        self.symbols: dict[str, _Rule] = {}
        self.prefixed: list[_Rule] = []
        for spec in doc["rules"]:
            rule = _Rule(spec, tables, self.libraries)
            if rule.id in self.by_id:
                raise ValueError(f"duplicate rule id {rule.id}")
            self.by_id[rule.id] = rule
            for symbol in rule.symbols:
                if symbol in self.symbols:
                    raise ValueError(f"{symbol} matched by {self.symbols[symbol].id} and {rule.id}")
                self.symbols[symbol] = rule
            if rule.kind != "call":
                self.prefixed.append(rule)
        self.prefixes = tuple(sorted({r.prefix for r in self.prefixed}))
        ka = doc.get("key_agreement")
        if not isinstance(ka, dict) or not ka.get("note") or not ka.get("calls") or not ka.get("signature_calls") \
                or not ka.get("derive_families") or not isinstance(ka.get("as"), dict):
            raise ValueError("c.json: key_agreement needs a note, calls, signature_calls, derive_families and as")
        self.agreement_calls = frozenset(ka["calls"])
        self.signature_calls = frozenset(ka["signature_calls"])
        if self.agreement_calls & self.signature_calls:
            raise ValueError("c.json: key_agreement calls and signature_calls overlap")
        if any(f not in FAMILIES for f in ka["derive_families"]):
            raise ValueError("c.json: key_agreement derive_families must be vocabulary families")
        self.derive_families = frozenset(ka["derive_families"])
        _check_fields("key_agreement.as", ka["as"], frozenset(_FIELDS))
        if ka["as"].get("family") not in self.derive_families:
            raise ValueError("c.json: key_agreement.as must set a derive family")
        self.agreement_fields: dict = ka["as"]
        self.version = hashlib.sha256(raw).hexdigest()[:12]
        words = sorted(self.symbols, key=lambda s: (-len(s), s))
        self.prefilter = re.compile(
            rb"\b(?:" + b"|".join(re.escape(w.encode()) for w in words) + rb")\b"
            rb"|\b(?:" + b"|".join(re.escape(p.encode()) for p in self.prefixes) + rb")")

    def libraries_of(self, headers: Iterable[str]) -> frozenset[str]:
        found: set[str] = set()
        for header in headers:
            h = header.strip().replace("\\", "/").lower()
            while h.startswith("./"):
                h = h[2:]
            for lib, (dirs, files) in self.libraries.items():
                if lib in found:
                    continue
                if any(h.startswith(d) or "/" + d in h for d in dirs) or any(
                        h == f or h.endswith("/" + f) for f in files):
                    found.add(lib)
        return frozenset(found)


_R = _Rules()
RULES_VERSION = _R.version


# --------------------------------------------------------------------------
# One file
# --------------------------------------------------------------------------

def _is(tok: Token | None, value: str) -> bool:
    return tok is not None and tok.kind == "punct" and tok.value == value


def _pairs(toks: list[Token]) -> list[int]:
    """Index of each bracket's partner (-1 when unbalanced), in one pass."""
    pair = [-1] * len(toks)
    stack: list[int] = []
    for k, tok in enumerate(toks):
        if tok.kind != "punct":
            continue
        v = tok.value
        if v in "([{":
            stack.append(k)
        elif v in _CLOSE_OF_OPEN and stack and toks[stack[-1]].value == _CLOSE_OF_OPEN[v]:
            o = stack.pop()
            pair[o], pair[k] = k, o
    return pair


class _File:
    def __init__(self, lexed: Lexed, file_path: str, libs: frozenset[str]) -> None:
        self.t = lexed.tokens
        self.n = len(self.t)
        self.path = file_path
        self.libs = libs
        self.pair = _pairs(self.t)
        self.consts = self._constants(lexed)
        self.consumed: set[int] = set()
        self.out: list[dict] = []

    # ---- file-level facts ------------------------------------------------

    def _constants(self, lexed: Lexed) -> dict[str, Token]:
        """Names bound exactly once in the file to a literal (or another name):
        object-like #defines and single-assignment variables."""
        t, n, pair = self.t, self.n, self.pair
        counts: dict[str, int] = {}
        values: dict[str, Token] = {}
        for name, body, _ in lexed.defines:
            counts[name] = counts.get(name, 0) + 1
            while len(body) >= 3 and _is(body[0], "(") and _is(body[-1], ")"):
                body = body[1:-1]
            if len(body) == 1 and body[0].kind in ("string", "number", "ident"):
                values[name] = body[0]
        for k, tok in enumerate(t):
            if tok.kind != "ident":
                continue
            name = tok.value
            if k >= 2 and t[k - 1].kind == "punct" and t[k - 1].value in "+-" and _is(t[k - 2], t[k - 1].value):
                counts[name] = counts.get(name, 0) + 2  # ++x / --x
            j = k + 1
            if j < n and _is(t[j], "[") and pair[j] > j:
                j = pair[j] + 1
            if j + 1 >= n or t[j].kind != "punct":
                continue
            v, nxt = t[j].value, t[j + 1]
            if v == "=" and not _is(nxt, "="):
                prev = t[k - 1] if k else None
                if _is(prev, ".") or (_is(prev, ">") and k >= 2 and _is(t[k - 2], "-")):
                    continue  # a member, not this name
                counts[name] = counts.get(name, 0) + 1
                if nxt.kind in ("string", "number", "ident") and (j + 2 >= n or (
                        t[j + 2].kind == "punct" and t[j + 2].value in ";,)}")):
                    values[name] = nxt
            elif (v in "+-*/%&|^" and _is(nxt, "=")) or (v in "+-" and _is(nxt, v)) or (
                    v in "<>" and _is(nxt, v) and j + 2 < n and _is(t[j + 2], "=")):
                counts[name] = counts.get(name, 0) + 2
        return {name: tok for name, tok in values.items() if counts.get(name) == 1}

    # ---- values ----------------------------------------------------------

    def _single(self, s: int, e: int) -> Token | None:
        """The one value token of span [s, e): parentheses, a cast and a
        TEXT()/_T() wrapper are looked through; anything else is None."""
        t, pair = self.t, self.pair
        for _ in range(6):
            if e - s == 1:
                return t[s]
            if e - s < 1:
                return None
            if _is(t[s], "("):
                c = pair[s]
                if c == e - 1:
                    s, e = s + 1, e - 1
                    continue
                if s < c < e - 1 and all(x.kind == "ident" or _is(x, "*") for x in t[s + 1:c]):
                    s = c + 1  # (type) cast
                    continue
                return None
            if t[s].kind == "ident" and t[s].value in _STR_WRAPPERS and s + 1 < e and _is(t[s + 1], "(") \
                    and pair[s + 1] == e - 1:
                s, e = s + 2, e - 1
                continue
            return None
        return None

    def _deref(self, tok: Token | None) -> Token | None:
        """Follow same-file constants from an identifier to its value."""
        for _ in range(6):
            if tok is None or tok.kind != "ident":
                return tok
            tok = self.consts.get(tok.value)
        return None

    def _int(self, span: tuple[int, int] | None) -> int | None:
        tok = self._deref(self._single(*span)) if span else None
        if tok is None or tok.kind != "number" or not tok.value.isdigit():
            return None
        return int(tok.value)

    def _resolve(self, tok: Token | None, tables: list[_Table]) -> dict | None:
        """Table entry for a literal, a table symbol or a constant naming one."""
        for _ in range(6):
            if tok is None:
                return None
            if tok.kind == "ident":
                for table in tables:
                    entry = table.by_ident(tok.value)
                    if entry is not None:
                        return entry
                tok = self.consts.get(tok.value)
                continue
            if tok.kind == "string" and len(tok.value) <= _MAX_STR_LITERAL:
                key = _norm(tok.value)
            elif tok.kind == "number" and tok.value.isdigit() and int(tok.value) <= _MAX_INT_PARAM:
                key = str(int(tok.value))
            else:
                return None
            for table in tables:
                entry = table.by_string(key)
                if entry is not None:
                    return entry
            return None
        return None

    def _items(self, open_i: int) -> list[tuple[int, int]]:
        """Argument spans of the call whose '(' is at *open_i*."""
        t, pair = self.t, self.pair
        close = pair[open_i]
        items: list[tuple[int, int]] = []
        s = k = open_i + 1
        while k < close:
            tok = t[k]
            if tok.kind == "punct":
                if tok.value in "([{" and pair[k] > k:
                    k = pair[k] + 1
                    continue
                if tok.value == ",":
                    items.append((s, k))
                    s = k + 1
            k += 1
        if close > open_i + 1:
            items.append((s, close))
        return items

    def _table_arg(self, arg: _Arg, span: tuple[int, int] | None,
                   nested_ok: bool) -> tuple[dict | None, list[int]]:
        if span is None:
            return None, []
        entry = self._resolve(self._single(*span), arg.tables)
        if entry is not None or not (arg.nested and nested_ok):
            return entry, []
        s, e = span
        t = self.t
        if t[s].kind == "ident" and (e == s + 1 or (_is(t[s + 1], "(") and self.pair[s + 1] == e - 1)):
            found = self._match(s, nested_ok=False)
            if found is not None:
                _, variants, consumed, _ = found
                if len(variants) == 1:
                    return variants[0], [s, *consumed]
        return None, []

    def _list(self, arg: _Arg, span: tuple[int, int] | None) -> list[dict]:
        tok = self._deref(self._single(*span)) if span else None
        if tok is None or tok.kind != "string" or len(tok.value) > _MAX_LIST_LITERAL:
            return []
        spec, table = arg.list, arg.tables[0]
        out: list[dict] = []
        for element in spec.split.split(tok.value):
            if not element or element[0] in spec.skip:
                continue
            element = element.lstrip(spec.strip)
            if spec.parts:
                entry = table.earliest(_norm(p) for p in element.split(spec.parts))
            else:
                entry = next((e for e in (tb.by_string(_norm(element)) for tb in arg.tables) if e), None)
            if entry is not None and entry not in out:
                out.append(entry)
                if len(out) == _MAX_ELEMENTS:
                    break
        return out

    def _flag(self, flag: _Flag, span: tuple[int, int] | None, fields: dict) -> None:
        if span is None:
            return
        toks = self.t[span[0]:span[1]]
        if any(x.kind == "ident" and x.value in flag.idents for x in toks):
            if flag.display:
                if "display" not in fields:
                    return
                fields[flag.display] = fields["display"]
            fields.update(flag.set)
        elif flag.otherwise is not None and toks and all(
                x.kind == "number" or (x.kind == "punct" and x.value in "|()")
                or (x.kind == "ident" and x.value.startswith(flag.known)) for x in toks):
            fields.update(flag.otherwise)

    # ---- matching --------------------------------------------------------

    def _is_use(self, k: int) -> bool:
        """False when the name at *k* is declared, a member, or in another namespace."""
        if k == 0:
            return True
        t = self.t
        prev = t[k - 1]
        if prev.kind == "ident":
            return prev.value in _EXPR_KEYWORDS
        if prev.kind != "punct":
            return True
        v = prev.value
        if v == ".":
            return False
        if v == ">" and k >= 2 and _is(t[k - 2], "-"):
            return False
        if v == ":" and k >= 2 and _is(t[k - 2], ":"):
            return not (k >= 3 and (t[k - 3].kind == "ident" or _is(t[k - 3], ">")))
        if v in "*&":
            j = k - 1
            while j >= 0 and ((t[j].kind == "punct" and t[j].value in "*&")
                              or (t[j].kind == "ident" and t[j].value in _DECL_QUALIFIERS)):
                j -= 1
            return not (j >= 0 and t[j].kind == "ident" and t[j].value not in _EXPR_KEYWORDS)
        return True

    def _match(self, k: int, nested_ok: bool) -> tuple[_Rule, list[dict], list[int], str] | None:
        t = self.t
        name = t[k].value
        rule = _R.symbols.get(name)
        if rule is not None:
            candidates = [rule]
        elif name.startswith(_R.prefixes):
            candidates = [r for r in _R.prefixed if name.startswith(r.prefix)]
        else:
            return None
        is_call = k + 1 < self.n and _is(t[k + 1], "(") and self.pair[k + 1] > k
        if not is_call and not (k + 1 == self.n or (t[k + 1].kind == "punct" and t[k + 1].value in _REF_FOLLOW)):
            return None
        if not self._is_use(k):
            return None
        for rule in candidates:
            if rule.libraries.isdisjoint(self.libs) or (rule.kind == "call" and not is_call):
                continue
            found = self._apply(rule, k, is_call, nested_ok)
            if found is not None:
                return (rule, *found)
        return None

    def _apply(self, rule: _Rule, k: int, is_call: bool,
               nested_ok: bool) -> tuple[list[dict], list[int], str] | None:
        name = self.t[k].value
        fields = dict(rule.base)
        if rule.kind == "call":
            if rule.table is not None:
                fields.update(rule.table.by_ident(name))
        elif rule.kind == "prefix":
            rest = name[len(rule.prefix):]
            if not rule.rest.fullmatch(rest):
                return None
            key = _norm(rest)
            entry = next((e for e in (tb.by_string(key) for tb in rule.tables) if e is not None), None)
            if entry is None:
                return None
            fields.update(entry)
        else:
            extra = next((f for regex, f in rule.patterns if regex.fullmatch(name)), None)
            if extra is None:
                return None
            fields.update(extra)
        consumed: list[int] = []
        listed: list[dict] | None = None
        offset = rule.symbols.get(name) if rule.kind == "call" else None
        if rule.args and offset is not None:
            items = self._items(k + 1) if is_call else []
            for arg in rule.args:
                if arg.when_family is not None and fields.get("family") not in arg.when_family:
                    continue
                index = offset + arg.pos
                span = items[index] if index < len(items) else None
                if arg.flag is not None:
                    self._flag(arg.flag, span, fields)
                    continue
                if arg.int_field:
                    value = self._int(span)
                    if value is not None and 0 < value <= _MAX_INT_PARAM and (
                            not arg.allowed or value in arg.allowed):
                        fields[arg.int_field] = str(value)
                    elif arg.required:
                        return None
                    continue
                if arg.list is not None:
                    listed = self._list(arg, span)
                    if not listed and arg.required:
                        return None
                    continue
                entry, used = self._table_arg(arg, span, nested_ok)
                if entry is not None and arg.display:
                    if "display" in entry:
                        fields[arg.display] = entry["display"]
                        consumed.extend(used)
                    elif arg.required:
                        return None
                elif entry is not None:
                    fields.update(entry)
                    consumed.extend(used)
                elif arg.required:
                    return None
        variants = [{**fields, **entry} for entry in listed] if listed else [fields]
        return variants, consumed, name

    def run(self) -> None:
        t = self.t
        symbols, prefixes = _R.symbols, _R.prefixes
        agreement: list[int] = []
        signs = False
        ec_keys: list[tuple[int, dict]] = []
        derives: list[tuple[int, _Rule, str]] = []
        for k, tok in enumerate(t):
            if tok.kind != "ident" or k in self.consumed:
                continue
            name = tok.value
            if (name in _R.agreement_calls or name in _R.signature_calls) and self._called(k):
                if name in _R.agreement_calls:
                    agreement.append(k)
                else:
                    signs = True
            if name not in symbols and not name.startswith(prefixes):
                continue
            found = self._match(k, nested_ok=True)
            if found is None:
                continue
            rule, variants, consumed, evidence = found
            self.consumed.update(consumed)
            if rule.family_from:
                derives.append((k, rule, evidence))
                continue
            for v in variants:
                if not v.get("family"):
                    continue
                det = {f: v.get(f, "") for f in _FIELDS}
                det.update(file_path=self.path, line=tok.line, rule_id=rule.id, evidence=evidence,
                           detector=DETECTOR)
                self.out.append(det)
                if rule.ec_key and det["family"] == "ECDSA":
                    ec_keys.append((k, det))
        if agreement:
            self._agreement(agreement, signs, ec_keys, derives)

    def _called(self, k: int) -> bool:
        return k + 1 < self.n and _is(self.t[k + 1], "(") and self.pair[k + 1] > k and self._is_use(k)

    def _blocks(self) -> list[tuple[int, int]]:
        """Top-level brace blocks (function bodies, initialisers) as (open, close)."""
        t, pair, out = self.t, self.pair, []
        k = 0
        while k < self.n:
            if t[k].kind == "punct" and t[k].value in "([{" and pair[k] > k:
                if t[k].value == "{":
                    out.append((k, pair[k]))
                k = pair[k] + 1
            else:
                k += 1
        return out

    def _agreement(self, agreement: list[int], signs: bool, ec_keys: list[tuple[int, dict]],
                   derives: list[tuple[int, _Rule, str]]) -> None:
        """An EC key is used for key agreement (ECDH), not ECDSA, when a
        key-agreement call (SSL_CTX_set_tmp_ecdh, EVP_PKEY_derive,
        ECDH_compute_key) is in the same function, or anywhere in a file
        that makes no signature call. EVP_PKEY_derive then takes the file's
        one key-agreement family (and its curve when there is one)."""
        blocks = self._blocks()
        opens = [o for o, _ in blocks]

        def block_of(k: int) -> int:
            i = bisect.bisect_right(opens, k) - 1
            return i if i >= 0 and blocks[i][0] < k < blocks[i][1] else -1

        scopes = {block_of(k) for k in agreement} - {-1}
        for k, det in ec_keys:
            if not signs or block_of(k) in scopes:
                det.update(_R.agreement_fields)
        families = {d["family"] for d in self.out if d["family"] in _R.derive_families}
        if len(families) != 1 or not derives:
            return
        family = families.pop()
        params = {d["parameter"] for d in self.out if d["family"] == family}
        parameter = next(iter(params)) if len(params) == 1 else ""
        primitive = _R.agreement_fields.get("primitive", "")
        for k, rule, evidence in derives:
            det = {f: rule.base.get(f, "") for f in _FIELDS}
            det.update(family=family, primitive=primitive or det["primitive"], parameter=parameter,
                       file_path=self.path, line=self.t[k].line, rule_id=rule.id, evidence=evidence,
                       detector=DETECTOR)
            self.out.append(det)


def detect_source(src: str, file_path: str, libraries: Iterable[str] = ()) -> list[dict]:
    """Detections for one source text (unsorted, may contain duplicates).

    The file's own ``#include``/``#import`` lines enable the rules of the
    libraries they name; *libraries* adds more (those reached through the
    tree's own headers, which :func:`scan` resolves)."""
    lexed = lex(src)
    libs = frozenset(libraries) | _R.libraries_of(h for h, _ in lexed.includes)
    if not libs:
        return []
    f = _File(lexed, file_path, libs)
    f.run()
    return f.out


# --------------------------------------------------------------------------
# Tree walk
# --------------------------------------------------------------------------

def _include_libraries(includes: dict[str, list[str]]) -> dict[str, frozenset[str]]:
    """Libraries each file reaches through its includes, following headers of
    the tree itself: an include resolves relative to the including file, else
    to every tree file whose path ends with it (an -I search path), unless
    that is ambiguous."""
    by_path = {rel.lower(): rel for rel in includes}
    # Indexed by their last _SUFFIX_PARTS path components only, so the index is
    # linear in the number of files whatever their depth; a longer include is
    # looked up by its tail and then checked in full.
    by_suffix: dict[str, list[str]] = {}
    for rel in includes:
        parts = rel.lower().split("/")
        for i in range(max(0, len(parts) - _SUFFIX_PARTS), len(parts)):
            by_suffix.setdefault("/".join(parts[i:]), []).append(rel)
    libs: dict[str, frozenset[str]] = {}
    included_by: dict[str, set[str]] = {}
    for rel, headers in includes.items():
        libs[rel] = _R.libraries_of(headers)
        base = posixpath.dirname(rel)
        for header in headers:
            h = header.strip().replace("\\", "/").lower()
            local = posixpath.normpath(posixpath.join(base.lower(), h))
            if local in by_path:
                targets = [by_path[local]]
            else:
                bare = h
                while bare.startswith(("./", "../")):
                    bare = bare.split("/", 1)[1]
                tail = bare.split("/")
                targets = by_suffix.get("/".join(tail[-_SUFFIX_PARTS:]), [])
                if len(tail) > _SUFFIX_PARTS:
                    targets = [r for r in targets if ("/" + r.lower()).endswith("/" + bare)]
                if len(targets) > _MAX_INCLUDE_MATCHES:
                    continue
            for target in targets:
                if target != rel:
                    included_by.setdefault(target, set()).add(rel)
    work = [rel for rel, found in libs.items() if found]
    while work:
        header = work.pop()
        for includer in included_by.get(header, ()):
            if not libs[header] <= libs[includer]:
                libs[includer] = libs[includer] | libs[header]
                work.append(includer)
    return libs


def scan(root: str, is_excluded: Callable[[str], bool], stats: dict | None = None) -> list[dict]:
    """Detections for every C/C++/Objective-C source under ``root``, sorted
    by (file_path, line, rule_id, ...). ``is_excluded`` gets repo-relative
    POSIX paths of directories (no trailing slash; True prunes the subtree)
    and of files. ``.git`` is always skipped and symlinks are never
    followed. ``stats``, if given, receives counters: files_seen,
    files_parsed (tokenized), files_skipped (not regular / too large /
    unreadable) and files_prefiltered (mention no rule symbol, or reach no
    crypto library header, so never tokenized)."""
    counts = {"files_seen": 0, "files_parsed": 0, "files_skipped": 0, "files_prefiltered": 0}
    includes: dict[str, list[str]] = {}
    paths: dict[str, str] = {}
    candidates: list[str] = []  # paths only: the bytes are read again below, one file at a time
    for rel, data in walk(root, is_excluded, _accept, counts, paths):
        includes[rel] = [m.decode("utf-8", errors="replace") for m in _INCLUDE_RE.findall(data)]
        if _R.prefilter.search(data):
            candidates.append(rel)
        else:
            counts["files_prefiltered"] += 1
    libs = _include_libraries(includes) if candidates else {}
    found: list[dict] = []
    for rel in candidates:
        if not libs.get(rel):
            counts["files_prefiltered"] += 1
            continue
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
        found.extend(run_file(counts, rel, lambda: detect_source(text, rel, libs[rel])))
    if stats is not None:
        stats.update(counts)
    return finalize(found)


__all__ = ["DETECTOR", "MAX_FILE_BYTES", "RULES_VERSION", "detect_source", "scan"]
