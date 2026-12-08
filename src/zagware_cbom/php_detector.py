"""CBOM detector for PHP source (docs/specs/cbom.md §7 Phase 4).

Tokenizes ``*.php`` / ``*.phtml`` (and ``*.inc`` files that contain
``<?php``) with :mod:`.lex_php` (scanned code is never executed), resolves
namespaces, ``use`` imports (classes, ``use function``, ``use const``) and
same-file declarations, and matches calls, static calls, instantiations and
array keys against the data-driven rules in ``rules/php.json``. Output is
the detection dict shared with the other detectors; classification is the
scanner's job.

This is deliberately not a parser. PHP functions are global and
case-insensitive: ``md5()``, ``\\md5()`` and ``MD5()`` all match, a ``use
function`` alias is followed, and a call is ignored when the calling
namespace declares a function of the same name in the same file. Values are
read from literals, constants (OR-ed constants each count), arrays of them,
same-file ``const`` / ``define`` / ``self::X`` declared once, and a
``$variable`` assigned exactly once in the file to a literal (never when the
file uses variable variables, ``extract`` or ``parse_str``). Anything else
leaves the parameter unknown, and an unreadable algorithm name reports
nothing. Scanned trees are attacker-authored: symlinks are never followed,
only regular files up to ``MAX_FILE_BYTES`` are read, bracket walks are
linear, and a detection carries no source text beyond its ``evidence``
(always a rule symbol or key) and table-derived or small-integer parameters.
"""
from __future__ import annotations

import bisect
import hashlib
import json
import re
from collections.abc import Callable
from pathlib import Path

from .clike import Token
from .clike_context import Context
from .common import ASSET_TYPES, FAMILIES, MAX_FILE_BYTES, PRIMITIVES, finalize, run_file, walk
from .lex_php import tokenize

DETECTOR = "zagware:php"

_RULES_PATH = Path(__file__).with_name("rules") / "php.json"

_FIELDS = ("asset_type", "primitive", "family", "parameter", "mode", "oid")
_RULE_ID = re.compile(r"ZCB-PHP-\d{4}\Z")
_FUNC_SYMBOL = re.compile(r"[a-z_][a-z0-9_]*\Z")
_CLASS = r"[A-Za-z_][A-Za-z0-9_]*(?:\\[A-Za-z_][A-Za-z0-9_]*)*"
_STATIC_SYMBOL = re.compile(_CLASS + r"::[A-Za-z_][A-Za-z0-9_]*\Z")
_NEW_SYMBOL = re.compile(r"new " + _CLASS + r"\Z")
_NON_ALNUM = re.compile(r"[^a-z0-9]")
_OPEN_TAG = re.compile(rb"<\?(?:php|=)", re.IGNORECASE)
_PHP_TAG = re.compile(rb"<\?php", re.IGNORECASE)
# Literal ints accepted as parameters (key sizes); bigger ones are not sizes.
_MAX_INT_PARAM = 1_000_000
_MAX_STR_LITERAL = 64
# One argument cannot fan out into more detections than this (arrays, OR-ed flags).
_MAX_ELEMENTS = 64
_EXTENSIONS = (".php", ".phtml", ".inc")
# Digest calls whose MD5 / SHA-1 value the non-security heuristic follows
# (docs/cbom/classification.md §Non-security hashing); never HMAC, KDF or signatures.
_DIGEST_CALLS = frozenset(("md5", "md5_file", "sha1", "sha1_file", "hash", "hash_file", "hash_init",
                           "openssl_digest"))
_CONTEXT_FAMILIES = frozenset(("MD5", "SHA-1"))

_OPEN = frozenset("([{")
_CLOSE_OF = {")": "(", "]": "[", "}": "{"}
_LITERAL_WORDS = frozenset(("null", "true", "false"))
_CLASS_WORDS = frozenset(("class", "interface", "trait", "enum"))
_RELATIVE_CLASSES = frozenset(("self", "static", "parent"))
_COMPOUND_ASSIGN = frozenset(".+-*/%|&^")
_STATEMENT_START = frozenset(";{}")
_ABSENT = object()
_UNREADABLE = object()


def _norm(text: str) -> str:
    return _NON_ALNUM.sub("", text.lower())


def _accept(name: str) -> bool:
    return name.lower().endswith(_EXTENSIONS)


def _int_literal(text: str) -> int | None:
    """Value of a PHP integer literal (decimal, 0x, 0b, 0o / leading-0 octal)."""
    t = text.replace("_", "").lower()
    try:
        if t.startswith("0x"):
            return int(t[2:], 16)
        if t.startswith("0b"):
            return int(t[2:], 2)
        if t.startswith("0o"):
            return int(t[2:], 8)
        if len(t) > 1 and t.startswith("0"):
            return int(t[1:], 8)
        return int(t)
    except ValueError:
        return None


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------

class _Table:
    __slots__ = ("entries", "strings", "symbols", "patterns", "prefixes", "_spec", "_name")

    def __init__(self, name: str, spec: dict) -> None:
        self._name = name
        self._spec = spec
        self.entries: dict[str, dict] = spec["entries"]
        self.strings: dict[str, str] = spec.get("strings", {})
        self.symbols: dict[str, str] = spec.get("symbols", {})
        self.patterns: list[tuple[re.Pattern[str], dict, list[tuple]]] = []
        self.prefixes: list[tuple[re.Pattern[str], dict]] = []
        for key in (*self.entries, *self.strings):
            if _norm(key) != key:
                raise ValueError(f"table {name}: key {key!r} is not normalised")
        for mapping in (self.strings, self.symbols):
            for key, target in mapping.items():
                if target not in self.entries:
                    raise ValueError(f"table {name}: {key!r} -> unknown entry {target!r}")
        for key, entry in self.entries.items():
            _check_entry(f"table {name}: entry {key!r}", entry)
        for p in spec.get("prefixes", ()):
            if p.get("entry") not in self.entries:
                raise ValueError(f"table {name}: prefix {p.get('regex')!r} -> unknown entry")
            self.prefixes.append((re.compile(p["regex"]), self.entries[p["entry"]]))

    def link(self, tables: dict[str, _Table]) -> None:
        """Compile the patterns, whose groups may name other tables."""
        for p in self._spec.get("patterns", ()):
            where = f"table {self._name}: pattern {p['regex']!r}"
            regex = re.compile(p["regex"])
            base = dict(p["base"])
            _check_entry(where, base)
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

    def fields(self) -> set[str]:
        """Fields every entry this table can return carries."""
        sets = [set(e) for e in self.entries.values()] + [set(b) for _, b, _ in self.patterns]
        return set.intersection(*sets) if sets else set()

    def by_string(self, key: str) -> dict | None:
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

    def by_symbol(self, symbol: str) -> dict | None:
        target = self.symbols.get(symbol)
        return None if target is None else self.entries[target]

    def by_prefix(self, raw: str) -> dict | None:
        for regex, entry in self.prefixes:
            if regex.match(raw):
                return entry
        return None


def _check_entry(where: str, entry: dict) -> None:
    if entry.get("family", "JWT-none") not in FAMILIES:
        raise ValueError(f"{where}: family not in vocabulary")
    if entry.get("primitive", "other") not in PRIMITIVES:
        raise ValueError(f"{where}: primitive not recognised")


def _fields(rule_id: str, spec: list | dict, table: _Table | None) -> dict[str, str]:
    fields = {f: f for f in spec} if isinstance(spec, list) else dict(spec)
    available = table.fields() if table is not None else {"value"}
    for target, source in fields.items():
        if target not in _FIELDS:
            raise ValueError(f"{rule_id}: cannot set field {target!r}")
        if source not in available:
            raise ValueError(f"{rule_id}: entries lack field {source!r}")
    return fields


def _literal_entry(value: object, table: _Table | None) -> dict | None:
    """Table entry (or {"value": ...} without a table) for a literal, else None."""
    if type(value) is int:
        if not 0 < value <= _MAX_INT_PARAM:
            return None
        key = str(value)
        return {"value": key} if table is None else table.by_string(key)
    if type(value) is str and table is not None and len(value) <= _MAX_STR_LITERAL:
        return table.by_string(_norm(value))
    return None


class _Arg:
    __slots__ = ("pos", "name", "key", "table", "fields", "default", "when", "prefix", "row_key")

    def __init__(self, rule_id: str, spec: dict, tables: dict[str, _Table]) -> None:
        self.pos: int = spec["pos"]
        if type(self.pos) is not int or self.pos < 0:
            raise ValueError(f"{rule_id}: argument needs a non-negative pos")
        self.name: str | None = spec.get("name")
        self.key: str | None = spec.get("key")
        table = spec.get("table")
        if table is not None and table not in tables:
            raise ValueError(f"{rule_id}: unknown table {table!r}")
        self.table: _Table | None = tables[table] if table else None
        self.fields = _fields(rule_id, spec["fields"], self.table)
        self.prefix: bool = spec.get("prefix", False) is True
        if self.prefix and (self.table is None or not self.table.prefixes):
            raise ValueError(f"{rule_id}: a prefix argument needs a table with prefixes")
        # Resolve through an algorithm table's row keys ('RS256' => [...]) instead of its values.
        self.row_key: bool = spec.get("row_key", False) is True
        if self.row_key and (self.table is None or self.prefix):
            raise ValueError(f"{rule_id}: a row_key argument needs a table and no prefix")
        self.default = None
        if "default" in spec:
            d = spec["default"]
            self.default = _literal_entry(d, self.table)
            if self.default is None and type(d) is str and self.table is not None:
                self.default = self.table.by_symbol(d)
            if self.default is None:
                raise ValueError(f"{rule_id}: default {d!r} does not resolve")
        self.when: frozenset[str] | None = None
        if "when_family" in spec:
            self.when = frozenset(spec["when_family"])
            if not self.when or not self.when <= FAMILIES:
                raise ValueError(f"{rule_id}: when_family outside the vocabulary")


class _Cond:
    __slots__ = ("pos", "name", "values")

    def __init__(self, rule_id: str, spec: dict) -> None:
        self.pos: int = spec["pos"]
        if type(self.pos) is not int or self.pos < 0:
            raise ValueError(f"{rule_id}: condition needs a non-negative pos")
        self.name: str | None = spec.get("name")
        values = spec.get("is")
        if not values or not all(isinstance(v, str) and v for v in values):
            raise ValueError(f"{rule_id}: condition needs 'is' strings")
        self.values = frozenset(values)


class _Rule:
    __slots__ = ("id", "on", "positions", "keys", "base", "self_table", "self_fields", "args", "when", "unless",
                 "file", "with_keys")

    def __init__(self, spec: dict, tables: dict[str, _Table]) -> None:
        rid = spec.get("id", "")
        if not _RULE_ID.match(rid) or not spec.get("note"):
            raise ValueError(f"rule {rid!r}: needs a ZCB-PHP-NNNN id and a note")
        self.id: str = rid
        self.on: str = spec.get("on", "call")
        if self.on not in ("call", "key", "const"):
            raise ValueError(f"{rid}: 'on' must be call, key or const")
        self.positions: dict[str, tuple[int, ...]] = {}
        self.keys: dict[str, str] = {}
        # Key rules only: the file (repo-relative path suffix) and the sibling
        # keys the array literal returned by the file must have.
        self.file: str | None = spec.get("file")
        self.with_keys: tuple[str, ...] = tuple(spec.get("with_keys", ()))
        if (self.file is not None or self.with_keys) and self.on != "key":
            raise ValueError(f"{rid}: file / with_keys need a key rule")
        if self.with_keys and self.file is None:
            raise ValueError(f"{rid}: with_keys needs a file")
        if self.on == "key":
            self.keys = spec.get("keys") or {}
            if not self.keys or "symbols" in spec:
                raise ValueError(f"{rid}: a key rule needs keys and no symbols")
        else:
            symbols = spec.get("symbols")
            if not symbols or "keys" in spec:
                raise ValueError(f"{rid}: needs symbols")
            if isinstance(symbols, dict):
                self.positions = {s: tuple(p) for s, p in symbols.items()}
            else:
                if len(set(symbols)) != len(symbols):
                    raise ValueError(f"{rid}: duplicate symbol")
                self.positions = {s: (0,) for s in symbols}
            if any(not p or any(type(x) is not int or x < 0 for x in p) for p in self.positions.values()):
                raise ValueError(f"{rid}: bad argument positions")
            for symbol in self.positions:
                if self.on == "const":
                    if not _STATIC_SYMBOL.match(symbol) or isinstance(symbols, dict):
                        raise ValueError(f"{rid}: a const rule needs Class::CONSTANT symbols")
                elif not (_FUNC_SYMBOL.match(symbol) or _STATIC_SYMBOL.match(symbol) or _NEW_SYMBOL.match(symbol)):
                    raise ValueError(f"{rid}: malformed symbol {symbol!r}")
        self.base = {f: spec.get(f, "") for f in _FIELDS}
        if self.base["asset_type"] not in ASSET_TYPES:
            raise ValueError(f"{rid}: bad asset_type")
        self.self_table: _Table | None = None
        self.self_fields: dict[str, str] = {}
        if "self" in spec:
            if spec["self"].get("table") not in tables:
                raise ValueError(f"{rid}: unknown self table")
            self.self_table = tables[spec["self"]["table"]]
            self.self_fields = _fields(rid, spec["self"]["fields"], self.self_table)
            for symbol in self.positions:
                if self.self_table.by_symbol(symbol) is None:
                    raise ValueError(f"{rid}: symbol {symbol} missing from its self table")
        self.args = [_Arg(rid, a, tables) for a in spec.get("args", ())]
        self.when = [_Cond(rid, c) for c in spec.get("when_arg", ())]
        self.unless = [_Cond(rid, c) for c in spec.get("unless_arg", ())]
        sets_family = "family" in self.self_fields or any("family" in a.fields for a in self.args)
        if self.base["family"]:
            if self.base["family"] not in FAMILIES:
                raise ValueError(f"{rid}: family not in vocabulary")
        elif not sets_family:
            raise ValueError(f"{rid}: no family and nothing extracts one")
        if self.base["primitive"] and self.base["primitive"] not in PRIMITIVES:
            raise ValueError(f"{rid}: primitive not recognised")


class _Rules:
    def __init__(self) -> None:
        raw = _RULES_PATH.read_bytes()
        doc = json.loads(raw)
        self.version = hashlib.sha256(raw).hexdigest()[:12]
        tables = {name: _Table(name, spec) for name, spec in doc["tables"].items()}
        for table in tables.values():
            table.link(tables)
        # lower-cased symbol -> [(rule, symbol as written, argument offsets)]
        self.calls: dict[str, list[tuple[_Rule, str, tuple[int, ...]]]] = {}
        self.keys: dict[str, list[tuple[_Rule, str]]] = {}
        # lower-cased Class::CONSTANT -> [(rule, symbol as written, offsets)]
        self.consts: dict[str, list[tuple[_Rule, str, tuple[int, ...]]]] = {}
        seen_ids: set[str] = set()
        words: set[str] = set()
        for spec in doc["rules"]:
            rule = _Rule(spec, tables)
            if rule.id in seen_ids:
                raise ValueError(f"duplicate rule id {rule.id}")
            seen_ids.add(rule.id)
            for symbol, offsets in rule.positions.items():
                target = self.consts if rule.on == "const" else self.calls
                target.setdefault(symbol.lower(), []).append((rule, symbol, offsets))
                if _FUNC_SYMBOL.match(symbol):
                    words.add(symbol)
                else:
                    # A class only resolves to Vendor\... if the file names its
                    # root (use statement, namespace or qualified name).
                    words.add(symbol.removeprefix("new ").split("\\")[0])
            for key, evidence in rule.keys.items():
                self.keys.setdefault(key, []).append((rule, evidence))
                words.add(key)
        self.prefilter = re.compile(
            rb"(?i)\b(?:" + b"|".join(re.escape(w.encode()) for w in sorted(words, key=len, reverse=True)) + rb")\b")


_R = _Rules()
RULES_VERSION = _R.version


# --------------------------------------------------------------------------
# One file
# --------------------------------------------------------------------------

class _File:
    """Tokens, bracket pairs, namespaces, imports and declarations of one file."""

    def __init__(self, src: str, file_path: str) -> None:
        toks = tokenize(src)
        last = toks[-1].line if toks else 1
        self.n = len(toks)
        # Sentinels: lookahead (and toks[-1] lookbehind) never needs a bounds check.
        self.toks: list[Token] = toks + [Token("eof", "", last)] * 8
        self.pair = self._pairs()
        self.file_path = file_path
        self.seg_starts: list[int] = [0]
        self.seg_ns: list[str] = [""]
        self.class_alias: list[dict[str, str]] = [{}]
        self.func_alias: list[dict[str, str]] = [{}]
        self.const_alias: list[dict[str, str]] = [{}]
        self.member: set[int] = set()
        self.user_funcs: set[tuple[str, str]] = set()
        self.const_count: dict[str, int] = {}
        self.const_vals: dict[str, tuple[int, int]] = {}
        self.var_binds: dict[str, int] = {}
        self.var_vals: dict[str, tuple[int, int]] = {}
        self.var_bad: set[str] = set()
        self.vars_ok = True
        self.ends: list[int] | None = None  # _value_end's table, built on first use
        self.filtered: set[str] = set()  # variables whose value is an apply_filters default
        self.props: dict[str, list] | None = None  # _properties' table, built on first use
        self.bodies: dict[str, list[int]] | None = None  # function name -> params ( , built on first use
        self.tables: dict[tuple[int, str], object] = {}  # _table_binds memo
        self.out: list[dict] = []
        self.ctx: Context | None = None  # function scopes and the non-security heuristic, built on first use

    def _pairs(self) -> list[int]:
        toks = self.toks
        pair = [-1] * len(toks)
        stack: list[int] = []
        for i in range(self.n):
            t = toks[i]
            if t.kind != "punct":
                continue
            v = t.value
            if v in _OPEN:
                stack.append(i)
            elif v in _CLOSE_OF and stack and toks[stack[-1]].value == _CLOSE_OF[v]:
                o = stack.pop()
                pair[o] = i
                pair[i] = o
        return pair

    # ---- token helpers ---------------------------------------------------

    def _is(self, i: int, value: str) -> bool:
        t = self.toks[i]
        return t.kind == "punct" and t.value == value

    def _word(self, i: int) -> str:
        """Lower-cased plain identifier at i ('' for anything else)."""
        t = self.toks[i]
        return t.value.lower() if t.kind == "ident" and not t.value.startswith("$") else ""

    def _punct(self, i: int) -> str:
        t = self.toks[i]
        return t.value if t.kind == "punct" else ""

    def _member_access(self, i: int) -> bool:
        """True if the token at i follows ``->``, ``?->`` or ``::``."""
        return i >= 2 and ((self._is(i - 1, ">") and self._is(i - 2, "-"))
                           or (self._is(i - 1, ":") and self._is(i - 2, ":")))

    def _items(self, open_i: int) -> list[tuple[int, int]]:
        """Comma-separated [start, end) ranges inside a bracket pair, walking
        only its top level (nested brackets are jumped over)."""
        close = self.pair[open_i]
        if close < 0:
            return []
        toks, pair = self.toks, self.pair
        items: list[tuple[int, int]] = []
        s = j = open_i + 1
        while j < close:
            t = toks[j]
            if t.kind == "punct":
                if t.value in _OPEN and pair[j] > j:
                    j = pair[j] + 1
                    continue
                if t.value == ",":
                    items.append((s, j))
                    s = j + 1
            j += 1
        if s < close:
            items.append((s, close))
        return items

    def _value_end(self, j: int) -> int:
        """End of the expression starting at j: the first depth-0 ``, ; ) ] }``.

        Answered from a table built in one backward pass, so a file of
        unclosed brackets costs O(n), not a walk to EOF per value."""
        if j >= self.n:
            return j
        ends = self.ends
        if ends is None:
            toks, pair, n = self.toks, self.pair, self.n
            ends = self.ends = [n] * (n + 1)
            for k in range(n - 1, -1, -1):
                t = toks[k]
                if t.kind == "punct":
                    if t.value in _OPEN and pair[k] > k:
                        ends[k] = ends[pair[k] + 1]
                        continue
                    if t.value in ",;)]}":
                        ends[k] = k
                        continue
                ends[k] = ends[k + 1]
        return ends[j]

    def _seg(self, i: int) -> int:
        return bisect.bisect_right(self.seg_starts, i) - 1

    def _vars_in(self, s: int, e: int) -> None:
        toks = self.toks
        for j in range(s, e):
            if toks[j].kind == "ident" and toks[j].value.startswith("$"):
                self.var_bad.add(toks[j].value)

    # ---- pass 1: structure -------------------------------------------------

    def structure_pass(self) -> None:
        self._namespaces()
        self._classes()
        toks = self.toks
        for i in range(self.n):
            t = toks[i]
            if t.kind == "punct":
                if t.value == "$":
                    self.vars_ok = False  # variable variables: $$x, ${'x'}
                elif t.value == "=" and self._plain_assign(i):
                    self._destructuring(i)
                continue
            if t.kind != "ident":
                continue
            v = t.value
            if v.startswith("$"):
                self._variable(i)
                continue
            word = v.lower()
            if self._member_access(i):
                continue
            if word == "use" and i not in self.member and (i == 0 or toks[i - 1].kind == "punct"
                                                           and toks[i - 1].value in _STATEMENT_START):
                self._use(i)
            elif word in ("function", "fn"):
                self._function(i)
            elif word == "const" and self._word(i - 1) != "use":
                self._const(i)
            elif word == "define" and self._is(i + 1, "(") and self._word(i - 1) not in ("function", "new"):
                self._define(i + 1)
            elif word in ("extract", "parse_str") and self._is(i + 1, "("):
                self.vars_ok = False
            elif word in ("global", "static") and toks[i + 1].kind == "ident" and toks[i + 1].value.startswith("$"):
                self._vars_in(i + 1, self._value_end(i + 1))
            elif word in ("foreach", "catch") and self._is(i + 1, "(") and self.pair[i + 1] > 0:
                start = i + 2
                if word == "foreach":
                    start = next((j for j in range(i + 2, self.pair[i + 1]) if self._word(j) == "as"),
                                 self.pair[i + 1])
                self._vars_in(start, self.pair[i + 1])
        if any(name == "apply_filters" for _, name in self.user_funcs):
            for name in self.filtered:
                self.var_vals.pop(name, None)  # the file defines its own apply_filters

    def _namespaces(self) -> None:
        toks = self.toks
        for i in range(self.n):
            if self._word(i) != "namespace" or self._member_access(i):
                continue
            if i > 0 and not (toks[i - 1].kind == "punct" and toks[i - 1].value in _STATEMENT_START):
                continue
            k = i + 1
            name = ""
            if toks[k].kind == "ident" and not toks[k].value.startswith(("$", "\\")):
                name = toks[k].value
                k += 1
            if self._is(k, ";") and name:
                self._new_segment(i, name)
            elif self._is(k, "{"):
                self._new_segment(i, name)
                close = self.pair[k]
                if close > 0:
                    self._new_segment(close + 1, "")

    def _new_segment(self, start: int, name: str) -> None:
        if start < self.seg_starts[-1]:
            return
        if start == self.seg_starts[-1]:
            self.seg_ns[-1] = name  # the namespace statement opens the file
            return
        self.seg_starts.append(start)
        self.seg_ns.append(name)
        self.class_alias.append({})
        self.func_alias.append({})
        self.const_alias.append({})

    def _classes(self) -> None:
        """Mark the member-level tokens of every class-like body."""
        toks, pair = self.toks, self.pair
        for i in range(self.n):
            word = self._word(i)
            if word not in _CLASS_WORDS or self._member_access(i):
                continue
            nxt = toks[i + 1]
            if word == "enum" and (nxt.kind != "ident" or nxt.value.startswith("$")):
                continue
            j = i + 1
            for _ in range(256):
                t = toks[j]
                if t.kind == "eof" or (t.kind == "punct" and t.value == ";"):
                    j = -1
                    break
                if t.kind == "punct" and t.value == "(" and pair[j] > j:
                    j = pair[j] + 1
                    continue
                if t.kind == "punct" and t.value == "{":
                    break
                j += 1
            else:
                j = -1
            if j < 0 or pair[j] < 0:
                continue
            k, close = j + 1, pair[j]
            while k < close:
                self.member.add(k)
                if toks[k].kind == "punct" and toks[k].value in _OPEN and pair[k] > k:
                    k = pair[k] + 1
                    continue
                k += 1

    def _use(self, i: int) -> None:
        toks = self.toks
        seg = self._seg(i)
        k = i + 1
        kind = "class"
        if self._word(k) in ("function", "const"):
            kind = self._word(k)
            k += 1
        for _ in range(256):
            t = toks[k]
            if t.kind != "ident" or t.value.startswith("$"):
                return
            name = t.value.lstrip("\\")
            if self._is(k + 1, "\\") and self._is(k + 2, "{") and self.pair[k + 2] > 0:
                for a, b in self._items(k + 2):
                    item_kind = kind
                    if self._word(a) in ("function", "const") and b - a >= 2:
                        item_kind = self._word(a)
                        a += 1
                    if toks[a].kind != "ident" or toks[a].value.startswith("$"):
                        continue
                    full = name + "\\" + toks[a].value.lstrip("\\")
                    alias = toks[a + 2].value if b - a >= 3 and self._word(a + 1) == "as" else full.rsplit("\\", 1)[-1]
                    self._alias(seg, item_kind, alias, full)
                k = self.pair[k + 2] + 1
            else:
                alias = name.rsplit("\\", 1)[-1]
                if self._word(k + 1) == "as" and toks[k + 2].kind == "ident":
                    alias = toks[k + 2].value
                    k += 3
                else:
                    k += 1
                self._alias(seg, kind, alias, name)
            if not self._is(k, ","):
                return
            k += 1

    def _alias(self, seg: int, kind: str, alias: str, full: str) -> None:
        if kind == "function":
            self.func_alias[seg][alias.lower()] = full
        elif kind == "const":
            self.const_alias[seg][alias] = full
        else:
            self.class_alias[seg][alias.lower()] = full

    def _function(self, i: int) -> None:
        toks = self.toks
        k = i + 1
        if self._is(k, "&"):
            k += 1
        if toks[k].kind == "ident" and not toks[k].value.startswith("$") and self._is(k + 1, "("):
            if self._word(i) == "function" and i not in self.member:
                self.user_funcs.add((self.seg_ns[self._seg(i)].lower(), toks[k].value.lower()))
            k += 1
        if self._is(k, "(") and self.pair[k] > k:
            self._vars_in(k + 1, self.pair[k])

    def _const(self, i: int) -> None:
        toks = self.toks
        end = self._value_end(i + 1)
        while True:
            # const [type] NAME = value, NAME2 = value2;
            j = i + 1
            while j < end and not self._is(j, "="):
                j += 1
            if j >= end or toks[j - 1].kind != "ident":
                return
            name = toks[j - 1].value
            vend = self._value_end(j + 1)
            self._declare(name, j + 1, vend)
            if not self._is(vend, ","):
                return
            i = vend
            end = self._value_end(vend + 1)

    def _define(self, open_i: int) -> None:
        items = self._items(open_i)
        if len(items) >= 2 and items[0][1] - items[0][0] == 1 and self.toks[items[0][0]].kind == "string":
            self._declare(self.toks[items[0][0]].value.lstrip("\\"), *items[1])

    def _declare(self, name: str, s: int, e: int) -> None:
        self.const_count[name] = self.const_count.get(name, 0) + 1
        if self._clean_value(s, e):
            self.const_vals[name] = (s, e)

    def _clean_value(self, s: int, e: int) -> bool:
        """A single literal token, or exactly one array literal."""
        t = self.toks[s]
        if e - s == 1:
            return t.kind in ("string", "number") or (t.kind == "ident" and not t.value.startswith("$"))
        return self._array_bounds(s, e)

    def _array_bounds(self, s: int, e: int) -> bool:
        if self._is(s, "[") and self.pair[s] == e - 1:
            return True
        return self._word(s) == "array" and self._is(s + 1, "(") and self.pair[s + 1] == e - 1

    def _plain_assign(self, i: int) -> bool:
        """'=' at i is an assignment (not ==, =>, <=, >=, !=, or part of a compound op)."""
        nxt = self.toks[i + 1]
        if nxt.kind == "punct" and nxt.value in "=>":
            return False
        prev = self.toks[i - 1] if i else None
        return not (prev is not None and prev.kind == "punct" and prev.value in "=!<>" + "".join(_COMPOUND_ASSIGN) + "?")

    def _variable(self, i: int) -> None:
        toks, pair = self.toks, self.pair
        name = toks[i].value
        if name == "$this":
            return
        if i in self.member or (i and self._is(i - 1, "&")):
            self.var_bad.add(name)
            return
        if i >= 2 and toks[i - 1].kind == "punct" and toks[i - 1].value in "+-" and self._is(i - 2, toks[i - 1].value):
            self.var_bad.add(name)  # ++$x / --$x
            return
        j = i + 1
        while self._is(j, "[") and pair[j] > j:
            j = pair[j] + 1
        t = toks[j]
        if t.kind != "punct":
            return
        v = t.value
        if v == "=" and self._plain_assign(j):
            self.var_binds[name] = self.var_binds.get(name, 0) + 1
            end = self._value_end(j + 1)
            if j == i + 1 and self._is(end, ";"):
                if self._clean_value(j + 1, end):
                    self.var_vals[name] = (j + 1, end)
                elif self._word(j + 1) == "apply_filters" and self._is(j + 2, "(") and self.pair[j + 2] == end - 1:
                    # WordPress: $x = apply_filters('hook', DEFAULT, ...) is DEFAULT
                    # unless a plugin hooks it; the default is what core uses.
                    items = self._items(j + 2)
                    if (len(items) >= 2 and items[0][1] - items[0][0] == 1 and toks[items[0][0]].kind == "string"
                            and self._clean_value(*items[1])):
                        self.var_vals[name] = items[1]
                        self.filtered.add(name)
            return
        nxt = toks[j + 1]
        if nxt.kind != "punct":
            return
        if (v in _COMPOUND_ASSIGN and nxt.value == "=") or (v in "+-" and nxt.value == v) \
                or (v in "*?<>" and nxt.value == v and self._is(j + 2, "=")):
            self.var_bad.add(name)

    def _destructuring(self, i: int) -> None:
        """``[$a, $b] = …`` and ``list($a, $b) = …`` bind every variable inside."""
        if i == 0:
            return
        prev = self.toks[i - 1]
        if prev.kind != "punct" or prev.value not in "])":
            return
        o = self.pair[i - 1]
        if o < 0:
            return
        if prev.value == "]":
            before = self.toks[o - 1] if o else None
            if before is not None and (before.kind in ("ident", "string") or
                                       (before.kind == "punct" and before.value in ")]}")):
                return  # an index ($a[0] = …), handled by _variable
        elif self._word(o - 1) != "list":
            return
        self._vars_in(o, i)

    # ---- name resolution ---------------------------------------------------

    def _func_symbol(self, i: int) -> str | None:
        """Lower-cased global function name a call at i resolves to, or None."""
        raw = self.toks[i].value
        seg = self._seg(i)
        ns = self.seg_ns[seg]
        if raw.startswith("\\"):
            fq = raw[1:]
        else:
            low = raw.lower()
            if low.startswith("namespace\\"):
                return None if ns else raw[10:].lower() if "\\" not in raw[10:] else None
            if "\\" in raw:
                return None  # Foo\bar() is never a global function
            target = self.func_alias[seg].get(low)
            if target is not None:
                fq = target.lstrip("\\")
            elif (ns.lower(), low) in self.user_funcs:
                return None
            else:
                fq = raw
        return None if "\\" in fq else fq.lower()

    def _class_name(self, i: int) -> str | None:
        """Fully-qualified class name at i (no leading backslash), or None."""
        raw = self.toks[i].value
        if raw.startswith("\\"):
            return raw[1:]
        low = raw.lower()
        if low in _RELATIVE_CLASSES:
            return None
        seg = self._seg(i)
        ns = self.seg_ns[seg]
        if low.startswith("namespace\\"):
            raw = raw[10:]
        else:
            first, sep, rest = raw.partition("\\")
            target = self.class_alias[seg].get(first.lower())
            if target is not None:
                return target + sep + rest
        return ns + "\\" + raw if ns else raw

    def _const_name(self, i: int) -> str:
        raw = self.toks[i].value
        if raw.startswith("\\"):
            return raw[1:]
        if raw.lower() in _LITERAL_WORDS:
            return raw.lower()
        return self.const_alias[self._seg(i)].get(raw, raw)

    # ---- values ------------------------------------------------------------

    def _deref(self, s: int, e: int) -> tuple[int, int]:
        """Drop wrapping parentheses; follow a once-assigned $variable or a
        once-declared constant (``NAME``, ``self::NAME``, ``static::NAME``)."""
        toks = self.toks
        for _ in range(6):
            if e - s > 1 and self._is(s, "(") and self.pair[s] == e - 1:
                s, e = s + 1, e - 1
                continue
            name = None
            if e - s == 1 and toks[s].kind == "ident":
                v = toks[s].value
                if v.startswith("$"):
                    if (self.vars_ok and v not in self.var_bad and self.var_binds.get(v) == 1
                            and v in self.var_vals):
                        s, e = self.var_vals[v]
                        continue
                    break
                name = v.lstrip("\\")
            elif e - s == 4 and self._word(s) in ("self", "static") and self._is(s + 1, ":") \
                    and self._is(s + 2, ":") and toks[s + 3].kind == "ident":
                name = toks[s + 3].value
            if name is not None and self.const_count.get(name) == 1 and name in self.const_vals:
                s, e = self.const_vals[name]
                continue
            break
        return s, e

    def _array(self, s: int, e: int) -> tuple[dict[str, tuple[int, int]], list[tuple[int, int]], bool] | None:
        """``[k => v, v2]`` / ``array(…)`` -> ({key: value range}, value ranges,
        has_spread), shallow. None if [s, e) is not exactly one array literal."""
        if not self._array_bounds(s, e):
            return None
        toks = self.toks
        open_i = s if self._is(s, "[") else s + 1
        keyed: dict[str, tuple[int, int]] = {}
        values: list[tuple[int, int]] = []
        spread = False
        for a, b in self._items(open_i):
            if self._is(a, ".") and self._is(a + 1, ".") and self._is(a + 2, "."):
                spread = True
                continue
            arrow = -1
            j = a
            while j < b - 1:
                t = toks[j]
                if t.kind == "punct" and t.value in _OPEN and self.pair[j] > j:
                    j = self.pair[j] + 1
                    continue
                if t.kind == "punct" and t.value == "=" and self._is(j + 1, ">"):
                    arrow = j
                    break
                j += 1
            if arrow < 0:
                values.append((a, b))
                continue
            values.append((arrow + 2, b))
            ks, ke = self._deref(a, arrow)
            key = toks[ks]
            if ke - ks == 1:
                if key.kind == "string":
                    keyed.setdefault(key.value, (arrow + 2, b))
                elif key.kind == "ident" and not key.value.startswith("$"):
                    keyed.setdefault(self._const_name(ks), (arrow + 2, b))
        return keyed, values, spread

    def _entries(self, s: int, e: int, table: _Table | None, prefix: bool, depth: int = 0,
                 row_key: bool = False) -> list[dict]:
        """Table entries (or {"value": n}) the value [s, e) resolves to. With
        ``row_key``, only an algorithm-table row's key counts (see _table_rows)."""
        s, e = self._deref(s, e)
        if s >= e or depth > 3:
            return []
        toks = self.toks
        t = toks[s]
        if prefix:
            # The leading literal of 'tlsv1.0://' . $host or '$2y$10$' . $salt,
            # or of what a same-file salt builder returns.
            lead = t.value if t.kind == "string" and (e - s == 1 or self._is(s + 1, ".")) else None
            if lead is None:
                lead = self._builder_prefix(s, e)
            entry = table.by_prefix(lead) if lead is not None and table is not None else None
            return [] if entry is None else [entry]
        if e - s == 1 and t.kind == "ident" and t.value.startswith("$") and depth == 0:
            rows = self._table_rows(s)
            if rows is not None:
                out: list[dict] = []
                for key, (a, b) in rows:
                    if not row_key:
                        out.extend(self._entries(a, b, table, False, depth + 1))
                    elif key is not None:
                        entry = _literal_entry(key, table)
                        if entry is not None:
                            out.append(entry)
                return out
        if row_key:
            return []
        arr = self._array(s, e)
        if arr is not None:
            out: list[dict] = []
            for a, b in arr[1][:_MAX_ELEMENTS]:
                out.extend(self._entries(a, b, table, False, depth + 1))
            return out
        if e - s > 1:
            # OR-ed flags: A | B | C (|| is not a flag union).
            parts: list[tuple[int, int]] = []
            p = j = s
            while j < e:
                tj = toks[j]
                if tj.kind == "punct":
                    if tj.value in _OPEN and self.pair[j] > j:
                        j = self.pair[j] + 1
                        continue
                    if tj.value == "|":
                        if self._is(j + 1, "|") or self._is(j - 1, "|"):
                            return []
                        parts.append((p, j))
                        p = j + 1
                j += 1
            if not parts:
                return []
            parts.append((p, e))
            out = []
            for a, b in parts[:_MAX_ELEMENTS]:
                if b - a == 1:
                    out.extend(self._entries(a, b, table, False, depth + 1))
            return out
        if t.kind == "string":
            entry = _literal_entry(t.value, table)
        elif t.kind == "number":
            value = _int_literal(t.value)
            entry = None if value is None else _literal_entry(value, table)
        elif t.kind == "ident" and not t.value.startswith("$") and table is not None:
            entry = table.by_symbol(self._const_name(s))
        else:
            entry = None
        return [] if entry is None else [entry]

    # ---- algorithm tables and salt builders ------------------------------------

    def _context(self) -> Context:
        if self.ctx is None:
            self.ctx = Context(self.toks, "php", self.pair, self.n)
        return self.ctx

    def _write_after(self, j: int) -> bool:
        """True if the operand ending before j is written: ``=``, a compound
        assignment or ``++`` / ``--`` (after any ``[...]`` indexes)."""
        while self._is(j, "[") and self.pair[j] > j:
            j = self.pair[j] + 1
        t, nxt = self.toks[j], self.toks[j + 1]
        if t.kind != "punct":
            return False
        v = t.value
        if v == "=":
            return self._plain_assign(j)
        return nxt.kind == "punct" and ((v in _COMPOUND_ASSIGN and nxt.value == "=") or (v in "+-" and nxt.value == v)
                                        or (v in "*?<>" and nxt.value == v and self._is(j + 2, "=")))

    def _properties(self) -> dict[str, list]:
        """Class property name -> [declarations, array-literal default or None,
        written anywhere in the file (``self::$p =``, ``$this->p[] =``, ...)]."""
        if self.props is None:
            props: dict[str, list] = {}
            toks = self.toks
            for i in range(self.n):
                t = toks[i]
                if t.kind != "ident":
                    continue
                if i in self.member and t.value.startswith("$"):
                    p = props.setdefault(t.value[1:], [0, None, False])
                    p[0] += 1
                    if self._plain_assign(i + 1):
                        end = self._value_end(i + 2)
                        if self._array_bounds(i + 2, end):
                            p[1] = (i + 2, end)
                elif self._member_access(i) and self._write_after(i + 1):
                    props.setdefault(t.value.lstrip("$"), [0, None, False])[2] = True
            self.props = props
        return self.props

    def _table_source(self, s: int, e: int) -> tuple[str, tuple[int, int]] | None:
        """``self::$T[...]``, ``static::$T[...]``, ``$this->T[...]``,
        ``self::T[...]`` or ``T[...]`` (one index) -> (table name, the array
        literal T is declared with once and never written)."""
        toks = self.toks
        if not (self._is(e - 1, "]") and 0 <= self.pair[e - 1] < e - 1):
            return None
        o = self.pair[e - 1]
        head = o - s
        word = self._word(s)
        if head == 4 and word in ("self", "static") and self._is(s + 1, ":") and self._is(s + 2, ":"):
            name = toks[s + 3].value
            if name.startswith("$"):
                return self._property_table(name[1:])
            return self._const_table(name)
        if head == 4 and toks[s].value == "$this" and self._is(s + 1, "-") and self._is(s + 2, ">") \
                and toks[s + 3].kind == "ident" and not toks[s + 3].value.startswith("$"):
            return self._property_table(toks[s + 3].value)
        if head == 1 and toks[s].kind == "ident" and not toks[s].value.startswith("$"):
            return self._const_table(self._const_name(s))
        return None

    def _property_table(self, name: str) -> tuple[str, tuple[int, int]] | None:
        p = self._properties().get(name)
        if p is None or p[0] != 1 or p[1] is None or p[2]:
            return None
        return "$" + name, p[1]

    def _const_table(self, name: str) -> tuple[str, tuple[int, int]] | None:
        if self.const_count.get(name) != 1 or name not in self.const_vals:
            return None
        s, e = self.const_vals[name]
        return (name, (s, e)) if self._array_bounds(s, e) else None

    def _table_binds(self, k: int) -> tuple[str, tuple[int, int], int | None, dict[int, str]] | None:
        """How the ``$v`` at k is bound in its function: only from one
        algorithm table, as ``$v = T[$x];`` or by position in ``list(...) =
        T[$x];`` / ``[...] = T[$x];``. -> (table name, table range, position
        or None, {position: sibling variable}). Memoised per (function, $v)."""
        if not self.vars_ok:
            return None
        ctx = self._context()
        fn = ctx.function_at(k)
        if fn is None:
            return None
        fs, body, fe = fn
        v = self.toks[k].value
        key = (fs, v)
        if key in self.tables:
            return self.tables[key]  # type: ignore[return-value]
        self.tables[key] = None
        if fe - fs > 200_000:
            return None
        toks, pair = self.toks, self.pair
        binds: list[tuple[str, tuple[int, int], int | None, dict[int, str]]] = []
        for j in range(fs, fe):
            t = toks[j]
            if t.kind != "ident" or t.value != v or self._member_access(j):
                continue
            if j < body or self._is(j - 1, "&") or self._word(j - 1) in ("global", "static", "as"):
                return None
            if self._is(j + 1, "=") and self._plain_assign(j + 1):
                end = self._value_end(j + 2)
                src = self._table_source(j + 2, end) if self._is(end, ";") else None
                if src is None:
                    return None
                binds.append((*src, None, {}))
                continue
            if self._write_after(j + 1) or (j >= 2 and self._punct(j - 1) in ("+", "-") and self._is(j - 2, self._punct(j - 1))):
                return None
            o = ctx.enclosing(j)
            if o < 0 or pair[o] <= o:
                continue
            if self._is(o, "(") and self._word(o - 1) in ("foreach", "catch", "use"):
                return None
            lhs = (self._is(o, "(") and self._word(o - 1) == "list") or (
                self._is(o, "[") and not (toks[o - 1].kind in ("ident", "string")
                                          or (toks[o - 1].kind == "punct" and toks[o - 1].value in ")]}")))
            if not (lhs and self._is(pair[o] + 1, "=") and self._plain_assign(pair[o] + 1)):
                continue  # a read
            items = self._items(o)
            pos = next((n for n, (a, b) in enumerate(items) if a == j and b == j + 1), None)
            end = self._value_end(pair[o] + 2)
            src = self._table_source(pair[o] + 2, end) if self._is(end, ";") else None
            if pos is None or src is None:
                return None
            siblings = {n: toks[a].value for n, (a, b) in enumerate(items)
                        if b - a == 1 and toks[a].kind == "ident" and toks[a].value.startswith("$")}
            binds.append((*src, pos, siblings))
        if not binds or any(b[:3] != binds[0][:3] for b in binds):
            return None
        shared = {n: s for n, s in binds[0][3].items() if all(b[3].get(n) == s for b in binds)}
        result = (*binds[0][:3], shared)
        self.tables[key] = result
        return result

    def _switch_case(self, k: int, fs: int) -> tuple[str, str] | None:
        """(subject variable, case literal) of the ``switch ($x) { case 'lit': ...``
        arm around token k, innermost first; None if k is in no such arm."""
        ctx, toks, pair = self._context(), self.toks, self.pair
        o = ctx.enclosing(k)
        while o > fs:
            if self._is(o, "{") and self._is(o - 1, ")") and 0 <= pair[o - 1] < o - 1 \
                    and self._word(pair[o - 1] - 1) == "switch":
                subject = pair[o - 1] + 1
                if o - 1 - subject != 1 or not toks[subject].value.startswith("$"):
                    return None
                label = None
                j, steps = o + 1, 0
                while j < k and steps < 20_000:
                    steps += 1
                    if self._punct(j) in _OPEN and pair[j] > j:
                        j = pair[j] + 1
                        continue
                    word = self._word(j)
                    if word == "case":
                        lit = toks[j + 1]
                        label = lit.value if lit.kind == "string" and self._is(j + 2, ":") else None
                    elif word == "default":
                        label = None
                    j += 1
                return None if label is None else (toks[subject].value, label)
            o = ctx.enclosing(o)
        return None

    def _table_rows(self, k: int) -> list[tuple[str | None, tuple[int, int]]] | None:
        """The values the ``$v`` at k can take from an algorithm table: the
        rows of a same-file array literal (a class property or constant
        declared once and never written) that ``$v`` is read from, as (row
        key, value range). Inside a ``switch`` on a sibling of the same
        ``list(...)`` (``case 'openssl':``), only the rows with that sibling
        value. None when $v is bound any other way in its function."""
        bind = self._table_binds(k)
        if bind is None:
            return None
        _, (ts, te), pos, siblings = bind
        arm = self._switch_case(k, self._context().function_at(k)[0])  # type: ignore[index]
        match_pos = None
        if arm is not None and pos is not None:
            match_pos = next((n for n, s in siblings.items() if s == arm[0] and n != pos), None)
        toks = self.toks
        open_i = ts if self._is(ts, "[") else ts + 1
        rows: list[tuple[str | None, tuple[int, int]]] = []
        for a, b in self._items(open_i)[:_MAX_ELEMENTS]:
            key = None
            if b - a >= 3 and toks[a].kind == "string" and self._is(a + 1, "=") and self._is(a + 2, ">"):
                key, a = toks[a].value, a + 3
            if pos is None:
                rows.append((key, (a, b)))
                continue
            row = self._array(a, b)
            if row is None or len(row[1]) <= max(pos, match_pos or 0):
                continue
            if match_pos is not None:
                ms, me = row[1][match_pos]
                if not (me - ms == 1 and toks[ms].kind == "string" and toks[ms].value == arm[1]):  # type: ignore[index]
                    continue
            rows.append((key, row[1][pos]))
        return rows

    def _builder_prefix(self, s: int, e: int) -> str | None:
        """The leading literal of what a same-file salt builder returns:
        ``$this->name(...)``, ``self::name(...)``, ``static::name(...)`` or
        ``name(...)`` where ``function name`` is declared once in the file and
        its body is ``$v = '<literal>';`` (first use of $v, at the top level of
        the body), then only ``$v .= ...`` appends, and one ``return $v;``."""
        toks, pair = self.toks, self.pair
        if not (self._is(e - 1, ")") and 0 <= pair[e - 1] < e - 1):
            return None
        o = pair[e - 1]
        head = o - s
        word = self._word(s)
        if head == 4 and ((word in ("self", "static") and self._is(s + 1, ":") and self._is(s + 2, ":"))
                          or (toks[s].value == "$this" and self._is(s + 1, "-") and self._is(s + 2, ">"))):
            name = self._word(s + 3)
        elif head == 1 and self._func_symbol(s) is not None:
            name = self._word(s)
        else:
            return None
        if not name:
            return None
        if self.bodies is None:
            self.bodies = {}
            for i in range(self.n):
                if self._word(i) == "function" and self._word(i + 1) and self._is(i + 2, "("):
                    self.bodies.setdefault(self._word(i + 1), []).append(i + 2)
        decls = self.bodies.get(name)
        if decls is None or len(decls) != 1:
            return None
        key = (-1, name)
        if key not in self.tables:
            self.tables[key] = self._builder(decls[0])
        return self.tables[key]  # type: ignore[return-value]

    def _builder(self, params: int) -> str | None:
        toks = self.toks
        ctx = self._context()
        fn = ctx.function_at(params)
        if fn is None or fn[0] != params:
            return None
        _, body, end = fn
        returns = [j for j in range(body, end) if self._word(j) == "return"]
        if len(returns) != 1 or any(self._word(j) in ("function", "fn") for j in range(body, end)):
            return None
        r = returns[0]
        var = toks[r + 1].value
        if not (toks[r + 1].kind == "ident" and var.startswith("$") and self._is(r + 2, ";")):
            return None
        uses = [j for j in range(params, end) if toks[j].kind == "ident" and toks[j].value == var
                and not self._member_access(j)]
        first = uses[0]
        if (first < body or ctx.enclosing(first) != body or not self._is(first + 1, "=")
                or not self._plain_assign(first + 1) or toks[first + 2].kind != "string"
                or not self._is(first + 3, ";") or self._punct(first - 1) not in (";", "{", "}")):
            return None
        for j in uses[1:]:
            if j != r + 1 and not (self._is(j + 1, ".") and self._is(j + 2, "=")):
                return None
        return toks[first + 2].value

    # ---- pass 2: rule matching -----------------------------------------------

    def match_pass(self) -> None:
        toks = self.toks
        for i in range(self.n):
            t = toks[i]
            if t.kind == "string":
                if t.value in _R.keys and self._is_key(i):
                    self._key(i, t.value)
                continue
            if t.kind != "ident" or t.value.startswith("$"):
                continue
            word = t.value.lower()
            if self._is(i + 1, "=") and self._is(i + 2, ">"):
                name = self._const_name(i)
                if name in _R.keys and self._is_key(i):
                    self._key(i, name)
                continue
            if self._member_access(i):
                continue
            if word == "new":
                cls_i = i + 1
                if toks[cls_i].kind != "ident" or toks[cls_i].value.startswith("$"):
                    continue
                fq = self._class_name(cls_i)
                if fq is None:
                    continue
                open_i = cls_i + 1 if self._is(cls_i + 1, "(") else -1
                self._call("new " + fq.lower(), open_i, t.line)
            elif self._is(i + 1, ":") and self._is(i + 2, ":") and toks[i + 3].kind == "ident" \
                    and self._is(i + 4, "("):
                if self._word(i - 1) == "new":
                    continue
                fq = self._class_name(i)
                if fq is not None:
                    self._call(fq.lower() + "::" + toks[i + 3].value.lower(), i + 4, t.line)
            elif self._is(i + 1, ":") and self._is(i + 2, ":") and toks[i + 3].kind == "ident" \
                    and not toks[i + 3].value.startswith("$") and _R.consts:
                fq = self._class_name(i)
                if fq is not None:
                    for rule, written, _ in _R.consts.get(fq.lower() + "::" + toks[i + 3].value.lower(), ()):
                        self._apply(rule, [], {}, None, 0, t.line, written)
            elif self._is(i + 1, "("):
                prev = self._word(i - 1) if i else ""
                if prev in ("function", "fn", "new", "const") or (
                        i >= 2 and self._is(i - 1, "&") and self._word(i - 2) == "function"):
                    continue
                symbol = self._func_symbol(i)
                if symbol is not None:
                    self._call(symbol, i + 1, t.line)

    def _is_key(self, i: int) -> bool:
        if not (self._is(i + 1, "=") and self._is(i + 2, ">")):
            return False
        j = i - 1
        if j >= 0 and self._is(j, "\\"):
            j -= 1
        prev = self.toks[j] if j >= 0 else None
        return prev is not None and prev.kind == "punct" and prev.value in "[(,"

    def _key(self, i: int, key: str) -> None:
        value = (i + 3, self._value_end(i + 3))
        for rule, evidence in _R.keys[key]:
            if rule.file is None or self._config_key(i, rule):
                self._apply(rule, [value], {}, None, 0, self.toks[i].line, evidence)

    def _config_key(self, i: int, rule: _Rule) -> bool:
        """The key at i is a top-level key of the array a config file returns
        (``return [...]`` outside any function), the file is ``rule.file``
        and the array also has every key in ``rule.with_keys``."""
        path = self.file_path
        if not (path == rule.file or path.endswith("/" + rule.file)):  # type: ignore[operator]
            return False
        ctx = self._context()
        o = ctx.enclosing(i)
        if o < 0 or ctx.function_at(i) is not None:
            return False
        if self._is(o, "["):
            start, ret = o, o - 1
        elif self._is(o, "(") and self._word(o - 1) == "array":
            start, ret = o - 1, o - 2
        else:
            return False
        if self._word(ret) != "return" or (ret > 0 and self._punct(ret - 1) not in (";", "{", "}")):
            return False
        arr = self._array(start, self.pair[o] + 1)
        return arr is not None and all(k in arr[0] for k in rule.with_keys)

    def _call(self, symbol: str, open_i: int, line: int) -> None:
        rules = _R.calls.get(symbol)
        if not rules or (open_i >= 0 and self.pair[open_i] < 0):
            return  # no rule, or an unbalanced call whose arguments cannot be read
        positional: list[tuple[int, int]] = []
        named: dict[str, tuple[int, int]] = {}
        spread: int | None = None
        if open_i >= 0:
            toks = self.toks
            for a, b in self._items(open_i):
                if self._is(a, ".") and self._is(a + 1, ".") and self._is(a + 2, "."):
                    if spread is None:
                        spread = len(positional)
                elif (b - a >= 3 and toks[a].kind == "ident" and not toks[a].value.startswith("$")
                      and self._is(a + 1, ":") and not self._is(a + 2, ":")):
                    named.setdefault(toks[a].value.lower(), (a + 2, b))
                elif not named and spread is None:
                    positional.append((a, b))
        call_i = open_i - 1 if open_i >= 0 and symbol in _DIGEST_CALLS else -1
        for rule, written, offsets in rules:
            for offset in offsets:
                self._apply(rule, positional, named, spread, offset, line, written, call_i)

    def _locate(self, positional: list[tuple[int, int]], named: dict[str, tuple[int, int]],
                spread: int | None, pos: int, name: str | None, key: str | None = None) -> object:
        if name is not None and name.lower() in named:
            s, e = named[name.lower()]
        elif pos < len(positional):
            s, e = positional[pos]
        elif spread is not None:
            return _UNREADABLE
        else:
            return _ABSENT
        s, e = self._deref(s, e)
        if s >= e:
            return _UNREADABLE
        if e - s == 1 and self._word(s) == "null":
            return _ABSENT
        if key is None:
            return s, e
        arr = self._array(s, e)
        if arr is None:
            return _UNREADABLE
        keyed, _, has_spread = arr
        found = keyed.get(key)
        if found is None:
            return _UNREADABLE if has_spread else _ABSENT
        return found

    def _cond(self, cond: _Cond, positional: list[tuple[int, int]], named: dict[str, tuple[int, int]],
              spread: int | None) -> bool:
        where = self._locate(positional, named, spread, cond.pos, cond.name)
        if where is _ABSENT or where is _UNREADABLE:
            return False
        s, e = where  # type: ignore[misc]
        if e - s != 1:
            return False
        t = self.toks[s]
        if t.kind == "string":
            return t.value in cond.values
        return t.kind == "ident" and self._const_name(s) in cond.values

    def _apply(self, rule: _Rule, positional: list[tuple[int, int]], named: dict[str, tuple[int, int]],
               spread: int | None, offset: int, line: int, evidence: str, call_i: int = -1) -> None:
        if any(not self._cond(c, positional, named, spread) for c in rule.when):
            return
        if any(self._cond(c, positional, named, spread) for c in rule.unless):
            return
        base = dict(rule.base)
        if rule.self_table is not None:
            entry = rule.self_table.by_symbol(evidence)
            if entry is not None:
                for target, source in rule.self_fields.items():
                    base[target] = entry[source]
        variants = [base]
        for arg in rule.args:
            where = self._locate(positional, named, spread, offset + arg.pos, arg.name, arg.key)
            if where is _UNREADABLE:
                continue
            if where is _ABSENT:
                if arg.default is None:
                    continue
                found = [arg.default]
            else:
                found = self._entries(*where, arg.table, arg.prefix,  # type: ignore[misc]
                                      row_key=arg.row_key)[:_MAX_ELEMENTS]
                if not found:
                    continue
            patches = [{t: entry[src] for t, src in arg.fields.items()} for entry in found]
            new: list[dict] = []
            for v in variants:
                if arg.when is not None and v["family"] not in arg.when:
                    new.append(v)
                    continue
                new.extend({**v, **p} for p in patches)
            variants = new[:_MAX_ELEMENTS]
        for v in variants:
            if not v["family"]:
                continue
            detection = {
                "asset_type": v["asset_type"], "primitive": v["primitive"], "family": v["family"],
                "parameter": v["parameter"], "mode": v["mode"], "oid": v["oid"],
                "file_path": self.file_path, "line": line, "rule_id": rule.id,
                "evidence": evidence, "detector": DETECTOR,
            }
            if call_i >= 0 and v["primitive"] == "hash" and v["family"] in _CONTEXT_FAMILIES:
                if self.ctx is None:
                    self.ctx = Context(self.toks, "php", self.pair, self.n)
                if self.ctx.non_security(call_i):
                    detection["context"] = "non-security"
            self.out.append(detection)


def detect_source(src: str, file_path: str) -> list[dict]:
    """Detections for one PHP source text (unsorted, may contain duplicates)."""
    f = _File(src, file_path)
    f.structure_pass()
    f.match_pass()
    return f.out


# --------------------------------------------------------------------------
# Tree walk
# --------------------------------------------------------------------------

def scan(root: str, is_excluded: Callable[[str], bool], stats: dict | None = None) -> list[dict]:
    """Detections for every PHP source under ``root`` (``*.php``, ``*.phtml``,
    and ``*.inc`` files containing ``<?php``), sorted by (file_path, line,
    rule_id, ...). ``is_excluded`` gets repo-relative POSIX paths of
    directories (no trailing slash; True prunes the subtree) and of files.
    ``.git`` is always skipped and symlinks are never followed. ``stats``, if
    given, receives counters: files_seen, files_parsed (tokenized),
    files_skipped (not regular / too large / unreadable) and
    files_prefiltered (no PHP open tag, or no function, class root or key a
    rule needs, so never tokenized)."""
    counts = {"files_seen": 0, "files_parsed": 0, "files_skipped": 0, "files_prefiltered": 0}
    found: list[dict] = []
    for rel, data in walk(root, is_excluded, _accept, counts):
        tag = _PHP_TAG if rel.lower().endswith(".inc") else _OPEN_TAG
        if not tag.search(data) or not _R.prefilter.search(data):
            counts["files_prefiltered"] += 1
            continue
        counts["files_parsed"] += 1
        text = data.decode("utf-8", errors="replace")
        found.extend(run_file(counts, rel, lambda: detect_source(text, rel)))
    if stats is not None:
        stats.update(counts)
    return finalize(found)


__all__ = ["DETECTOR", "MAX_FILE_BYTES", "RULES_VERSION", "detect_source", "scan"]
