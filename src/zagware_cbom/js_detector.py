"""CBOM detector for JavaScript and TypeScript source (docs/specs/cbom.md §7 Phase 3).

Tokenizes ``*.js/*.mjs/*.cjs/*.jsx/*.ts/*.tsx/*.mts/*.cts`` with
:mod:`.clike` (scanned code is never executed), resolves ``require`` /
``import`` bindings and a few well-known globals per file, and matches the
resulting dotted symbols against the data-driven rules in ``rules/js.json``.
Output is the detection dict shared with the other detectors; classification
is the scanner's job.

This is deliberately not a parser: bindings are flow-insensitive per file
(an import or require binding wins over any other declaration of the same
name), only literal arguments (and file-level ``const`` literals) are read,
and anything else leaves the parameter unknown. Scanned trees are
attacker-authored: symlinks are never followed, only regular files up to
``MAX_FILE_BYTES`` are read, every bracket walk is linear in the token count,
and a detection carries no source text beyond its ``evidence`` (always a rule
symbol or key) and table-derived or small-integer parameters.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from pathlib import Path

from .clike import Token, literal, tokenize
from .clike_context import Context
from .common import ASSET_TYPES, FAMILIES, MAX_FILE_BYTES, PRIMITIVES, finalize, run_file, walk

DETECTOR = "zagware:js"

_RULES_PATH = Path(__file__).with_name("rules") / "js.json"

_FIELDS = ("asset_type", "primitive", "family", "parameter", "mode", "oid")
_CONTEXT_FAMILIES = frozenset(("MD5", "SHA-1"))
_RULE_ID = re.compile(r"ZCB-JS-\d{4}\Z")
_NON_ALNUM = re.compile(r"[^a-z0-9]")
# Literal ints accepted as parameters (key sizes); bigger ones are not sizes.
_MAX_INT_PARAM = 1_000_000
_MAX_STR_LITERAL = 64
# One argument cannot fan out into more detections than this (array literals).
_MAX_ELEMENTS = 64
_EXTENSIONS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")
_GENERATED = (".d.ts", ".d.mts", ".d.cts", ".min.js", ".min.mjs", ".min.cjs")

_OPEN = frozenset("([{")
_CLOSE_OF = {")": "(", "]": "[", "}": "{"}
_DECL = frozenset(("const", "let", "var"))
# Punctuation before '=' that makes it part of another operator (==, <=, +=, ??=, ...).
_NOT_ASSIGN_BEFORE = frozenset("=!<>+-*/%&|^?~")
_TS_CASTS = frozenset(("as", "satisfies"))
_ABSENT = object()
_UNREADABLE = object()
_NONE = ("none",)


def _norm(text: str) -> str:
    return _NON_ALNUM.sub("", text.lower())


def _accept(name: str) -> bool:
    return name.endswith(_EXTENSIONS) and not name.endswith(_GENERATED)


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------

class _Table:
    __slots__ = ("entries", "strings", "symbols", "patterns", "_spec", "_name")

    def __init__(self, name: str, spec: dict) -> None:
        self._name = name
        self._spec = spec
        self.entries: dict[str, dict] = spec["entries"]
        self.strings: dict[str, str] = spec.get("strings", {})
        self.symbols: dict[str, str] = spec.get("symbols", {})
        self.patterns: list[tuple[re.Pattern[str], dict, list[tuple]]] = []
        for key in (*self.entries, *self.strings):
            if _norm(key) != key:
                raise ValueError(f"table {name}: key {key!r} is not normalised")
        for mapping in (self.strings, self.symbols):
            for key, target in mapping.items():
                if target not in self.entries:
                    raise ValueError(f"table {name}: {key!r} -> unknown entry {target!r}")
        for key, entry in self.entries.items():
            _check_entry(f"table {name}: entry {key!r}", entry)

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


def _check_entry(where: str, entry: dict) -> None:
    if entry.get("family", "JWT-none") not in FAMILIES:
        raise ValueError(f"{where}: family not in vocabulary")
    if entry.get("primitive", "other") not in PRIMITIVES:
        raise ValueError(f"{where}: primitive not recognised")


class _Arg:
    __slots__ = ("pos", "prop", "table", "fields", "default", "when", "consumes", "required")

    def __init__(self, rule_id: str, spec: dict, tables: dict[str, _Table]) -> None:
        self.pos: int = spec["pos"]
        if type(self.pos) is not int or self.pos < 0:
            raise ValueError(f"{rule_id}: argument needs a non-negative pos")
        self.prop: str | None = spec.get("prop")
        table = spec.get("table")
        if table is not None and table not in tables:
            raise ValueError(f"{rule_id}: unknown table {table!r}")
        self.table: _Table | None = tables[table] if table else None
        # required: the argument (or property) must be present and, with a
        # table, resolve to an entry; it sets nothing.
        self.required: bool = spec.get("required", False) is True
        if self.required and ("fields" in spec or "default" in spec):
            raise ValueError(f"{rule_id}: a required argument takes no fields or default")
        self.fields = {} if self.required else _fields(rule_id, spec["fields"], self.table)
        self.default = None
        if "default" in spec:
            self.default = _literal_entry(spec["default"], self.table)
            if self.default is None:
                raise ValueError(f"{rule_id}: default {spec['default']!r} does not resolve")
        self.when: frozenset[str] | None = None
        if "when_family" in spec:
            self.when = frozenset(spec["when_family"])
            if not self.when or not self.when <= FAMILIES:
                raise ValueError(f"{rule_id}: when_family outside the vocabulary")
        self.consumes: bool = spec.get("consumes", False) is True


class _Rule:
    __slots__ = ("id", "on", "positions", "keys", "gate", "base", "self_table", "self_fields", "args",
                 "obj_key", "obj_with", "evidence", "prefilter", "context")

    def __init__(self, spec: dict, tables: dict[str, _Table], gates: dict) -> None:
        rid = spec.get("id", "")
        if not _RULE_ID.match(rid) or not spec.get("note"):
            raise ValueError(f"rule {rid!r}: needs a ZCB-JS-NNNN id and a note")
        self.id: str = rid
        self.on: str = spec.get("on", "call")
        if self.on not in ("call", "assign", "key", "object"):
            raise ValueError(f"{rid}: 'on' must be call, assign, key or object")
        self.obj_key = ""
        self.obj_with: frozenset[str] = frozenset()
        self.evidence = ""
        self.prefilter: list[str] = []
        self.positions: dict[str, tuple[int, ...]] = {}
        self.keys: dict[str, str] = {}
        if self.on == "object":
            obj = spec.get("object") or {}
            self.obj_key, self.obj_with = obj.get("key", ""), frozenset(obj.get("with_any", ()))
            self.evidence, self.prefilter = obj.get("evidence", ""), spec.get("prefilter", [])
            if not (self.obj_key and self.obj_with and self.evidence and self.prefilter) or (
                    "symbols" in spec or "keys" in spec):
                raise ValueError(f"{rid}: an object rule needs object.key/with_any/evidence, a prefilter "
                                 "and no symbols or keys")
        elif self.on == "key":
            self.keys = spec.get("keys") or {}
            if not self.keys or "symbols" in spec:
                raise ValueError(f"{rid}: a key rule needs keys and no symbols")
        else:
            symbols = spec.get("symbols")
            if not symbols or "keys" in spec:
                raise ValueError(f"{rid}: needs symbols")
            if isinstance(symbols, dict):
                if self.on != "call":
                    raise ValueError(f"{rid}: argument positions only apply to calls")
                self.positions = {s: tuple(p) for s, p in symbols.items()}
            else:
                if len(set(symbols)) != len(symbols):
                    raise ValueError(f"{rid}: duplicate symbol")
                self.positions = {s: (0,) for s in symbols}
            if any(not p or any(type(x) is not int or x < 0 for x in p) for p in self.positions.values()):
                raise ValueError(f"{rid}: bad argument positions")
        self.gate: str | None = spec.get("gate")
        if self.gate is not None and (self.on != "key" or self.gate not in gates):
            raise ValueError(f"{rid}: unknown gate or gate on a non-key rule")
        # Digest calls whose MD5 / SHA-1 value the non-security heuristic follows
        # (docs/cbom/classification.md §Non-security hashing).
        self.context = spec.get("context", False)
        if type(self.context) is not bool or (self.context and (self.on != "call" or spec.get("primitive") != "hash")):
            raise ValueError(f"{rid}: 'context' is a bool for hash call rules")
        self.base = {f: spec.get(f, "") for f in _FIELDS}
        if self.base["asset_type"] not in ASSET_TYPES:
            raise ValueError(f"{rid}: bad asset_type")
        self.self_table: _Table | None = None
        self.self_fields: dict[str, str] = {}
        if "self" in spec:
            self.self_table = tables[spec["self"]["table"]]
            self.self_fields = _fields(rid, spec["self"]["fields"], self.self_table)
            for symbol in self.positions:
                if self.self_table.by_symbol(symbol) is None:
                    raise ValueError(f"{rid}: symbol {symbol} missing from its self table")
        self.args = [_Arg(rid, a, tables) for a in spec.get("args", ())]
        sets_family = "family" in self.self_fields or any("family" in a.fields for a in self.args)
        if self.base["family"]:
            if self.base["family"] not in FAMILIES:
                raise ValueError(f"{rid}: family not in vocabulary")
        elif not sets_family:
            raise ValueError(f"{rid}: no family and nothing extracts one")
        if self.base["primitive"] and self.base["primitive"] not in PRIMITIVES:
            raise ValueError(f"{rid}: primitive not recognised")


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


def _prefix_map(path: str, mapping: dict[str, str], keys: tuple[str, ...]) -> str | None:
    """Rewrite the longest key of ``mapping`` that prefixes ``path`` at a
    segment boundary; None if none does."""
    for key in keys:
        if path.startswith(key) and (len(path) == len(key) or path[len(key)] in ".("):
            return mapping[key] + path[len(key):]
    return None


class _Rules:
    def __init__(self) -> None:
        raw = _RULES_PATH.read_bytes()
        doc = json.loads(raw)
        self.version = hashlib.sha256(raw).hexdigest()[:12]
        self.modules: dict[str, str] = doc["modules"]
        self.globals: dict[str, str] = doc["globals"]
        self.aliases: dict[str, str] = doc["aliases"]
        self.fluent: dict[str, frozenset[str]] = {k: frozenset(v) for k, v in doc["fluent"].items()}
        self.gates: dict[str, tuple[frozenset[str], frozenset[str]]] = {
            name: (frozenset(g["modules"]), frozenset(g["calls"])) for name, g in doc["gates"].items()}
        self.global_keys = tuple(sorted(self.globals, key=len, reverse=True))
        self.alias_keys = tuple(sorted(self.aliases, key=len, reverse=True))
        self.global_roots = frozenset(k.split(".")[0] for k in self.globals)
        tables = {name: _Table(name, spec) for name, spec in doc["tables"].items()}
        for table in tables.values():
            table.link(tables)
        self.call: dict[str, list[tuple[_Rule, tuple[int, ...]]]] = {}
        self.assign: dict[str, list[_Rule]] = {}
        self.key: dict[str, list[tuple[_Rule, str]]] = {}
        self.objects: list[_Rule] = []
        seen_ids: set[str] = set()
        symbols: set[str] = set()
        for spec in doc["rules"]:
            rule = _Rule(spec, tables, self.gates)
            if rule.id in seen_ids:
                raise ValueError(f"duplicate rule id {rule.id}")
            seen_ids.add(rule.id)
            for symbol, positions in rule.positions.items():
                if rule.on == "call":
                    self.call.setdefault(symbol, []).append((rule, positions))
                else:
                    self.assign.setdefault(symbol, []).append(rule)
                symbols.add(symbol)
            for key, evidence in rule.keys.items():
                self.key.setdefault(key, []).append((rule, evidence))
            if rule.on == "object":
                self.objects.append(rule)
        for table in tables.values():
            symbols.update(table.symbols)
        roots = {v.split(".")[0] for v in (*self.modules.values(), *self.globals.values(), *self.aliases.values())}
        for symbol in symbols:
            if symbol.split(".")[0] not in roots:
                raise ValueError(f"symbol {symbol} has no module, global or alias root")
            if self.canonical(symbol) != symbol:
                raise ValueError(f"symbol {symbol} is rewritten by aliases/fluent and can never match")
        # A file can only match through a module specifier, a global, a key
        # rule or an object rule's quoted names, so files mentioning none of
        # them are never tokenized.
        words = sorted({k.split(".")[-1] for k in self.globals} | set(self.key))
        specs = sorted(self.modules, key=len, reverse=True)
        quoted = sorted({s for r in self.objects for s in r.prefilter} | set(specs), key=len, reverse=True)
        self.prefilter = re.compile(
            rb"\b(?:" + b"|".join(re.escape(w.encode()) for w in words) + rb")\b"
            rb"|['\"`](?:" + b"|".join(re.escape(s.encode()) for s in quoted) + rb")['\"`]")

    def canonical(self, path: str) -> str:
        rewritten = _prefix_map(path, self.aliases, self.alias_keys)
        if rewritten is not None:
            path = rewritten
        for prefix, methods in self.fluent.items():
            if not path.startswith(prefix + "."):
                continue
            rest = path[len(prefix) + 1:]
            while True:
                name, sep, tail = rest.partition("().")
                if not sep or name not in methods or "." in name or "(" in name:
                    break
                rest = tail
            return prefix + "." + rest
        return path


_R = _Rules()
RULES_VERSION = _R.version


# --------------------------------------------------------------------------
# One file
# --------------------------------------------------------------------------

class _File:
    """Tokens, bracket pairs and bindings of one source file."""

    def __init__(self, src: str, lang: str, file_path: str) -> None:
        toks = tokenize(src, lang)
        last = toks[-1].line if toks else 1
        self.n = len(toks)
        # Sentinels: lookahead never needs a bounds check.
        self.toks: list[Token] = toks + [Token("eof", "", last)] * 6
        self.pair = self._pairs()
        # End-of-value and next-cast tables, built on first use (see _value_end, _strip).
        self.ends: dict[bool, list[int]] = {}
        self.casts: list[int] | None = None
        self.file_path = file_path
        self.bindings: dict[str, list[tuple]] = {}
        self.decls: dict[str, int] = {}
        self.consts: dict[str, tuple[int, int]] = {}
        # Same-file value tables: every const declaration (name token, value
        # range), every value assigned to a name, and function return values.
        self.const_decls: dict[str, list[tuple[int, int, int]]] = {}
        self.assigns: dict[str, list[tuple[int, int]]] = {}
        self.funcs: dict[str, list[list[tuple[int, int]]]] = {}
        self.block: list[int] | None = None
        self.used_objects: set[int] = set()
        self.modules_seen: set[str] = set()
        self.memo: dict[str, str | None] = {}
        self.consumed_roots: set[int] = set()
        self.consumed_values: set[tuple[int, int]] = set()
        self.ctx: Context | None = None  # the non-security heuristic, built on first use
        self.out: list[dict] = []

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

    def _after_dot(self, i: int) -> bool:
        return i > 0 and self._is(i - 1, ".")

    def _module_call(self, i: int) -> str | None:
        """Specifier of ``require('m')`` / ``import('m')`` starting at i."""
        toks = self.toks
        if self._is(i + 1, "(") and toks[i + 2].kind == "string" and self._is(i + 3, ")"):
            return toks[i + 2].value
        return None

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

    def _value_end(self, j: int, stop_at_newline: bool) -> int:
        """End of the expression starting at j: the first depth-0 ``, ; ) ] }``
        (or, for statements, the first token on a later line)."""
        if j >= self.n:
            return j
        t = self.toks[j]
        if t.kind == "punct":
            if t.value in _OPEN and self.pair[j] > j:
                return self._ends(stop_at_newline)[self.pair[j] + 1]
            if t.value in ",;)]}":
                return j
        return self._ends(stop_at_newline)[j + 1]

    def _ends(self, stop_at_newline: bool) -> list[int]:
        """For each k, where _value_end's walk stops once it reaches k past its
        start: one pass for the file instead of one walk per value, which is
        quadratic when brackets are unbalanced."""
        ends = self.ends.get(stop_at_newline)
        if ends is None:
            toks, pair, n = self.toks, self.pair, self.n
            ends = [n] * (n + 1)
            for k in range(n - 1, -1, -1):
                t = toks[k]
                if t.kind == "punct":
                    v = t.value
                    if v in _OPEN and pair[k] > k:
                        ends[k] = ends[pair[k] + 1]
                        continue
                    if v in ",;)]}":
                        ends[k] = k
                        continue
                ends[k] = k if stop_at_newline and k and t.line > toks[k - 1].line else ends[k + 1]
            self.ends[stop_at_newline] = ends
        return ends

    def _cast_after(self, s: int) -> int:
        """Index of the first depth-0 ``as`` / ``satisfies`` after the token at
        s (nested brackets skipped), ``n`` if none."""
        casts = self.casts
        toks, pair, n = self.toks, self.pair, self.n
        if casts is None:
            casts = self.casts = [n] * (n + 1)
            for k in range(n - 1, -1, -1):
                t = toks[k]
                if t.kind == "punct" and t.value in _OPEN and pair[k] > k:
                    casts[k] = casts[pair[k] + 1]
                else:
                    casts[k] = k if t.kind == "ident" and t.value in _TS_CASTS else casts[k + 1]
        t = toks[s]
        j = pair[s] + 1 if t.kind == "punct" and t.value in _OPEN and pair[s] > s else s + 1
        return casts[min(j, n)]

    def _strip(self, s: int, e: int) -> tuple[int, int]:
        """Drop wrapping parentheses and a trailing TS ``as T`` / ``satisfies T`` / ``!``."""
        pair = self.pair
        for _ in range(4):
            if e - s > 1 and self._is(s, "(") and pair[s] == e - 1:
                s, e = s + 1, e - 1
                continue
            if e - s > 1 and self._is(e - 1, "!"):
                e -= 1
                continue
            if s < min(e, self.n):
                j = self._cast_after(s)
                if j < e:
                    e = j
                    continue
            break
        return s, e

    def _deref(self, s: int, e: int) -> tuple[int, int]:
        """Strip, then follow a lone identifier bound to a const literal: a
        file-level single declaration, else the const in scope at that token
        whose value is a literal, object, array or ternary."""
        for _ in range(4):
            s, e = self._strip(s, e)
            if e - s != 1 or self.toks[s].kind != "ident":
                break
            name = self.toks[s].value
            target = self.consts.get(name)
            if target is None or self.decls.get(name) != 1:
                target = self._const_at(name, s)
                if target is None or not self._static(*target):
                    break
            s, e = target
        return s, e

    def _static(self, s: int, e: int) -> bool:
        s, e = self._strip(s, e)
        if e - s == 1:
            return self.toks[s].kind in ("string", "number")
        if e - s > 1 and (self._is(s, "{") or self._is(s, "[")) and self.pair[s] == e - 1:
            return True
        return self._branches(s, e) is not None

    def _object(self, s: int, e: int) -> tuple[dict[str, tuple[int, int]], bool] | None:
        """``{ k: v, 'k2': v2, short }`` -> ({key: value range}, has_spread),
        shallow. None if [s, e) is not exactly one object literal."""
        if e - s < 2 or not self._is(s, "{") or self.pair[s] != e - 1:
            return None
        toks = self.toks
        props: dict[str, tuple[int, int]] = {}
        spread = False
        for a, b in self._items(s):
            first = toks[a]
            if self._is(a, "."):
                spread = True
            elif b - a >= 3 and first.kind in ("ident", "string") and self._is(a + 1, ":"):
                props.setdefault(first.value, (a + 2, b))
            elif b - a == 1 and first.kind == "ident":
                props.setdefault(first.value, (a, b))  # shorthand { length }
        return props, spread

    # ---- chains ------------------------------------------------------------

    def _walk(self, j: int, line: int) -> tuple[int, str, list[tuple[str, int, int]]]:
        """Member/call chain from j: (end, rest, calls). ``rest`` is the dotted
        tail (``.subtle.digest``, ``().start``); each call records the rest
        before it, its '(' index and the line of the name being called."""
        toks, pair = self.toks, self.pair
        rest = ""
        calls: list[tuple[str, int, int]] = []
        while True:
            t = toks[j]
            if t.kind != "punct":
                return j, rest, calls
            v = t.value
            if v == "?" and self._is(j + 1, "."):
                nxt = toks[j + 2]
                if nxt.kind == "ident":
                    rest += "." + nxt.value
                    line = nxt.line
                    j += 3
                    continue
                if nxt.kind == "punct" and nxt.value in "([":
                    j += 2
                    continue
                return j, rest, calls
            if v == "." and toks[j + 1].kind == "ident":
                rest += "." + toks[j + 1].value
                line = toks[j + 1].line
                j += 2
            elif v == "!" and self._is(j + 1, "."):
                j += 1
            elif v == "[" and toks[j + 1].kind == "string" and self._is(j + 2, "]"):
                rest += "." + toks[j + 1].value
                line = toks[j + 1].line
                j += 3
            elif v == "(" and pair[j] > j:
                calls.append((rest, j, line))
                rest += "()"
                j = pair[j] + 1
            elif v == "<" and (after := self._type_args_end(j)) > 0:
                j = after  # TS explicit type arguments: f<T>(...)
            else:
                return j, rest, calls

    def _type_args_end(self, j: int) -> int:
        """Index of the '(' after a TS type-argument list opening at j, or -1
        when the '<' is not one (a comparison)."""
        toks, pair = self.toks, self.pair
        depth = 0
        for _ in range(64):
            t = toks[j]
            if t.kind == "punct":
                v = t.value
                if v == "<":
                    depth += 1
                elif v == ">":
                    depth -= 1
                    if depth == 0:
                        return j + 1 if self._is(j + 1, "(") else -1
                elif v in _OPEN and pair[j] > j:
                    j = pair[j]
                elif v not in ".,|&:;?=[]":
                    return -1
            elif t.kind not in ("ident", "string", "number"):
                return -1
            j += 1
        return -1

    def _resolve_root(self, name: str, depth: int = 0) -> str | None:
        if name in self.memo:
            return self.memo[name]
        self.memo[name] = None  # cycle guard
        entries = self.bindings[name]
        result = None
        if depth < 8:
            for entry in sorted(entries, key=lambda e: e[0] != "path"):  # an import wins
                result = self._resolve_entry(entry, depth + 1)
                if result is not None:
                    break
        self.memo[name] = result
        return result

    def _resolve_entry(self, entry: tuple, depth: int) -> str | None:
        if entry[0] == "path":
            return entry[1]
        if entry[0] == "ref":
            root, rest = entry[1], entry[2]
            if root in self.bindings:
                base = self._resolve_root(root, depth)
                return None if base is None else base + rest
            if root in _R.global_roots:
                return _prefix_map(root + rest, _R.globals, _R.global_keys)
        return None

    def _symbol(self, s: int, e: int) -> str | None:
        """Canonical symbol of a range that is exactly one chain (an optional
        trailing call is dropped), else None."""
        toks = self.toks
        t = toks[s]
        if t.kind != "ident" or self._after_dot(s):
            return None
        name = t.value
        if name in self.bindings:
            base, unbound, start = self._resolve_root(name), False, s + 1
        elif name in ("require", "import") and (spec := self._module_call(s)) is not None:
            base, unbound, start = _R.modules.get(spec), False, s + 4
        elif name in _R.global_roots:
            base, unbound, start = name, True, s + 1
        else:
            return None
        if base is None:
            return None
        end, rest, _ = self._walk(start, t.line)
        if end != e:
            return None
        if rest.endswith("()"):
            rest = rest[:-2]
        path = base + rest
        if unbound:
            path = _prefix_map(path, _R.globals, _R.global_keys)
        return None if path is None else _R.canonical(path)

    # ---- pass 1: bindings ----------------------------------------------------

    def bind_pass(self) -> None:
        toks = self.toks
        for i in range(self.n):
            t = toks[i]
            if t.kind == "ident":
                v = t.value
                if self._after_dot(i):
                    continue
                if v in _DECL:
                    self._declaration(i + 1, v == "const")
                elif v == "function":
                    self._function_decl(i)
                elif v == "import" and not self._is(i + 1, "("):
                    self._import(i)
                elif v in ("require", "import"):
                    spec = self._module_call(i)
                    if spec is not None and spec in _R.modules:
                        self.modules_seen.add(_R.modules[spec].split(".")[0])
            elif t.kind == "punct" and t.value == "=" and i >= 2:
                prev = toks[i - 1]
                before = toks[i - 2]
                if (prev.kind == "ident" and not self._after_dot(i - 1) and self._plain_assign(i)
                        and not (before.kind == "ident" and before.value in _DECL)):
                    self._bind(("ident", prev.value), i + 1, False)

    def _plain_assign(self, i: int) -> bool:
        nxt = self.toks[i + 1]
        if nxt.kind == "punct" and nxt.value in "=>":
            return False
        prev = self.toks[i - 1]
        return not (prev.kind == "punct" and prev.value in _NOT_ASSIGN_BEFORE)

    def _declaration(self, k: int, is_const: bool) -> None:
        toks, pair = self.toks, self.pair
        for _ in range(256):
            t = toks[k]
            if t.kind == "ident":
                target: tuple = ("ident", t.value)
                names = [t.value]
                end = k + 1
            elif t.kind == "punct" and t.value in "{[" and pair[k] > k:
                target = ("pattern", k)
                names = [local for _, local in self._pattern(k)]
                end = pair[k] + 1
            else:
                return
            for name in names:
                self.decls[name] = self.decls.get(name, 0) + 1
            if self._is(end, "!"):
                end += 1
            if self._is(end, ":"):
                end = self._skip_annotation(end + 1)
                if end < 0:
                    return
            if self._is(end, "=") and self._plain_assign(end):
                if target[0] == "ident":
                    vs = end + 1
                    if is_const:
                        self.const_decls.setdefault(t.value, []).append((k, vs, self._value_end(vs, True)))
                    returns = self._function_value(vs)
                    if returns is not None:
                        self.funcs.setdefault(t.value, []).append(returns)
                end = self._bind(target, end + 1, is_const)
            if not self._is(end, ","):
                return
            k = end + 1

    def _skip_annotation(self, j: int) -> int:
        """Index of the '=' ending a TS type annotation, or -1."""
        toks, pair = self.toks, self.pair
        for _ in range(64):
            t = toks[j]
            if t.kind == "eof" or (t.kind == "punct" and t.value == ";"):
                return -1
            if t.kind == "punct":
                if t.value in _OPEN and pair[j] > j:
                    j = pair[j] + 1
                    continue
                if t.value == "=" and self._plain_assign(j):
                    return j
            j += 1
        return -1

    def _bind(self, target: tuple, k: int, is_const: bool) -> int:
        """Record what ``target = <expression at k>`` binds; return the
        expression's end (best effort)."""
        toks, pair = self.toks, self.pair
        if target[0] == "ident":
            self.assigns.setdefault(target[1], []).append((k, self._value_end(k, True)))
        if toks[k].kind == "ident" and toks[k].value == "await":
            k += 1
        if toks[k].kind == "ident" and toks[k].value == "new":
            k += 1
        t = toks[k]
        entry: tuple = _NONE
        end = k
        if t.kind == "ident":
            spec = self._module_call(k) if t.value in ("require", "import") else None
            if spec is not None:
                root = _R.modules.get(spec)
                end, rest, _ = self._walk(k + 4, t.line)
                if root is not None:
                    entry = ("path", root + rest)
            else:
                end, rest, _ = self._walk(k + 1, t.line)
                entry = ("ref", t.value, rest)
        elif t.kind in ("string", "number") or (t.kind == "punct" and t.value in "{[" and pair[k] > k):
            end = k + 1 if t.kind != "punct" else pair[k] + 1
            nxt = toks[end]
            clean = (nxt.kind == "eof" or (nxt.kind == "punct" and nxt.value in ";,)}")
                     or (nxt.kind == "ident" and nxt.value in _TS_CASTS) or nxt.line > toks[end - 1].line)
            if is_const and target[0] == "ident" and clean:
                self.consts[target[1]] = (k, end)
        if target[0] == "ident":
            self.bindings.setdefault(target[1], []).append(entry)
        elif self._is(target[1], "{"):
            for key, local in self._pattern(target[1]):
                sub = entry
                if entry[0] == "path":
                    sub = ("path", entry[1] + "." + key)
                elif entry[0] == "ref":
                    sub = ("ref", entry[1], entry[2] + "." + key)
                self.bindings.setdefault(local, []).append(sub)
        return end

    def _pattern(self, open_i: int) -> list[tuple[str, str]]:
        """(property, local) pairs of an object destructuring pattern."""
        if not self._is(open_i, "{"):
            return []
        toks = self.toks
        out = []
        for a, b in self._items(open_i):
            key = toks[a]
            if key.kind not in ("ident", "string"):
                continue
            if b - a == 1 or self._is(a + 1, "="):
                if key.kind == "ident":
                    out.append((key.value, key.value))
            elif (self._is(a + 1, ":") and toks[a + 2].kind == "ident"
                  and (b == a + 3 or self._is(a + 3, "="))):
                out.append((key.value, toks[a + 2].value))
        return out

    def _import(self, i: int) -> None:
        toks, pair = self.toks, self.pair
        k = i + 1
        t = toks[k]
        if t.kind == "string":
            if t.value in _R.modules:
                self.modules_seen.add(_R.modules[t.value].split(".")[0])
            return
        if t.kind == "punct" and t.value == ".":
            return  # import.meta
        nxt = toks[k + 1]
        if t.kind == "ident" and t.value == "type" and (
                (nxt.kind == "ident" and nxt.value != "from") or (nxt.kind == "punct" and nxt.value in "{*")):
            return  # type-only import binds no values
        names: list[tuple[str, str | None]] = []
        if t.kind == "ident" and t.value != "from":
            if self._is(k + 1, "="):  # TS: import x = require('m')
                self.decls[t.value] = self.decls.get(t.value, 0) + 1
                self._bind(("ident", t.value), k + 2, False)
                return
            names.append((t.value, None))
            k += 1
            if self._is(k, ","):
                k += 1
        if self._is(k, "*") and toks[k + 1].value == "as" and toks[k + 2].kind == "ident":
            names.append((toks[k + 2].value, None))
            k += 3
        elif self._is(k, "{") and pair[k] > k:
            for a, b in self._items(k):
                if toks[a].kind == "ident" and toks[a].value == "type" and b - a in (2, 4):
                    a += 1
                member = toks[a]
                if member.kind not in ("ident", "string"):
                    continue
                if b - a == 1 and member.kind == "ident":
                    names.append((member.value, member.value))
                elif b - a == 3 and toks[a + 1].value == "as" and toks[a + 2].kind == "ident":
                    names.append((toks[a + 2].value, member.value))
            k = pair[k] + 1
        if not (toks[k].kind == "ident" and toks[k].value == "from" and toks[k + 1].kind == "string"):
            return
        root = _R.modules.get(toks[k + 1].value)
        if root is not None:
            self.modules_seen.add(root.split(".")[0])
        for local, member in names:
            self.decls[local] = self.decls.get(local, 0) + 1
            if root is None:
                entry: tuple = _NONE
            elif member in (None, "default"):
                entry = ("path", root)
            else:
                entry = ("path", root + "." + member)
            self.bindings.setdefault(local, []).append(entry)

    # ---- same-file value tables ---------------------------------------------

    def _function_decl(self, i: int) -> None:
        """``function [*] name(...) [: T] { ... }``: record its return values."""
        toks, pair = self.toks, self.pair
        k = i + 1
        if self._is(k, "*"):
            k += 1
        if toks[k].kind != "ident" or not self._is(k + 1, "(") or pair[k + 1] < 0:
            return
        body = self._body_after(pair[k + 1] + 1)
        if body >= 0:
            self.funcs.setdefault(toks[k].value, []).append(self._returns_in(body))

    def _body_after(self, j: int) -> int:
        """Index of the ``{`` opening a function body after its parameter list
        (a TS return type annotation is skipped), -1 if there is none."""
        toks, pair = self.toks, self.pair
        if not self._is(j, ":"):
            return j if self._is(j, "{") and pair[j] > j else -1
        j += 1
        if self._is(j, "{") and pair[j] > j:
            j = pair[j] + 1  # an object type literal
        for _ in range(32):
            t = toks[j]
            if t.kind == "punct" and t.value == "{" and pair[j] > j:
                return j
            if t.kind == "eof" or (t.kind == "punct" and t.value in ";=)"):
                return -1
            j = pair[j] + 1 if t.kind == "punct" and t.value in "([" and pair[j] > j else j + 1
        return -1

    def _function_value(self, k: int) -> list[tuple[int, int]] | None:
        """Return values of the function expression or arrow function starting
        at k (``function (...) {}``, ``(a) => ...``, ``a => ...``), else None."""
        toks, pair = self.toks, self.pair
        if toks[k].kind == "ident" and toks[k].value == "async":
            k += 1
        t = toks[k]
        if t.kind == "ident" and t.value == "function":
            k += 1
            if self._is(k, "*"):
                k += 1
            if toks[k].kind == "ident":
                k += 1
            if not self._is(k, "(") or pair[k] < 0:
                return None
            body = self._body_after(pair[k] + 1)
            return None if body < 0 else self._returns_in(body)
        if t.kind == "punct" and t.value == "(" and pair[k] > k:
            j = pair[k] + 1
            if self._is(j, ":"):  # return type annotation up to '=>'
                for _ in range(32):
                    if self._is(j, "=") and self._is(j + 1, ">") or toks[j].kind == "eof":
                        break
                    j = pair[j] + 1 if toks[j].kind == "punct" and toks[j].value in "([{" and pair[j] > j else j + 1
        elif t.kind == "ident":
            j = k + 1
        else:
            return None
        if not (self._is(j, "=") and self._is(j + 1, ">")):
            return None
        b = j + 2
        if self._is(b, "{") and pair[b] > b:
            return self._returns_in(b)
        return [(b, self._value_end(b, True))]

    def _returns_in(self, open_i: int) -> list[tuple[int, int]]:
        """Ranges of the ``return <value>`` statements inside a body."""
        toks = self.toks
        out: list[tuple[int, int]] = []
        for k in range(open_i + 1, self.pair[open_i]):
            t = toks[k]
            if t.kind == "ident" and t.value == "return" and not self._after_dot(k):
                s = k + 1
                nxt = toks[s]
                if not (nxt.kind == "punct" and nxt.value in ";}") and nxt.line == t.line:
                    out.append((s, self._value_end(s, True)))
                    if len(out) >= _MAX_ELEMENTS:
                        break
        return out

    def _blocks(self) -> list[int]:
        """For each token, the innermost enclosing ``{`` (-1 at file level)."""
        if self.block is None:
            toks, pair = self.toks, self.pair
            block = [-1] * (self.n + 1)
            stack: list[int] = []
            for k in range(self.n):
                t = toks[k]
                if t.kind == "punct" and t.value == "}" and stack and pair[k] == stack[-1]:
                    stack.pop()
                block[k] = stack[-1] if stack else -1
                if t.kind == "punct" and t.value == "{" and pair[k] > k:
                    stack.append(k)
            self.block = block
        return self.block

    def _const_at(self, name: str, i: int) -> tuple[int, int] | None:
        """Value of the const ``name`` visible at token i: the declaration in
        the innermost block that contains i (None if the name is also declared
        with let/var/import, or twice in that block)."""
        cands = self.const_decls.get(name)
        if not cands or self.decls.get(name, 0) != len(cands):
            return None
        block, pair = self._blocks(), self.pair
        best: tuple[int, int] | None = None
        best_scope, tie = -2, False
        for d, vs, ve in cands:
            scope = block[d]
            if scope != -1 and not scope < i < pair[scope]:
                continue
            if scope > best_scope:
                best, best_scope, tie = (vs, ve), scope, False
            elif scope == best_scope:
                tie = True
        return None if tie else best

    def _branches(self, s: int, e: int) -> list[tuple[int, int]] | None:
        """The two results of a depth-0 ``cond ? a : b`` spanning [s, e)."""
        toks, pair = self.toks, self.pair
        q = -1
        depth = 0
        k = s
        while k < e:
            t = toks[k]
            if t.kind == "punct":
                v = t.value
                if v in _OPEN and pair[k] > k:
                    k = pair[k] + 1
                    continue
                if v == "?" and not self._is(k + 1, ".") and not self._is(k + 1, "?") and not self._is(k - 1, "?"):
                    if q < 0:
                        q = k
                    else:
                        depth += 1
                elif v == ":" and q >= 0:
                    if depth == 0:
                        return [(q + 1, k), (k + 1, e)] if q + 1 < k and k + 1 < e else None
                    depth -= 1
            k += 1
        return None

    def _alternatives(self, s: int, e: int, depth: int = 0) -> list[tuple[int, int]] | None:
        """The values [s, e) may take in this file when it is not one literal:
        a ternary's branches, an entry of a const object/array table
        (``T[alg]``, ``T.k``), a same-file function's return values
        (``f(alg)``) or every value assigned to a once-declared variable
        (a ``switch`` filling ``let alg``). None when it is none of these."""
        s, e = self._deref(s, e)
        if s >= e or depth > 3:
            return None
        found = (self._branches(s, e) or self._table_values(s, e) or self._returns(s, e)
                 or self._assigned(s, e))
        if not found:
            return None
        out: list[tuple[int, int]] = []
        for a, b in found:
            sub = self._alternatives(a, b, depth + 1)
            out.extend(sub if sub is not None else [self._deref(a, b)])
        return out[:_MAX_ELEMENTS]

    def _table_values(self, s: int, e: int) -> list[tuple[int, int]] | None:
        toks, pair = self.toks, self.pair
        if toks[s].kind != "ident" or self._after_dot(s):
            return None
        if self._is(s + 1, "[") and pair[s + 1] == e - 1:
            key = literal(toks[s + 2:e - 1]) if e - s == 4 else None
        elif e - s == 3 and self._is(s + 1, ".") and toks[s + 2].kind == "ident":
            key = toks[s + 2].value
        else:
            return None
        ts, te = self._deref(s, s + 1)
        if te - ts < 2 or (ts, te) == (s, s + 1):
            return None
        if self._is(ts, "["):
            return self._items(ts) if pair[ts] == te - 1 and key is None else None
        obj = self._object(ts, te)
        if obj is None:
            return None
        props, _ = obj
        if type(key) is str:
            return [props[key]] if key in props else None
        return list(props.values()) or None

    def _returns(self, s: int, e: int) -> list[tuple[int, int]] | None:
        toks = self.toks
        if toks[s].kind != "ident" or self._after_dot(s) or not self._is(s + 1, "(") or self.pair[s + 1] != e - 1:
            return None
        bodies = self.funcs.get(toks[s].value)
        if bodies is None or len(bodies) != 1 or self.decls.get(toks[s].value, 0) > 1:
            return None
        return bodies[0] or None

    def _assigned(self, s: int, e: int) -> list[tuple[int, int]] | None:
        toks = self.toks
        if e - s != 1 or toks[s].kind != "ident":
            return None
        name = toks[s].value
        values = self.assigns.get(name)
        if not values or self.decls.get(name) != 1 or name in self.const_decls or len(values) > _MAX_ELEMENTS:
            return None
        return values

    # ---- pass 2: rule matching -------------------------------------------------

    def match_pass(self) -> None:
        toks, pair = self.toks, self.pair
        key_hits: list[int] = []
        for i in range(self.n):
            t = toks[i]
            kind = t.kind
            if kind != "ident":
                if kind == "string" and t.value in _R.key and self._is_key(i):
                    key_hits.append(i)
                continue
            name = t.value
            if name in _R.key and self._is_key(i):
                key_hits.append(i)
                continue
            if self._after_dot(i) or i in self.consumed_roots:
                continue
            if name in self.bindings:
                base = self._resolve_root(name)
                unbound, start = False, i + 1
            elif name in ("require", "import") and (spec := self._module_call(i)) is not None:
                base = _R.modules.get(spec)
                unbound, start = False, i + 4
            elif name in _R.global_roots:
                base, unbound, start = name, True, i + 1
            else:
                continue
            if base is None or (i > 0 and toks[i - 1].kind == "ident" and toks[i - 1].value == "function"):
                continue
            end, rest, calls = self._walk(start, t.line)
            for before, open_i, line in calls:
                path = base + before
                if unbound:
                    path = _prefix_map(path, _R.globals, _R.global_keys)
                    if path is None:
                        continue
                symbol = _R.canonical(path)
                rules = _R.call.get(symbol)
                if not rules:
                    continue
                if not before and self._is(pair[open_i] + 1, "{"):
                    continue  # a method definition named like the binding, not a call
                items = self._items(open_i)
                for rule, positions in rules:
                    for pos in positions:
                        self._apply(rule, items, pos, open_i, line, symbol)
            if (rest and not rest.endswith("()") and self._is(end, "=") and self._plain_assign(end)):
                path = base + rest
                if unbound:
                    path = _prefix_map(path, _R.globals, _R.global_keys)
                symbol = _R.canonical(path) if path is not None else None
                for rule in _R.assign.get(symbol, ()) if symbol else ():
                    value = (end + 1, self._value_end(end + 1, True))
                    self._apply(rule, [value], 0, end, toks[end - 1].line, symbol)
        gates: dict[str, bool] = {}
        for k in key_hits:
            value = (k + 2, self._value_end(k + 2, False))
            for rule, evidence in _R.key[toks[k].value]:
                if rule.gate is not None:
                    if rule.gate not in gates:
                        gates[rule.gate] = self._gate(rule.gate)
                    if not gates[rule.gate]:
                        continue
                self._apply(rule, [value], 0, k, toks[k].line, evidence)
        if _R.objects:
            self._object_pass()

    def _object_pass(self) -> None:
        """Object rules: an object literal shaped like an algorithm object
        (``{ name: 'RSA-PSS', saltLength: 32 }``) that no call rule already
        read, reported where it is written (an algorithm table)."""
        toks, pair = self.toks, self.pair
        for k in range(self.n):
            t = toks[k]
            if t.kind != "punct" or t.value != "{" or pair[k] < k or k in self.used_objects:
                continue
            obj = self._object(k, pair[k] + 1)
            if obj is None or any(b <= a or (b - a == 2 and self._is(a + 1, ":")) for a, b in self._items(k)):
                continue  # not an object literal, or a member without a value (malformed)
            props = obj[0]
            for rule in _R.objects:
                if rule.obj_key in props and not rule.obj_with.isdisjoint(props):
                    line = toks[props[rule.obj_key][0]].line
                    self._apply(rule, [(k, pair[k] + 1)], 0, k, line, rule.evidence)

    def _is_key(self, i: int) -> bool:
        prev = self.toks[i - 1] if i else None
        return (prev is not None and prev.kind == "punct" and prev.value in "{,"
                and self._is(i + 1, ":"))

    def _gate(self, name: str) -> bool:
        modules, calls = _R.gates[name]
        if self.modules_seen & modules:
            return True
        toks = self.toks
        return any(toks[j].kind == "ident" and toks[j].value in calls and self._is(j + 1, "(")
                   for j in range(self.n))

    def _locate(self, items: list[tuple[int, int]], pos: int, prop: str | None) -> object:
        for s, _ in items[:pos + 1]:
            if self._is(s, ".") and self._is(s + 1, "."):
                return _UNREADABLE  # ...spread may shift or hide the argument
        if pos >= len(items):
            return _ABSENT
        s, e = self._deref(*items[pos])
        if s >= e:
            return _UNREADABLE
        if prop is None:
            return s, e
        obj = self._object(s, e)
        if obj is None:
            return _UNREADABLE
        self.used_objects.add(s)
        props, spread = obj
        found = props.get(prop)
        if found is None:
            return _UNREADABLE if spread else _ABSENT
        return found

    def _entries(self, s: int, e: int, table: _Table | None, depth: int = 0) -> list[tuple[dict, int, bool]]:
        """(entry, token index, is_symbol) for each value [s, e) resolves to."""
        s, e = self._deref(s, e)
        if s >= e or depth > 3:
            return []
        branches = self._branches(s, e)
        if branches is not None:
            return [x for a, b in branches for x in self._entries(a, b, table, depth + 1)]
        t = self.toks[s]
        if t.kind == "punct":
            if t.value == "[" and self.pair[s] == e - 1:
                out: list[tuple[dict, int, bool]] = []
                for a, b in self._items(s)[:_MAX_ELEMENTS]:
                    out.extend(self._entries(a, b, table, depth + 1))
                return out
            if t.value == "{" and table is not None:
                obj = self._object(s, e)
                if obj is None:
                    return []
                self.used_objects.add(s)
                name = obj[0].get("name")
                return [] if name is None else self._entries(*name, table, depth + 1)
            return []
        if e - s == 1:
            value = literal(self.toks[s:e])
            if value is not None:
                entry = _literal_entry(value, table)
                return [] if entry is None else [(entry, s, False)]
        if table is not None and table.symbols:
            symbol = self._symbol(s, e)
            entry = table.by_symbol(symbol) if symbol is not None else None
            if entry is not None:
                return [(entry, s, True)]
        return []

    def _apply(self, rule: _Rule, items: list[tuple[int, int]], base_pos: int, call_key: int,
               line: int, evidence: str) -> None:
        """Apply ``rule`` once, or once per value the argument at ``base_pos``
        may take in this file (see _alternatives)."""
        alts = None
        if base_pos < len(items) and not any(self._is(s, ".") and self._is(s + 1, ".") for s, _ in items[:base_pos + 1]):
            alts = self._alternatives(*items[base_pos])
        if alts is None:
            self._apply_one(rule, items, base_pos, call_key, line, evidence)
            return
        for alt in alts:
            self._apply_one(rule, [*items[:base_pos], alt, *items[base_pos + 1:]], base_pos, call_key, line, evidence)

    def _apply_one(self, rule: _Rule, items: list[tuple[int, int]], base_pos: int, call_key: int,
                   line: int, evidence: str) -> None:
        base = dict(rule.base)
        if rule.self_table is not None:
            entry = rule.self_table.by_symbol(evidence)
            if entry is not None:
                for target, source in rule.self_fields.items():
                    base[target] = entry[source]
        variants = [base]
        used: list[tuple[int, bool, bool]] = []  # (token index, is_symbol, consumes)
        for arg in rule.args:
            where = self._locate(items, base_pos + arg.pos, arg.prop)
            if arg.required:
                if where is _UNREADABLE or where is _ABSENT or (
                        arg.table is not None and not self._entries(*where, arg.table)):  # type: ignore[misc]
                    return
                continue
            if where is _UNREADABLE:
                continue
            if where is _ABSENT:
                if arg.default is None:
                    continue
                found = [(arg.default, -1, False)]
            else:
                found = [f for f in self._entries(*where, arg.table)  # type: ignore[misc]
                         if (call_key, f[1]) not in self.consumed_values][:_MAX_ELEMENTS]
                if not found:
                    continue
            patches = [{t: entry[src] for t, src in arg.fields.items()} for entry, _, _ in found]
            applied = False
            new: list[dict] = []
            for v in variants:
                if arg.when is not None and v["family"] not in arg.when:
                    new.append(v)
                    continue
                applied = True
                new.extend({**v, **p} for p in patches)
            if applied:
                variants = new
                used.extend((index, is_symbol, arg.consumes) for _, index, is_symbol in found)
        emitted = False
        for v in variants:
            if not v["family"]:
                continue
            emitted = True
            det = {
                "asset_type": v["asset_type"], "primitive": v["primitive"], "family": v["family"],
                "parameter": v["parameter"], "mode": v["mode"], "oid": v["oid"],
                "file_path": self.file_path, "line": line, "rule_id": rule.id,
                "evidence": evidence, "detector": DETECTOR,
            }
            # call_key is the call's "(" for call rules: the called name is just before it.
            if rule.context and v["family"] in _CONTEXT_FAMILIES and self._context().non_security(call_key - 1):
                det["context"] = "non-security"
            self.out.append(det)
        if emitted:
            for index, is_symbol, consumes in used:
                if index < 0:
                    continue
                if consumes:
                    self.consumed_values.add((call_key, index))
                if is_symbol:
                    self.consumed_roots.add(index)

    def _context(self) -> Context:
        if self.ctx is None:
            self.ctx = Context(self.toks, "js", self.pair, self.n)
        return self.ctx


def detect_source(src: str, file_path: str, lang: str = "js") -> list[dict]:
    """Detections for one source text (unsorted, may contain duplicates)."""
    f = _File(src, lang, file_path)
    f.bind_pass()
    f.match_pass()
    return f.out


# --------------------------------------------------------------------------
# Tree walk
# --------------------------------------------------------------------------

def scan(root: str, is_excluded: Callable[[str], bool], stats: dict | None = None) -> list[dict]:
    """Detections for every JS/TS source under ``root`` (``*.d.ts`` and
    ``*.min.js``-style generated files skipped), sorted by (file_path, line,
    rule_id, ...). ``is_excluded`` gets repo-relative POSIX paths of
    directories (no trailing slash; True prunes the subtree) and of files.
    ``.git`` is always skipped and symlinks are never followed. ``stats``, if
    given, receives counters: files_seen, files_parsed (tokenized),
    files_skipped (not regular / too large / unreadable) and files_prefiltered
    (mention no module, global or key a rule needs, so never tokenized)."""
    counts = {"files_seen": 0, "files_parsed": 0, "files_skipped": 0, "files_prefiltered": 0}
    found: list[dict] = []
    for rel, data in walk(root, is_excluded, _accept, counts):
        if not _R.prefilter.search(data):
            counts["files_prefiltered"] += 1
            continue
        counts["files_parsed"] += 1
        found.extend(run_file(counts, rel, lambda: detect_source(data.decode("utf-8", errors="replace"), rel, "js")))
    if stats is not None:
        stats.update(counts)
    return finalize(found)


__all__ = ["DETECTOR", "MAX_FILE_BYTES", "RULES_VERSION", "detect_source", "scan"]
