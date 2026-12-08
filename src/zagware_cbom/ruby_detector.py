"""CBOM detector for Ruby source (docs/specs/cbom.md §7 Phase 4).

Tokenizes ``*.rb``, ``*.rake``, ``*.gemspec``, ``Rakefile`` and ``Gemfile`` with
:mod:`.lex_ruby` (scanned code is never loaded or executed) and matches
constant paths (``OpenSSL::Cipher.new``, ``Digest::MD5.hexdigest``), attribute
assignments (``ctx.ssl_version = :TLSv1``) and hash keys against the
data-driven rules in ``rules/ruby.json``. Output is the detection dict shared
with the other detectors; classification is the scanner's job.

Ruby constants are global once loaded (and Rails autoloads), so no
``require`` is needed for a match; a constant path only matches where it
starts, so ``MyDigest::MD5`` and ``Foo::Digest::MD5`` are never a match.
Same-file constant aliases (``C = OpenSSL::Cipher``) and ``include OpenSSL``
are followed. Only literal arguments (string, symbol, integer, a name
assigned once in the file to one) are read; anything else leaves the
parameter unknown, and a non-literal algorithm *name* reports nothing.

Scanned trees are attacker-authored: symlinks are never followed, only
regular files up to ``MAX_FILE_BYTES`` are read, files that cannot match are
never tokenized, every bracket walk is linear in the token count, and a
detection carries no source text: ``evidence`` is always a rule symbol, key
or attribute, and parameters come from rule tables or small integer literals.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from pathlib import Path

from .clike import Token
from .common import ASSET_TYPES, FAMILIES, MAX_FILE_BYTES, PRIMITIVES, finalize, run_file, walk
from .lex_ruby import tokenize

DETECTOR = "zagware:ruby"

_RULES_PATH = Path(__file__).with_name("rules") / "ruby.json"

_FIELDS = ("asset_type", "primitive", "family", "parameter", "mode", "oid")
_RULE_ID = re.compile(r"ZCB-RB-\d{4}\Z")
_NON_ALNUM = re.compile(r"[^a-z0-9]")
_CONST_PATH = re.compile(r"[A-Z]\w*(?:::[A-Z]\w*)*\Z")
_SYMBOL = re.compile(r"(?:[A-Z]\w*(?:::[A-Z]\w*)*\.)?[a-z_]\w*[?!]?\Z")
# Literal ints accepted as parameters (key sizes); bigger ones are not sizes.
_MAX_INT_PARAM = 1_000_000
_MAX_STR_LITERAL = 64
# One argument cannot fan out into more detections than this (array literals).
_MAX_ELEMENTS = 64
_EXTENSIONS = (".rb", ".rake", ".gemspec")
_NAMES = frozenset(("Rakefile", "Gemfile"))

_OPEN = frozenset("([{")
_CLOSE_OF = {")": "(", "]": "[", "}": "{"}
# Method calls on a literal that keep its value.
_KEEP_VALUE = frozenset(("freeze", "to_s", "to_sym", "dup"))
# Words that end a parenthesis-less argument list or an expression.
_STOP_WORDS = frozenset(("do", "if", "unless", "while", "until", "rescue", "and", "or", "then", "end"))
# Binary operators after which an expression continues on the next line.
_CONTINUES = frozenset(",.+-*/%|&=<>^~:?\\")
_LITERAL_KINDS = frozenset(("string", "symbol", "number"))
_ARG_START_KINDS = frozenset(("ident", "string", "template", "number", "symbol", "regex", "char"))
_ABSENT = object()
_UNREADABLE = object()
# Type checks: a class named there proves what a receiver is, and is no use.
_TYPE_CHECKS = frozenset(("is_a?", "kind_of?", "instance_of?"))


def _norm(text: str) -> str:
    return _NON_ALNUM.sub("", text.lower())


def _accept(name: str) -> bool:
    return name.endswith(_EXTENSIONS) or name in _NAMES


def _root(symbol: str) -> str:
    return symbol.split("::", 1)[0].split(".", 1)[0]


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------

def _check_entry(where: str, entry: dict) -> None:
    if not isinstance(entry, dict) or any(not isinstance(v, str) for v in entry.values()):
        raise ValueError(f"{where}: entry must map fields to strings")
    if "family" in entry and entry["family"] not in FAMILIES:
        raise ValueError(f"{where}: family not in vocabulary")
    if "primitive" in entry and entry["primitive"] not in PRIMITIVES:
        raise ValueError(f"{where}: primitive not recognised")


class _Table:
    __slots__ = ("name", "entries", "strings", "symbols", "factories", "patterns", "_spec")

    def __init__(self, name: str, spec: dict) -> None:
        self.name = name
        self._spec = spec
        if not spec.get("note"):
            raise ValueError(f"table {name}: needs a note")
        self.entries: dict[str, dict] = spec["entries"]
        self.strings: dict[str, str] = spec.get("strings", {})
        self.symbols: dict[str, str] = spec.get("symbols", {})
        self.factories: frozenset[str] = frozenset(spec.get("factories", ()))
        self.patterns: list[tuple[re.Pattern[str], dict, list[tuple]]] = []
        for key in (*self.entries, *self.strings):
            if _norm(key) != key:
                raise ValueError(f"table {name}: key {key!r} is not normalised")
        for mapping in (self.strings, self.symbols):
            for key, target in mapping.items():
                if target not in self.entries:
                    raise ValueError(f"table {name}: {key!r} -> unknown entry {target!r}")
        for symbol in self.symbols:
            if not _CONST_PATH.match(symbol) and not _SYMBOL.match(symbol):
                raise ValueError(f"table {name}: malformed symbol {symbol!r}")
        for factory in self.factories:
            if "." not in factory or not _SYMBOL.match(factory):
                raise ValueError(f"table {name}: malformed factory {factory!r}")
        for key, entry in self.entries.items():
            _check_entry(f"table {name}: entry {key!r}", entry)

    def link(self, tables: dict[str, _Table]) -> None:
        """Compile the patterns, whose groups may name other tables."""
        for p in self._spec.get("patterns", ()):
            where = f"table {self.name}: pattern {p['regex']!r}"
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


def _fields(rule_id: str, spec: list | dict, table: _Table | None) -> dict[str, str]:
    fields = {f: f for f in spec} if isinstance(spec, list) else dict(spec)
    available = table.fields() if table is not None else {"value"}
    if not fields:
        raise ValueError(f"{rule_id}: no fields to copy")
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
    __slots__ = ("pos", "prop", "table", "fields", "default", "when")

    def __init__(self, rule_id: str, spec: dict, tables: dict[str, _Table], value_only: bool = False) -> None:
        self.pos: int | None = spec.get("pos")
        self.prop: str | None = spec.get("prop")
        if value_only:
            if "pos" in spec or "prop" in spec or "default" in spec:
                raise ValueError(f"{rule_id}: a value takes no pos, prop or default")
        elif self.pos is None and self.prop is None:
            raise ValueError(f"{rule_id}: argument needs a pos or a prop")
        if self.pos is not None and (type(self.pos) is not int or self.pos < 0):
            raise ValueError(f"{rule_id}: argument needs a non-negative pos")
        table = spec.get("table")
        if table is not None and table not in tables:
            raise ValueError(f"{rule_id}: unknown table {table!r}")
        self.table: _Table | None = tables[table] if table else None
        self.fields = _fields(rule_id, spec.get("fields", ()), self.table)
        self.default: dict | None = None
        if "default" in spec:
            default = spec["default"]
            if isinstance(default, dict):
                _check_entry(f"{rule_id}: default", default)
                self.default = default
            else:
                self.default = _literal_entry(_norm(default) if isinstance(default, str) else default, self.table)
            if self.default is None or any(src not in self.default for src in self.fields.values()):
                raise ValueError(f"{rule_id}: default {default!r} does not resolve")
        self.when: frozenset[str] | None = None
        if "when_family" in spec:
            self.when = frozenset(spec["when_family"])
            if not self.when or not self.when <= FAMILIES:
                raise ValueError(f"{rule_id}: when_family outside the vocabulary")


class _Rule:
    __slots__ = ("id", "on", "symbols", "classes", "table", "targets", "keys", "gate", "base",
                 "self_table", "self_fields", "args", "value", "refs", "as_mac", "methods", "receiver",
                 "props", "digest", "evidence", "options")

    def __init__(self, spec: dict, tables: dict[str, _Table], gates: dict) -> None:
        rid = spec.get("id", "")
        if not _RULE_ID.match(rid) or not spec.get("note"):
            raise ValueError(f"rule {rid!r}: needs a ZCB-RB-NNNN id and a note")
        self.id: str = rid
        self.on: str = spec.get("on", "call")
        if self.on not in ("call", "compose", "assign", "key", "ref", "method"):
            raise ValueError(f"{rid}: 'on' must be call, compose, assign, key, ref or method")
        allowed = {"call": {"symbols", "receivers", "methods", "self", "args"},
                   "compose": {"classes", "table"},
                   "assign": {"targets", "value", "gate"},
                   "key": {"keys", "value", "gate"},
                   "ref": {"refs", "self", "as_mac"},
                   "method": {"methods", "receiver", "props", "digest", "class", "options"}}[self.on]
        extra = {"symbols", "receivers", "methods", "self", "args", "classes", "table", "targets", "keys",
                 "value", "gate", "refs", "as_mac", "receiver", "props", "digest", "class",
                 "options"} & set(spec) - allowed
        if extra:
            raise ValueError(f"{rid}: {sorted(extra)} do not apply to an '{self.on}' rule")
        self.base = {f: spec.get(f, "") for f in _FIELDS}
        if self.base["asset_type"] not in ASSET_TYPES:
            raise ValueError(f"{rid}: bad asset_type")
        if self.base["family"] and self.base["family"] not in FAMILIES:
            raise ValueError(f"{rid}: family not in vocabulary")
        if self.base["primitive"] and self.base["primitive"] not in PRIMITIVES:
            raise ValueError(f"{rid}: primitive not recognised")

        # call: symbol -> argument offset
        self.symbols: dict[str, int] = {}
        if self.on == "call":
            raw = spec.get("symbols", [])
            listed = raw.items() if isinstance(raw, dict) else ((s, 0) for s in raw)
            pairs = list(listed)
            receivers, methods = spec.get("receivers", []), spec.get("methods", [])
            if bool(receivers) != bool(methods):
                raise ValueError(f"{rid}: receivers and methods go together")
            pairs += [(f"{r}.{m}", 0) for r in receivers for m in methods]
            if not pairs:
                raise ValueError(f"{rid}: needs symbols")
            for symbol, offset in pairs:
                if not _SYMBOL.match(symbol) or type(offset) is not int or offset < 0:
                    raise ValueError(f"{rid}: bad symbol {symbol!r}")
                if symbol in self.symbols:
                    raise ValueError(f"{rid}: duplicate symbol {symbol}")
                self.symbols[symbol] = offset

        self.classes: dict[str, tuple[str, tuple[str, ...], dict]] = {}
        self.table: _Table | None = None
        if self.on == "compose":
            self.table = tables.get(spec.get("table", ""))
            classes = spec.get("classes")
            if self.table is None or not classes:
                raise ValueError(f"{rid}: a compose rule needs a table and classes")
            for symbol, c in classes.items():
                if "." not in symbol or not _SYMBOL.match(symbol) or not c.get("prefix"):
                    raise ValueError(f"{rid}: bad class {symbol!r}")
                fallback = c.get("fallback")
                _check_entry(f"{rid}: fallback of {symbol}", fallback)
                if not fallback.get("family"):
                    raise ValueError(f"{rid}: fallback of {symbol} needs a family")
                self.classes[symbol] = (c["prefix"], tuple(c.get("defaults", ())), fallback)

        self.targets: dict[str, list[tuple[str, str]]] = {}
        self.keys: dict[str, str] = {}
        self.value: _Arg | None = None
        if self.on in ("assign", "key"):
            if self.on == "assign":
                targets = spec.get("targets") or {}
                for target, evidence in targets.items():
                    receiver, _, attr = target.rpartition(".")
                    if not receiver or not re.fullmatch(r"[a-z_]\w*", attr) or not evidence:
                        raise ValueError(f"{rid}: bad target {target!r}")
                    self.targets.setdefault(attr, []).append((receiver, evidence))
            else:
                self.keys = spec.get("keys") or {}
                if any(not k or not e for k, e in self.keys.items()):
                    raise ValueError(f"{rid}: bad key")
            if not self.targets and not self.keys:
                raise ValueError(f"{rid}: needs targets or keys")
            if "value" not in spec:
                raise ValueError(f"{rid}: needs a value")
            self.value = _Arg(rid, spec["value"], tables, value_only=True)
            if self.value.table is None:
                raise ValueError(f"{rid}: a value needs a table")
        self.gate: str | None = spec.get("gate")
        if self.gate is not None and self.gate not in gates:
            raise ValueError(f"{rid}: unknown gate {self.gate!r}")

        self.self_table: _Table | None = None
        self.self_fields: dict[str, str] = {}
        if "self" in spec:
            self.self_table = tables.get(spec["self"].get("table", ""))
            if self.self_table is None:
                raise ValueError(f"{rid}: unknown self table")
            self.self_fields = _fields(rid, spec["self"]["fields"], self.self_table)
            for symbol in self.symbols:
                if self.self_table.by_symbol(symbol) is None \
                        and self.self_table.by_symbol(symbol.rpartition(".")[0]) is None:
                    raise ValueError(f"{rid}: symbol {symbol} missing from its self table")
        self.args = [_Arg(rid, a, tables) for a in spec.get("args", ())]

        # ref: constant paths used as a value (a call argument or keyword value).
        self.refs: tuple[str, ...] = tuple(spec.get("refs", ()))
        self.as_mac: _Table | None = None
        if self.on == "ref":
            if not self.refs or self.self_table is None:
                raise ValueError(f"{rid}: a ref rule needs refs and a self table")
            for path in self.refs:
                if not _CONST_PATH.match(path) or self.self_table.by_symbol(path) is None:
                    raise ValueError(f"{rid}: ref {path!r} missing from its self table")
            if "as_mac" in spec:
                self.as_mac = tables.get(spec["as_mac"].get("table", ""))
                if self.as_mac is None or "display" not in self.self_table.fields():
                    raise ValueError(f"{rid}: as_mac needs a table and self entries with a display")

        # method: `<receiver>.<method>(...)` on any receiver.
        self.methods: tuple[str, ...] = ()
        self.receiver: tuple[_Table, dict[str, str]] | None = None
        self.props: tuple[str, ...] = tuple(spec.get("props", ()))
        self.digest: tuple[int, _Table, str] | None = None
        self.evidence: str = spec.get("class", "")
        # method -> positional arguments before its options argument.
        self.options: dict[str, int] = spec.get("options", {})
        if self.on == "method":
            self.methods = tuple(spec.get("methods", ()))
            if not self.methods or any(not re.fullmatch(r"[a-z_]\w*[?!]?", m) for m in self.methods):
                raise ValueError(f"{rid}: a method rule needs method names")
            if "receiver" in spec:
                table = tables.get(spec["receiver"].get("table", ""))
                if table is None or not table.symbols:
                    raise ValueError(f"{rid}: receiver needs a table of classes")
                self.receiver = (table, _fields(rid, spec["receiver"]["fields"], table))
            elif not self.props or not _CONST_PATH.match(self.evidence):
                raise ValueError(f"{rid}: a method rule without a receiver needs props and a class")
            if any(m not in self.methods or type(n) is not int or n < 0 for m, n in self.options.items()):
                raise ValueError(f"{rid}: options must map its methods to argument counts")
            if "digest" in spec:
                d = spec["digest"]
                table = tables.get(d.get("table", ""))
                if table is None or type(d.get("pos")) is not int or not _CONST_PATH.match(d.get("class", "")):
                    raise ValueError(f"{rid}: digest needs pos, table and class")
                self.digest = (d["pos"], table, d["class"])

        sets_family = ("family" in self.self_fields or self.on == "compose"
                       or any("family" in a.fields for a in self.args)
                       or (self.value is not None and "family" in self.value.fields)
                       or (self.receiver is not None and "family" in self.receiver[1]))
        if not self.base["family"] and not sets_family:
            raise ValueError(f"{rid}: no family and nothing extracts one")


class _Rules:
    def __init__(self) -> None:
        raw = _RULES_PATH.read_bytes()
        doc = json.loads(raw)
        if doc.get("schema") != 1 or not doc.get("about") or not doc.get("attribution"):
            raise ValueError("ruby.json: needs schema 1, about and attribution")
        self.version = hashlib.sha256(raw).hexdigest()[:12]
        self.roots: frozenset[str] = frozenset(doc["roots"])
        self.gates: dict[str, tuple[frozenset[str], frozenset[str]]] = {
            name: (frozenset(g["roots"]), frozenset(g["requires"])) for name, g in doc["gates"].items()}
        tables = {name: _Table(name, spec) for name, spec in doc["tables"].items()}
        for table in tables.values():
            table.link(tables)
        # symbol -> (rule, argument offset); bare (receiverless) names separately.
        self.call: dict[str, tuple[_Rule, int]] = {}
        self.bare: dict[str, tuple[_Rule, int]] = {}
        self.compose: dict[str, _Rule] = {}
        self.assign: dict[str, list[tuple[_Rule, str, str]]] = {}
        self.key: dict[str, list[tuple[_Rule, str]]] = {}
        self.ref: dict[str, _Rule] = {}
        self.method: dict[str, list[_Rule]] = {}
        # Classes a receiver can be proven to be (`k.is_a?(C)`, `k = C.new`).
        type_classes: set[str] = set()
        self.gate_roots: frozenset[str] = frozenset().union(*(r for r, _ in self.gates.values()))
        seen: set[str] = set()
        paths: set[str] = set()
        words: set[str] = set()
        for spec in doc["rules"]:
            rule = _Rule(spec, tables, self.gates)
            if rule.id in seen:
                raise ValueError(f"duplicate rule id {rule.id}")
            seen.add(rule.id)
            for symbol, offset in rule.symbols.items():
                index = self.call if "." in symbol else self.bare
                if symbol in index or symbol in self.compose:
                    raise ValueError(f"{rule.id}: symbol {symbol} is already matched by another rule")
                index[symbol] = (rule, offset)
            for symbol in rule.classes:
                if symbol in self.call or symbol in self.compose:
                    raise ValueError(f"{rule.id}: symbol {symbol} is already matched by another rule")
                self.compose[symbol] = rule
            for attr, targets in rule.targets.items():
                for receiver, evidence in targets:
                    self.assign.setdefault(attr, []).append((rule, receiver, evidence))
                words.add(attr)
            for key, evidence in rule.keys.items():
                self.key.setdefault(key, []).append((rule, evidence))
                words.add(key)
            for path in rule.refs:
                if path in self.ref:
                    raise ValueError(f"{rule.id}: ref {path} is already matched by another rule")
                self.ref[path] = rule
            for method in rule.methods:
                self.method.setdefault(method, []).append(rule)
                if rule.receiver is None:
                    words.add(method)
                    paths.add(rule.evidence)
            if rule.receiver is not None:
                type_classes.update(rule.receiver[0].symbols)
        self.type_classes: frozenset[str] = frozenset(type_classes)
        for symbol in (*self.call, *self.compose):
            paths.add(symbol.rpartition(".")[0])
        for table in tables.values():
            for symbol in table.symbols:
                paths.add(symbol.rpartition(".")[0] if "." in symbol else symbol)
            for factory in table.factories:
                paths.add(factory.rpartition(".")[0])
        for path in paths:
            if _root(path) not in self.roots:
                raise ValueError(f"symbol {path} has no root in 'roots'")
        # Constant paths a rule or table can name, for `include` resolution.
        self.paths: frozenset[str] = frozenset(paths)
        words.update(self.roots)
        words.update(self.bare)
        self.prefilter = re.compile(
            rb"\b(?:" + b"|".join(re.escape(w.encode()) for w in sorted(words)) + rb")\b")


_R = _Rules()
RULES_VERSION = _R.version


# --------------------------------------------------------------------------
# One file
# --------------------------------------------------------------------------

class _File:
    """Tokens, bracket pairs and file-level bindings of one Ruby source."""

    def __init__(self, src: str, file_path: str) -> None:
        toks = tokenize(src)
        last = toks[-1].line if toks else 1
        self.n = len(toks)
        # Sentinels: lookahead (and toks[-1] lookbehind) never needs a bounds check.
        self.toks: list[Token] = toks + [Token("eof", "", last)] * 8
        self.pair = self._pairs()
        self.file_path = file_path
        self.aliases: dict[str, str] = {}
        self.includes: list[str] = []
        self.literals: dict[str, int] = {}
        self.roots_seen: set[str] = set()
        self.requires: set[str] = set()
        # receiver name -> classes it is proven to be (method rules' 'receiver').
        self.types: dict[str, set[str]] = {}
        self.consumed: set[int] = set()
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

    def _scope(self, i: int) -> bool:
        """``::`` at i, i+1."""
        return self._is(i, ":") and self._is(i + 1, ":")

    def _const(self, i: int) -> bool:
        t = self.toks[i]
        return t.kind == "ident" and t.value[:1].isupper()

    def _statement_start(self, i: int) -> bool:
        prev = self.toks[i - 1] if i > 0 else None
        return prev is None or prev.line < self.toks[i].line or (prev.kind == "punct" and prev.value == ";")

    def _simple_assign(self, i: int) -> bool:
        """``=`` at i is an assignment, not ``==``, ``=~``, ``=>`` or part of ``<=`` etc."""
        if not self._is(i, "="):
            return False
        nxt = self.toks[i + 1]
        return not (nxt.kind == "punct" and nxt.value in "=~>")

    def _path_start(self, i: int) -> bool:
        """Whether a constant path may start at the ident at i (not after
        ``.``, ``&.`` or a ``::`` that continues another path)."""
        prev = self.toks[i - 1] if i > 0 else None
        if prev is None:
            return True
        if prev.kind == "punct" and prev.value == ".":
            return False
        if i >= 2 and self._scope(i - 2):
            before = self.toks[i - 3] if i >= 3 else None
            return before is None or before.line < self.toks[i - 2].line or not (
                before.kind == "ident" or (before.kind == "punct" and before.value in ")]"))
        return True

    def _path(self, i: int) -> tuple[str, int]:
        """Constant path text starting at i (optionally after ``::``) and the index past it."""
        if self._scope(i):
            i += 2
        if not self._const(i):
            return "", i
        parts = [self.toks[i].value]
        j = i + 1
        while self._scope(j) and self._const(j + 2):
            parts.append(self.toks[j + 2].value)
            j += 3
        return "::".join(parts), j

    def _canon(self, path: str) -> str:
        head, sep, rest = path.partition("::")
        target = self.aliases.get(head)
        if target is not None:
            return target + sep + rest
        if path not in _R.paths:
            for module in self.includes:
                candidate = module + "::" + path
                if candidate in _R.paths:
                    return candidate
        return path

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

    def _bare_args(self, k: int) -> list[tuple[int, int]]:
        """Arguments of a call without parentheses, starting at k: up to the
        end of the line (unless a ',' or operator continues it), a block, a
        modifier keyword or a closing bracket."""
        toks, pair = self.toks, self.pair
        first = toks[k]
        if first.line != toks[k - 1].line:
            return []
        if first.kind not in _ARG_START_KINDS and not self._scope(k):
            return []
        if first.kind == "ident" and first.value in _STOP_WORDS:
            return []
        items: list[tuple[int, int]] = []
        s = j = k
        while j < self.n:
            t = toks[j]
            if j > k and t.line > toks[j - 1].line:
                prev = toks[j - 1]
                if not (prev.kind == "punct" and prev.value in _CONTINUES):
                    break
            if t.kind == "ident" and t.value in _STOP_WORDS:
                break
            if t.kind == "punct":
                v = t.value
                if v in ")]};":
                    break
                if v == ",":
                    items.append((s, j))
                    s = j = j + 1
                    continue
                if v in _OPEN:
                    if v == "{" and (j == s or not (toks[j - 1].kind == "punct" and toks[j - 1].value in ":>")):
                        break
                    if pair[j] < 0:
                        break
                    j = pair[j] + 1
                    continue
            j += 1
        if s < j:
            items.append((s, j))
        return items

    def _value_end(self, j: int) -> int:
        """End of the expression starting at j: the first depth-0 ``, ; ) ] }``,
        modifier keyword, or token on a later line."""
        toks, pair = self.toks, self.pair
        start = j
        while j < self.n:
            t = toks[j]
            if j > start and t.line > toks[j - 1].line:
                return j
            if t.kind == "punct":
                if t.value in _OPEN and pair[j] > j:
                    j = pair[j] + 1
                    continue
                if t.value in ",;)]}":
                    return j
            elif t.kind == "ident" and t.value in _STOP_WORDS and j > start:
                return j
            j += 1
        return j

    def _strip(self, s: int, e: int) -> tuple[int, int]:
        """Drop wrapping parentheses and trailing ``.freeze`` / ``.to_s`` / ``.to_sym``."""
        for _ in range(4):
            if e - s > 1 and self._is(s, "(") and self.pair[s] == e - 1:
                s, e = s + 1, e - 1
            elif e - s > 2 and self._is(e - 2, ".") and self.toks[e - 1].value in _KEEP_VALUE \
                    and self.toks[e - 1].kind == "ident":
                e -= 2
            else:
                break
        return s, e

    def _literal(self, s: int, e: int) -> str | int | None:
        """A string/symbol/integer literal (or a name assigned once in the
        file to one), else None."""
        s, e = self._strip(s, e)
        if e - s != 1:
            return None
        t = self.toks[s]
        if t.kind == "ident":
            index = self.literals.get(t.value)
            if index is None:
                return None
            t = self.toks[index]
        if t.kind in ("string", "symbol"):
            return t.value
        if t.kind == "number":
            text = t.value.replace("_", "")
            try:
                return int(text, 16) if text[:2] in ("0x", "0X") else int(text)
            except ValueError:
                return None
        return None

    # ---- bindings --------------------------------------------------------

    def bind_pass(self) -> None:
        """Single-assignment literals and constant aliases, ``include``d
        modules, root constants and requires (for gates), and the classes a
        receiver name is proven to be (``k.is_a?(C)``, ``k = C.new(...)``)."""
        toks = self.toks
        counts: dict[str, int] = {}
        candidates: dict[str, int] = {}
        aliases: dict[str, str] = {}
        hints: list[tuple[str, str]] = []
        gate_roots = _R.gate_roots
        for i in range(self.n):
            t = toks[i]
            if t.kind != "ident":
                continue
            v = t.value
            if v in gate_roots and self._path_start(i):
                self.roots_seen.add(v)
            if v == "require":
                j = i + 2 if self._is(i + 1, "(") else i + 1
                if toks[j].kind == "string":
                    self.requires.add(toks[j].value)
                continue
            if v == "include" and toks[i + 1].line == t.line:
                path, _ = self._path(i + 1)
                if path:
                    self.includes.append(path)
                continue
            if v in _TYPE_CHECKS and self._is(i - 1, ".") and toks[i - 2].kind == "ident" \
                    and not self._const(i - 2) and not self._is(i - 3, "."):
                path, _ = self._path(i + 2 if self._is(i + 1, "(") else i + 1)
                if path:
                    hints.append((toks[i - 2].value, path))
                continue
            if self._is(i - 1, ".") or (i >= 2 and self._scope(i - 2)):
                continue
            # Assignments: `x = …` and compound `x += …`, `x ||= …`.
            j = i + 1
            while j < i + 3 and toks[j].kind == "punct" and toks[j].value in "+-*/%|&^<>":
                j += 1
            if not self._simple_assign(j):
                continue
            counts[v] = counts.get(v, 0) + 1
            if j != i + 1 or not self._statement_start(i):
                continue
            end = self._value_end(j + 1)
            s, e = self._strip(j + 1, end)
            if e - s == 1 and toks[s].kind in _LITERAL_KINDS:
                candidates[v] = s
            elif v[:1].isupper():
                path, k = self._path(j + 1)
                if path and k == e and _root(path) in _R.roots:
                    aliases[v] = path
            else:
                path, k = self._path(j + 1)
                if path and self._is(k, ".") and toks[k + 1].kind == "ident":
                    hints.append((v, path))
        self.literals = {name: s for name, s in candidates.items() if counts.get(name) == 1}
        self.aliases = {name: path for name, path in aliases.items() if counts.get(name) == 1}
        for name, path in hints:
            path = self._canon(path)
            if path in _R.type_classes:
                self.types.setdefault(name, set()).add(path)

    def _gate(self, rule: _Rule) -> bool:
        if rule.gate is None:
            return True
        roots, requires = _R.gates[rule.gate]
        return bool(self.roots_seen & roots) or bool(self.requires & requires)

    # ---- argument values -------------------------------------------------

    def _entry_key(self, s: int, e: int) -> tuple[str | None, int] | None:
        """For a hash entry ``key: v`` / ``:key => v`` / ``'key' => v``: (key
        or None when not static, value start). None if not an entry."""
        toks = self.toks
        t = toks[s]
        if t.kind in ("ident", "string") and self._is(s + 1, ":") and s + 2 <= e \
                and (not self._is(s + 2, ":") or self._is(s + 3, ":")):
            return t.value, s + 2
        if self._is(s + 1, "=") and self._is(s + 2, ">"):
            return (t.value if t.kind in ("symbol", "string") else None), s + 3
        j = s
        while j < e:
            tj = toks[j]
            if tj.kind == "punct":
                if tj.value in _OPEN and self.pair[j] > j:
                    j = self.pair[j] + 1
                    continue
                if tj.value == "=" and self._is(j + 1, ">"):
                    return None, j + 2
            j += 1
        return None

    def _split_args(self, items: list[tuple[int, int]]):
        """(positional ranges, keyword ranges, index of the first splat or
        None, whether a ``**`` hides keywords)."""
        positional: list[tuple[int, int]] = []
        kwargs: dict[str, tuple[int, int]] = {}
        splat: int | None = None
        double = False
        for s, e in items:
            if self._is(s, "*"):
                if self._is(s + 1, "*"):
                    double = True
                elif splat is None:
                    splat = len(positional)
                continue
            if self._is(s, "&") and e - s <= 2:
                continue
            entry = self._entry_key(s, e)
            if entry is not None:
                key, vs = entry
                if key is not None and vs < e:
                    kwargs.setdefault(key, (vs, e))
                continue
            positional.append((s, e))
        return positional, kwargs, splat, double

    def _hash_prop(self, s: int, e: int, prop: str) -> tuple[int, int] | object:
        """Range of key *prop* in the hash literal ``{…}`` spanning [s, e)."""
        if not (self._is(s, "{") and self.pair[s] == e - 1):
            return _UNREADABLE
        for hs, he in self._items(s):
            entry = self._entry_key(hs, he)
            if entry is not None and entry[0] == prop and entry[1] < he:
                return entry[1], he
        return _ABSENT

    def _resolve(self, s: int, e: int, table: _Table | None) -> list[dict] | None:
        """Table entries for the value in [s, e): one per array element; []
        for a literal the table does not know; None if not readable."""
        s, e = self._strip(s, e)
        if s >= e:
            return None
        if self._is(s, "[") and self.pair[s] == e - 1:
            hits: list[dict] = []
            readable = False
            for es, ee in self._items(s)[:_MAX_ELEMENTS]:
                got = self._scalar(es, ee, table)
                if got is not None:
                    readable = True
                    if got:
                        hits.append(got)
            return hits if readable else None
        got = self._scalar(s, e, table)
        return None if got is None else ([got] if got else [])

    def _scalar(self, s: int, e: int, table: _Table | None) -> dict | None:
        """Entry ({} when unknown) for one value, or None if not readable."""
        s, e = self._strip(s, e)
        lit = self._literal(s, e)
        if lit is not None:
            return _literal_entry(lit, table) or {}
        if table is None or not (self._const(s) or (self._scope(s) and self._const(s + 2))):
            return None
        path, j = self._path(s)
        path = self._canon(path)
        toks = self.toks
        is_new = self._is(j, ".") and toks[j + 1].kind == "ident" and toks[j + 1].value == "new"
        if j == e or (is_new and (j + 2 == e or (self._is(j + 2, "(") and self.pair[j + 2] == j + 3 == e - 1))):
            entry = table.by_symbol(path)
            if entry is None:
                return None
            self.consumed.add(s)
            return entry
        if self._is(j, ".") and toks[j + 1].kind == "ident" and f"{path}.{toks[j + 1].value}" in table.factories \
                and self._is(j + 2, "(") and self.pair[j + 2] == e - 1:
            args = self._items(j + 2)
            name = self._literal(*args[0]) if args else None
            if name is None:
                return None
            self.consumed.add(s)
            return _literal_entry(name, table) or {}
        return None

    def _arg(self, arg: _Arg, offset: int, positional, kwargs, splat, double) -> list[dict] | object:
        """Entries for one rule argument, or _ABSENT / _UNREADABLE."""
        rng: tuple[int, int] | object = _ABSENT
        index = None if arg.pos is None else arg.pos + offset
        if arg.prop is not None:
            if arg.prop in kwargs:
                rng = kwargs[arg.prop]
            elif double:
                rng = _UNREADABLE
            elif index is not None and index < len(positional) and (splat is None or index < splat):
                rng = self._hash_prop(*positional[index], arg.prop)
            elif splat is not None:
                rng = _UNREADABLE
        elif index is not None:
            if splat is not None and index >= splat:
                rng = _UNREADABLE
            elif index < len(positional):
                rng = positional[index]
        if rng is _ABSENT or rng is _UNREADABLE:
            return rng
        got = self._resolve(rng[0], rng[1], arg.table)
        return _UNREADABLE if got is None else got

    # ---- emission --------------------------------------------------------

    def _emit(self, rule: _Rule, dets: list[dict], line: int, evidence: str) -> None:
        for d in dets:
            if not d.get("family"):
                continue
            det = {f: d.get(f, "") for f in _FIELDS}
            det.update(file_path=self.file_path, line=line, rule_id=rule.id, evidence=evidence, detector=DETECTOR)
            self.out.append(det)

    @staticmethod
    def _apply(dets: list[dict], entries: list[dict], arg: _Arg) -> list[dict]:
        out: list[dict] = []
        for d in dets:
            if arg.when is not None and d.get("family") not in arg.when:
                out.append(d)
                continue
            for entry in entries:
                nd = dict(d)
                for target, source in arg.fields.items():
                    if source in entry:
                        nd[target] = entry[source]
                out.append(nd)
        return out[:_MAX_ELEMENTS]

    def _call(self, rule: _Rule, symbol: str, offset: int, items: list[tuple[int, int]], line: int) -> None:
        dets = [dict(rule.base)]
        if rule.self_table is not None:
            entry = rule.self_table.by_symbol(symbol) or rule.self_table.by_symbol(symbol.rpartition(".")[0])
            for target, source in rule.self_fields.items():
                dets[0][target] = entry[source]
        if rule.args:
            split = self._split_args(items)
            for arg in rule.args:
                got = self._arg(arg, offset, *split)
                if got is _ABSENT:
                    if arg.default is None:
                        continue
                    got = [arg.default]
                elif got is _UNREADABLE or not got:
                    continue
                dets = self._apply(dets, got, arg)
        self._emit(rule, dets, line, symbol)

    def _compose(self, rule: _Rule, symbol: str, items: list[tuple[int, int]], line: int) -> None:
        prefix, defaults, fallback = rule.classes[symbol]
        parts: list[str] | None = list(defaults) if not items else []
        for s, e in items:
            value = self._literal(s, e)
            if value is None or self._is(s, "*"):
                parts = None
                break
            parts.append(str(value))
        entry = None
        if parts is not None:
            entry = rule.table.by_string(_norm("-".join((prefix, *parts))))
        base = dict(rule.base)
        base.update(fallback if entry is None or not entry.get("family") else entry)
        self._emit(rule, [base], line, symbol)

    def _valued(self, rule: _Rule, s: int, e: int, line: int, evidence: str) -> None:
        got = self._resolve(s, e, rule.value.table)
        if got:
            self._emit(rule, self._apply([dict(rule.base)], got, rule.value), line, evidence)

    def _receiver(self, i: int) -> str:
        """Name of the receiver ending at i: a constant path or an identifier."""
        toks = self.toks
        if toks[i].kind != "ident":
            return ""
        k = i
        while k >= 3 and self._scope(k - 2) and self._const(k - 3):
            k -= 3
        if k < i:
            return "::".join(toks[x].value for x in range(k, i + 1, 3))
        return toks[i].value

    def _refs(self, open_i: int) -> None:
        """Rule constants passed as a whole argument or keyword value of the
        call whose ``(`` is at open_i (``new('HS256', OpenSSL::Digest::SHA256)``).
        A sibling string literal the rule's 'as_mac' table names an HMAC makes
        the digest an HMAC digest."""
        toks = self.toks
        found: list[tuple[int, _Rule, str]] = []
        literals: list[str] = []
        for s, e in self._items(open_i):
            entry = self._entry_key(s, e)
            vs, ve = self._strip(entry[1] if entry is not None else s, e)
            if self._const(vs) or (self._scope(vs) and self._const(vs + 2)):
                path, k = self._path(vs)
                path = self._canon(path)
                rule = _R.ref.get(path)
                if k == ve and rule is not None and vs not in self.consumed:
                    found.append((vs, rule, path))
            elif entry is None:
                lit = self._literal(vs, ve)
                if type(lit) is str:
                    literals.append(lit)
        for vs, rule, path in found:
            self.consumed.add(vs)
            entry = rule.self_table.by_symbol(path)
            base = dict(rule.base)
            for target, source in rule.self_fields.items():
                base[target] = entry[source]
            if rule.as_mac is not None and any(
                    (rule.as_mac.by_string(_norm(lit)) or {}).get("family") == "HMAC" for lit in literals):
                base.update(family="HMAC", primitive="mac", parameter=entry["display"])
            self._emit(rule, [base], toks[vs].line, path)

    def _method(self, i: int, name: str) -> None:
        """``<receiver>.<name>(...)`` against the method rules for name."""
        toks = self.toks
        positional, kwargs, splat, double = self._split_args(self._call_args(i + 1))
        for rule in _R.method[name]:
            if rule.props and (double or any(p not in kwargs for p in rule.props)):
                continue
            if rule.digest is not None:
                pos, table, cls = rule.digest
                if pos >= len(positional) or (splat is not None and pos >= splat):
                    continue
                s, e = self._strip(*positional[pos])
                lit = self._literal(s, e)
                if lit is not None:
                    if type(lit) is not str or _literal_entry(lit, table) is None:
                        continue
                elif not (self._const(s) or (self._scope(s) and self._const(s + 2))):
                    continue
                else:
                    path = self._canon(self._path(s)[0])
                    if path != cls and not path.startswith(cls + "::"):
                        continue
            base = dict(rule.base)
            evidence = rule.evidence
            if rule.receiver is not None:
                recv = toks[i - 2]
                if recv.kind != "ident" or self._const(i - 2) or self._is(i - 3, "."):
                    continue
                classes = self.types.get(recv.value)
                if not classes or len(classes) != 1:
                    continue
                evidence = next(iter(classes))
                table, fields = rule.receiver
                entry = table.by_symbol(evidence)
                for target, source in fields.items():
                    base[target] = entry[source]
            # The receiver table's mode is the library default: any options
            # argument may change the padding, so it is then unknown.
            arity = rule.options.get(name)
            if arity is not None and (len(positional) > arity or kwargs or splat is not None or double):
                base["mode"] = ""
            self._emit(rule, [base], toks[i].line, f"{evidence}#{name}")

    # ---- matching --------------------------------------------------------

    def match_pass(self) -> None:
        toks = self.toks
        for i in range(self.n):
            t = toks[i]
            if t.kind not in ("ident", "symbol", "string"):
                continue
            v = t.value
            # Hash keys and keyword arguments.
            if v in _R.key:
                vs = 0
                if t.kind != "symbol" and self._is(i + 1, ":") and (not self._is(i + 2, ":") or self._is(i + 3, ":")):
                    vs = i + 2
                elif t.kind != "ident" and self._is(i + 1, "=") and self._is(i + 2, ">"):
                    vs = i + 3
                if vs:
                    ve = self._value_end(vs)
                    for rule, evidence in _R.key[v]:
                        if self._gate(rule):
                            self._valued(rule, vs, ve, t.line, evidence)
            if t.kind != "ident":
                continue
            # Constants passed as values, and methods on any receiver.
            if _R.ref and self._is(i + 1, "(") and v not in _TYPE_CHECKS and toks[i - 1].value != "def":
                self._refs(i + 1)
            if v in _R.method and self._is(i - 1, "."):
                self._method(i, v)
            # Attribute assignments `recv.attr = value` / `recv.attr ||= value`.
            if v in _R.assign and self._is(i - 1, "."):
                j = i + 1
                if self._is(j, "|") and self._is(j + 1, "|"):
                    j += 2
                if self._simple_assign(j):
                    receiver = self._receiver(i - 2)
                    if self._is(i - 2, "&"):
                        receiver = self._receiver(i - 3)
                    ve = self._value_end(j + 1)
                    for rule, want, evidence in _R.assign[v]:
                        if (want == "*" or want == receiver) and self._gate(rule):
                            self._valued(rule, j + 1, ve, t.line, evidence)
                continue
            if i in self.consumed:
                continue
            # Receiverless calls.
            if v in _R.bare and not self._is(i - 1, ".") and not (i > 0 and toks[i - 1].value == "def"):
                rule, offset = _R.bare[v]
                self._call(rule, v, offset, self._call_args(i + 1), t.line)
                continue
            if not self._const(i) or not self._path_start(i):
                continue
            path, j = self._path(i)
            if self._is(j, "&"):
                j += 1
            if not (self._is(j, ".") and toks[j + 1].kind == "ident"):
                continue
            symbol = f"{self._canon(path)}.{toks[j + 1].value}"
            hit = _R.call.get(symbol)
            if hit is not None:
                self._call(hit[0], symbol, hit[1], self._call_args(j + 2), t.line)
                continue
            rule = _R.compose.get(symbol)
            if rule is not None:
                self._compose(rule, symbol, self._call_args(j + 2), t.line)

    def _call_args(self, k: int) -> list[tuple[int, int]]:
        if self._is(k, "("):
            return self._items(k)
        return self._bare_args(k)


def detect_source(src: str, file_path: str) -> list[dict]:
    """Detections for one Ruby source text (unsorted, may contain duplicates)."""
    f = _File(src, file_path)
    f.bind_pass()
    f.match_pass()
    return f.out


# --------------------------------------------------------------------------
# Tree walk
# --------------------------------------------------------------------------

def scan(root: str, is_excluded: Callable[[str], bool], stats: dict | None = None) -> list[dict]:
    """Detections for every Ruby source under ``root`` (``*.rb``, ``*.rake``,
    ``*.gemspec``, ``Rakefile``, ``Gemfile``), sorted by (file_path, line,
    rule_id, ...). ``is_excluded`` gets repo-relative POSIX paths of
    directories (no trailing slash; True prunes the subtree) and of files.
    ``.git`` is always skipped and symlinks are never followed. ``stats``, if
    given, receives counters: files_seen, files_parsed (tokenized),
    files_skipped (not regular / too large / unreadable) and files_prefiltered
    (mention no root constant, call or key a rule needs, so never tokenized)."""
    counts = {"files_seen": 0, "files_parsed": 0, "files_skipped": 0, "files_prefiltered": 0}
    found: list[dict] = []
    for rel, data in walk(root, is_excluded, _accept, counts):
        if not _R.prefilter.search(data):
            counts["files_prefiltered"] += 1
            continue
        counts["files_parsed"] += 1
        found.extend(run_file(counts, rel, lambda: detect_source(data.decode("utf-8", errors="replace"), rel)))
    if stats is not None:
        stats.update(counts)
    return finalize(found)


__all__ = ["DETECTOR", "MAX_FILE_BYTES", "RULES_VERSION", "detect_source", "scan"]
