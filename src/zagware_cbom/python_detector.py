"""CBOM detector for Python source (docs/specs/cbom.md §7 Phase 2).

Parses ``*.py`` files with the stdlib :mod:`ast` (scanned code is never
imported or executed), resolves import aliases to fully-qualified names and
matches them against the data-driven rules in ``rules/python.json``. Output is
the detection dict shared with the Go detector; classification is the
scanner's job.

Scanned trees are attacker-authored: symlinks are never followed, only
regular files up to ``MAX_FILE_BYTES`` are read, unparsable files are
skipped, and a detection carries no source text beyond its ``evidence``
symbol (always one of the rule symbols) and table-derived or small-integer
parameters.

An MD5 or SHA-1 hash call additionally carries ``"context": "non-security"``
when it passes ``usedforsecurity=False`` or its value provably flows only into
cache / ETag / checksum / dedupe names (a documented heuristic, see
``_Flow``); otherwise the key is absent.
"""
from __future__ import annotations

import ast
import hashlib
import json
import logging
import re
import typing
from collections.abc import Callable
from pathlib import Path

from .common import (ASSET_TYPES, FAMILIES, MAX_FILE_BYTES, PARSE_ERROR, PRIMITIVES, finalize, not_inspected,
                     run_file, walk)

DETECTOR = "zagware:python"

_RULES_PATH = Path(__file__).with_name("rules") / "python.json"
_log = logging.getLogger(__name__)

_FIELDS = ("asset_type", "primitive", "family", "parameter", "mode", "oid")
_RULE_ID = re.compile(r"ZCB-PY-\d{4}\Z")
_NON_ALNUM = re.compile(r"[^a-z0-9]")
# Literal ints accepted as parameters (key sizes); bigger ones are not sizes.
_MAX_INT_PARAM = 1_000_000
_MAX_STR_LITERAL = 64
# Hops followed through same-file constants (``A = B``, ``B = 'sha256'``).
_MAX_CONSTANT_DEPTH = 8
_TYPE_CHECKS = frozenset({"isinstance", "issubclass"})


def _norm(text: str) -> str:
    return _NON_ALNUM.sub("", text.lower())


class _Table:
    __slots__ = ("entries", "strings", "symbols", "suffixes")

    def __init__(self, name: str, spec: dict) -> None:
        self.entries: dict[str, dict] = spec["entries"]
        self.strings: dict[str, str] = spec.get("strings", {})
        self.symbols: dict[str, str] = spec.get("symbols", {})
        self.suffixes: dict[str, str] = spec.get("suffixes", {})
        for key in (*self.entries, *self.strings):
            if _norm(key) != key:
                raise ValueError(f"table {name}: key {key!r} is not normalised")
        for mapping in (self.strings, self.symbols, self.suffixes):
            for key, target in mapping.items():
                if target not in self.entries:
                    raise ValueError(f"table {name}: {key!r} -> unknown entry {target!r}")
        for key, entry in self.entries.items():
            if entry.get("family", "JWT-none") not in FAMILIES:
                raise ValueError(f"table {name}: entry {key!r} family not in vocabulary")
            if entry.get("primitive", "other") not in PRIMITIVES:
                raise ValueError(f"table {name}: entry {key!r} primitive not recognised")

    def by_string(self, key: str) -> dict | None:
        return self.entries.get(self.strings.get(key, key))

    def by_symbol(self, qualname: str) -> dict | None:
        target = self.symbols.get(qualname)
        if target is None and self.suffixes:
            target = self.suffixes.get(qualname.rpartition(".")[2])
        return None if target is None else self.entries[target]


class _Arg:
    __slots__ = ("pos", "kw", "table", "fields", "default")

    def __init__(self, rule_id: str, spec: dict, tables: dict[str, _Table]) -> None:
        self.pos: int | None = spec.get("pos")
        self.kw: str | None = spec.get("kw")
        if self.pos is None and self.kw is None:
            raise ValueError(f"{rule_id}: argument needs pos or kw")
        table = spec.get("table")
        if table is not None and table not in tables:
            raise ValueError(f"{rule_id}: unknown table {table!r}")
        self.table: _Table | None = tables[table] if table else None
        self.fields = _fields(rule_id, spec["fields"], self.table)
        self.default = None
        if "default" in spec:
            self.default = _literal_entry(spec["default"], self.table)
            if self.default is None:
                raise ValueError(f"{rule_id}: default {spec['default']!r} does not resolve")


_REF_CONTEXTS = frozenset({"any", "argument", "dict_value"})


class _Rule:
    __slots__ = ("id", "on", "symbols", "base", "self_table", "self_fields", "args", "within", "ref_in",
                 "siblings")

    def __init__(self, spec: dict, tables: dict[str, _Table]) -> None:
        rid = spec["id"]
        if not _RULE_ID.match(rid) or not spec.get("note") or not spec.get("symbols"):
            raise ValueError(f"rule {rid!r}: needs a ZCB-PY-NNNN id, a note and symbols")
        self.id: str = rid
        self.on = frozenset(spec.get("on", ("call",)))
        if not self.on or not self.on <= {"call", "ref"}:
            raise ValueError(f"{rid}: 'on' must be call and/or ref")
        self.symbols: list[str] = spec["symbols"]
        self.base = {f: spec.get(f, "") for f in _FIELDS}
        if self.base["asset_type"] not in ASSET_TYPES:
            raise ValueError(f"{rid}: bad asset_type")
        self.self_table: _Table | None = None
        self.self_fields: dict[str, str] = {}
        if "self" in spec:
            self.self_table = tables[spec["self"]["table"]]
            self.self_fields = _fields(rid, spec["self"]["fields"], self.self_table)
            for symbol in self.symbols:
                if self.self_table.by_symbol(symbol) is None:
                    raise ValueError(f"{rid}: symbol {symbol} missing from its self table")
        self.args = [_Arg(rid, a, tables) for a in spec.get("args", ())]
        # within: method name -> fields, for a call that only means something
        # as a direct argument of `<receiver>.<method>(...)`.
        self.within: dict[str, dict[str, str]] = spec.get("within", {})
        if self.within and self.on != {"call"}:
            raise ValueError(f"{rid}: 'within' applies to calls only")
        for method, patch in self.within.items():
            if not method.isidentifier() or not patch or not set(patch) <= set(_FIELDS) \
                    or patch.get("family", "RSA") not in FAMILIES or patch.get("primitive", "pke") not in PRIMITIVES:
                raise ValueError(f"{rid}: bad within entry {method!r}")
        self.ref_in: str = spec.get("ref_in", "any")
        if self.ref_in not in _REF_CONTEXTS or (self.ref_in != "any" and "ref" not in self.on):
            raise ValueError(f"{rid}: bad ref_in")
        self.siblings: tuple[_Table, dict[str, str]] | None = None
        if "siblings" in spec:
            if self.ref_in != "dict_value":
                raise ValueError(f"{rid}: 'siblings' needs ref_in dict_value")
            table = tables[spec["siblings"]["table"]]
            self.siblings = (table, _fields(rid, spec["siblings"]["fields"], table))
        sets_family = ("family" in self.self_fields
                       or any("family" in a.fields for a in self.args))
        if self.base["family"]:
            if self.base["family"] not in FAMILIES:
                raise ValueError(f"{rid}: family not in vocabulary")
        elif not sets_family:
            raise ValueError(f"{rid}: no family and nothing extracts one")
        if self.base["primitive"] and self.base["primitive"] not in PRIMITIVES:
            raise ValueError(f"{rid}: primitive not recognised")


def _fields(rule_id: str, spec: list | dict, table: _Table | None) -> dict[str, str]:
    fields = {f: f for f in spec} if isinstance(spec, list) else dict(spec)
    for target, source in fields.items():
        if target not in _FIELDS:
            raise ValueError(f"{rule_id}: cannot set field {target!r}")
        if table is None:
            if source != "value":
                raise ValueError(f"{rule_id}: literal extractor can only copy 'value'")
        elif any(source not in e for e in table.entries.values()):
            raise ValueError(f"{rule_id}: table entries lack field {source!r}")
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


def _load_rules() -> tuple[str, dict[str, str], dict[str, _Rule], dict[str, _Rule], frozenset[str], re.Pattern[bytes]]:
    raw = _RULES_PATH.read_bytes()
    doc = json.loads(raw)
    tables = {name: _Table(name, spec) for name, spec in doc["tables"].items()}
    call_rules: dict[str, _Rule] = {}
    ref_rules: dict[str, _Rule] = {}
    seen_ids: set[str] = set()
    symbols: set[str] = set()
    for spec in doc["rules"]:
        rule = _Rule(spec, tables)
        if rule.id in seen_ids:
            raise ValueError(f"duplicate rule id {rule.id}")
        seen_ids.add(rule.id)
        for symbol in rule.symbols:
            for kind, index in (("call", call_rules), ("ref", ref_rules)):
                if kind in rule.on:
                    if symbol in index:
                        raise ValueError(f"{symbol} matched by {index[symbol].id} and {rule.id}")
                    index[symbol] = rule
            symbols.add(symbol)
    for table in tables.values():
        symbols.update(table.symbols)
    aliases: dict[str, str] = doc.get("aliases", {})
    # Every dotted prefix of a known symbol: a star import only binds names
    # that lead to one.
    prefixes = set()
    for symbol in symbols:
        parts = symbol.replace("()", "").split(".")
        prefixes.update(".".join(parts[:i]) for i in range(1, len(parts) + 1))
    # A file can only resolve a rule symbol through an import naming its root
    # module, so files mentioning none of the roots are not parsed at all.
    roots = {p.split(".")[0] for p in (*prefixes, *aliases)}
    prefilter = re.compile(rb"\b(?:" + b"|".join(re.escape(r.encode()) for r in sorted(roots)) + rb")\b")
    version = hashlib.sha256(raw).hexdigest()[:12]
    return version, aliases, call_rules, ref_rules, frozenset(prefixes), prefilter


RULES_VERSION, _ALIASES, _CALL_RULES, _REF_RULES, _KNOWN_PREFIXES, _PREFILTER = _load_rules()


def _canonical(qualname: str) -> str:
    """Rewrite the longest aliased dotted prefix (Cryptodome -> Crypto, ...)."""
    if not _ALIASES:
        return qualname
    end = len(qualname)
    while end > 0:
        prefix = qualname[:end]
        target = _ALIASES.get(prefix)
        if target is not None:
            return target + qualname[end:]
        end = qualname.rfind(".", 0, end)
    return qualname


# --------------------------------------------------------------------------
# Scopes and name resolution
# --------------------------------------------------------------------------

_NOT_FOUND = object()


class _Scope:
    """Flow-insensitive bindings of one Python scope. An import binding wins
    over plain assignments in the same scope (``try: import X`` / ``except:
    X = None``); def/class/parameter/relative-import bindings hide imports
    from enclosing scopes; a name assigned exactly once from a call is an
    instance of that call's result (``key = crypto.PKey()``). The value of a
    name assigned exactly once (and of a class body's such names, for
    ``Class.NAME``) is kept for argument values (``KEY_SIZE = 2048``)."""

    __slots__ = ("kind", "parent", "module", "imports", "defs", "assigns", "declared",
                 "stars", "cache", "classes")

    def __init__(self, kind: str, parent: _Scope | None) -> None:
        self.kind = kind
        self.parent = parent
        self.module: _Scope = parent.module if parent is not None else self
        self.imports: dict[str, str] = {}
        self.defs: set[str] = set()
        self.assigns: dict[str, list[ast.expr | None]] = {}
        self.declared: dict[str, str] = {}
        self.stars: list[str] = []
        self.cache: dict[str, object] = {}
        # class name -> its body scope; None once the name is bound twice.
        self.classes: dict[str, _Scope | None] = {}

    def _target(self, name: str) -> _Scope | None:
        how = self.declared.get(name)
        if how is None:
            return self
        return self.module if how == "global" else None

    def bind_import(self, name: str, qualname: str) -> None:
        scope = self._target(name)
        if scope is not None:
            scope.imports.setdefault(name, qualname)

    def bind_def(self, name: str) -> None:
        scope = self._target(name)
        if scope is not None:
            if name in scope.defs:
                scope.classes[name] = None
            scope.defs.add(name)

    def bind_class(self, name: str, body: _Scope) -> None:
        scope = self._target(name)
        if scope is not None:
            scope.classes[name] = None if name in scope.defs else body
            scope.defs.add(name)

    def bind_assign(self, name: str, value: ast.expr | None = None) -> None:
        scope = self._target(name)
        if scope is not None:
            scope.assigns.setdefault(name, []).append(value)


def _binding(scope: _Scope, name: str) -> object:
    """Raw qualname bound to ``name`` in ``scope`` itself, None if bound to
    something unresolvable, _NOT_FOUND if the scope does not bind it."""
    cached = scope.cache.get(name, _NOT_FOUND)
    if cached is not _NOT_FOUND or name in scope.cache:
        return cached
    scope.cache[name] = None  # recursion guard for ``a = a()``
    result: object = _NOT_FOUND
    if name in scope.imports:
        result = scope.imports[name]
    elif name in scope.defs:
        result = None
    elif name in scope.assigns:
        values = scope.assigns[name]
        result = None
        if len(values) == 1 and type(values[0]) is ast.Call:
            func = _resolve(values[0].func, scope)  # type: ignore[union-attr]
            result = None if func is None else func + "()"
    elif scope.stars:
        for module in scope.stars:
            candidate = f"{module}.{name}"
            if _canonical(candidate) in _KNOWN_PREFIXES:
                result = candidate
                break
    scope.cache[name] = result
    return result


def _owner(scope: _Scope, name: str) -> _Scope | None:
    """The scope whose binding ``name`` refers to from ``scope``, or None."""
    current: _Scope | None = scope
    first = True
    while current is not None:
        if current.kind == "class" and not first:
            current = current.parent  # class bodies are invisible to nested scopes
            continue
        how = current.declared.get(name)
        if how == "global":
            current, first = current.module, False
            continue
        if how == "nonlocal":
            current, first = current.parent, False
            continue
        if _binding(current, name) is not _NOT_FOUND:
            return current
        current, first = current.parent, False
    return None


def _lookup(scope: _Scope, name: str) -> str | None:
    owner = _owner(scope, name)
    return None if owner is None else _binding(owner, name)  # type: ignore[return-value]


def _assigned(scope: _Scope, name: str) -> ast.expr | None:
    """The value ``name`` is bound to by its one plain assignment in
    ``scope`` (no import, def, parameter or other binding), else None."""
    if name in scope.imports or name in scope.defs:
        return None
    values = scope.assigns.get(name)
    return values[0] if values is not None and len(values) == 1 else None


def _constant(node: ast.expr, scope: _Scope) -> tuple[ast.expr, _Scope] | None:
    """A same-file constant behind a Name (``KEY_SIZE``) or a class
    attribute read through its class (``Algorithm.SHA256``): the assigned
    value and the scope it is evaluated in. ``self.X``/``cls.X`` are never
    followed: a subclass may override them."""
    kind = type(node)
    if kind is ast.Name:
        owner = _owner(scope, node.id)  # type: ignore[attr-defined]
        if owner is None:
            return None
        value = _assigned(owner, node.id)  # type: ignore[attr-defined]
        return None if value is None else (value, owner)
    if kind is ast.Attribute and type(node.value) is ast.Name:  # type: ignore[attr-defined]
        name = node.value.id  # type: ignore[attr-defined]
        owner = _owner(scope, name)
        body = owner.classes.get(name) if owner is not None else None
        if body is None or name in owner.imports or name in owner.assigns:  # type: ignore[union-attr]
            return None
        value = _assigned(body, node.attr)  # type: ignore[attr-defined]
        return None if value is None else (value, body)
    return None


def _resolve(node: ast.expr, scope: _Scope) -> str | None:
    """Raw dotted name of a Name/Attribute chain; ``f()`` in a chain becomes
    ``<f>()`` (an instance of f's result). None when not resolvable."""
    attrs: list[str] = []
    while True:
        kind = type(node)
        if kind is ast.Attribute:
            attrs.append(node.attr)  # type: ignore[union-attr]
            node = node.value  # type: ignore[union-attr]
        elif kind is ast.Name:
            base = _lookup(scope, node.id)  # type: ignore[union-attr]
            break
        elif kind is ast.Call:
            func = _resolve(node.func, scope)  # type: ignore[union-attr]
            base = None if func is None else func + "()"
            break
        else:
            return None
    if base is None:
        return None
    if attrs:
        attrs.reverse()
        return base + "." + ".".join(attrs)
    return base


# --------------------------------------------------------------------------
# Pass A: scopes, bindings and candidate nodes (iterative, so deeply nested
# expressions cannot exhaust the interpreter stack)
# --------------------------------------------------------------------------

_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
# Operator and context singletons carry nothing to resolve.
_LEAF_TYPES = (ast.expr_context, ast.operator, ast.boolop, ast.unaryop, ast.cmpop)
_CHILD_FIELDS: dict[type, tuple[str, ...]] = {}


def _node_classes(annotation: object) -> list[type]:
    if isinstance(annotation, type):
        return [annotation]
    return [c for a in typing.get_args(annotation) for c in _node_classes(a)]


def _child_fields(cls: type) -> tuple[str, ...]:
    """Fields of ``cls`` that can hold child nodes worth visiting (from
    ``_field_types``, Python 3.13+), cached per node class."""
    fields = _CHILD_FIELDS.get(cls)
    if fields is None:
        types = getattr(cls, "_field_types", None)
        if types is None:
            fields = cls._fields  # type: ignore[attr-defined]
        else:
            fields = tuple(
                name for name in cls._fields  # type: ignore[attr-defined]
                if any(issubclass(c, ast.AST) and not issubclass(c, _LEAF_TYPES)
                       for c in _node_classes(types.get(name)))
            )
        _CHILD_FIELDS[cls] = fields
    return fields


def _children(node: ast.AST, scope: _Scope) -> list[tuple[ast.AST, _Scope]]:
    out = []
    for name in _child_fields(type(node)):
        value = getattr(node, name, None)
        if type(value) is list:
            out.extend((c, scope) for c in value if isinstance(c, ast.AST))
        elif isinstance(value, ast.AST):
            out.append((value, scope))
    return out


def _arguments(args: ast.arguments, inner: _Scope, outer: _Scope, todo: list) -> None:
    for a in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg):
        if a is not None:
            inner.bind_def(a.arg)
            if a.annotation is not None:
                todo.append((a.annotation, outer))
    todo.extend((d, outer) for d in (*args.defaults, *args.kw_defaults) if d is not None)


def _collect(tree: ast.Module) -> list[tuple[ast.expr, _Scope, bool]]:
    """Pre-order (parents before children, siblings in source order) list of
    (node, scope, is_call): every Call, and every outermost Name/Attribute
    load that is not a call's callee."""
    module = _Scope("module", None)
    records: list[tuple[ast.expr, _Scope, bool]] = []
    hidden: set[int] = set()  # callees and inner links of attribute chains
    bound: set[int] = set()   # Name targets already bound by their Assign
    stack: list[tuple[ast.AST, _Scope]] = [(tree, module)]
    while stack:
        node, scope = stack.pop()
        kind = type(node)
        todo: list[tuple[ast.AST, _Scope]] | None = None
        if kind is ast.Name:
            ctx = type(node.ctx)  # type: ignore[attr-defined]
            if ctx is ast.Load:
                if id(node) not in hidden:
                    records.append((node, scope, False))  # type: ignore[arg-type]
            elif ctx is ast.Store and id(node) not in bound:
                scope.bind_assign(node.id)  # type: ignore[attr-defined]
            continue
        if kind is ast.Attribute:
            hidden.add(id(node.value))  # type: ignore[attr-defined]
            if type(node.ctx) is ast.Load and id(node) not in hidden:  # type: ignore[attr-defined]
                records.append((node, scope, False))  # type: ignore[arg-type]
            stack.append((node.value, scope))  # type: ignore[attr-defined]
            continue
        if kind is ast.Call:
            hidden.add(id(node.func))  # type: ignore[attr-defined]
            records.append((node, scope, True))  # type: ignore[arg-type]
        elif kind is ast.Constant:
            continue
        elif kind is ast.Import:
            for alias in node.names:  # type: ignore[attr-defined]
                if alias.asname:
                    scope.bind_import(alias.asname, alias.name)
                else:
                    root = alias.name.partition(".")[0]
                    scope.bind_import(root, root)
            continue
        elif kind is ast.ImportFrom:
            base = node.module  # type: ignore[attr-defined]
            for alias in node.names:  # type: ignore[attr-defined]
                if alias.name == "*":
                    if base and not node.level and scope is module:  # type: ignore[attr-defined]
                        module.stars.append(base)
                elif base and not node.level:  # type: ignore[attr-defined]
                    scope.bind_import(alias.asname or alias.name, f"{base}.{alias.name}")
                else:  # relative import: a local module, never a crypto library
                    scope.bind_def(alias.asname or alias.name)
            continue
        elif kind in _FUNCS:
            scope.bind_def(node.name)  # type: ignore[attr-defined]
            inner = _Scope("function", scope)
            todo = [(d, scope) for d in node.decorator_list]  # type: ignore[attr-defined]
            _arguments(node.args, inner, scope, todo)  # type: ignore[attr-defined]
            if node.returns is not None:  # type: ignore[attr-defined]
                todo.append((node.returns, scope))  # type: ignore[attr-defined]
            todo.extend((s, inner) for s in node.body)  # type: ignore[attr-defined]
        elif kind is ast.Lambda:
            inner = _Scope("function", scope)
            todo = []
            _arguments(node.args, inner, scope, todo)  # type: ignore[attr-defined]
            todo.append((node.body, inner))  # type: ignore[attr-defined]
        elif kind is ast.ClassDef:
            inner = _Scope("class", scope)
            scope.bind_class(node.name, inner)  # type: ignore[attr-defined]
            todo = [(n, scope) for n in (*node.decorator_list, *node.bases, *node.keywords)]  # type: ignore[attr-defined]
            todo.extend((s, inner) for s in node.body)  # type: ignore[attr-defined]
        elif kind in _COMPREHENSIONS:
            inner = _Scope("comprehension", scope)
            todo = _children(node, inner)
        elif kind is ast.Global or kind is ast.Nonlocal:
            if scope is not module:  # a module-level `global` is a no-op
                how = "global" if kind is ast.Global else "nonlocal"
                for name in node.names:  # type: ignore[attr-defined]
                    scope.declared[name] = how
            continue
        elif kind is ast.Assign:
            targets = node.targets  # type: ignore[attr-defined]
            if len(targets) == 1 and type(targets[0]) is ast.Name:
                scope.bind_assign(targets[0].id, node.value)  # type: ignore[attr-defined]
                bound.add(id(targets[0]))
        elif kind is ast.AnnAssign:
            target = node.target  # type: ignore[attr-defined]
            if type(target) is ast.Name and node.value is not None:  # type: ignore[attr-defined]
                scope.bind_assign(target.id, node.value)  # type: ignore[attr-defined]
                bound.add(id(target))
        elif kind is ast.ExceptHandler or kind is ast.MatchAs or kind is ast.MatchStar:
            if node.name:  # type: ignore[attr-defined]
                scope.bind_assign(node.name)  # type: ignore[attr-defined]
        elif kind is ast.MatchMapping:
            if node.rest:  # type: ignore[attr-defined]
                scope.bind_assign(node.rest)  # type: ignore[attr-defined]
        if todo is None:
            todo = _children(node, scope)
        todo.reverse()
        stack.extend(todo)
    return records


# --------------------------------------------------------------------------
# Pass B: rule matching
# --------------------------------------------------------------------------

_UNREADABLE = object()  # argument may be hidden in *args / **kwargs


def _find_arg(call: ast.Call, arg: _Arg) -> ast.expr | object | None:
    """The argument's value node, None if absent, _UNREADABLE if it may be
    passed through *args/**kwargs."""
    if arg.kw is not None:
        for keyword in call.keywords:
            if keyword.arg == arg.kw:
                return keyword.value
    positional = call.args
    if arg.pos is not None:
        for i, value in enumerate(positional):
            if type(value) is ast.Starred:
                return _UNREADABLE
            if i == arg.pos:
                return value
    elif any(type(v) is ast.Starred for v in positional):
        return _UNREADABLE
    if any(k.arg is None for k in call.keywords):
        return _UNREADABLE
    return None


def _entry(node: ast.expr, table: _Table | None, scope: _Scope, depth: int = 0) -> dict | None:
    kind = type(node)
    if kind is ast.Constant:
        return _literal_entry(node.value, table)  # type: ignore[attr-defined]
    if kind is ast.Call:
        if table is None:
            return None
        func = _resolve(node.func, scope)  # type: ignore[attr-defined]
        if func is not None:
            return table.by_symbol(_canonical(func))
        # ``A.H()`` with ``class A: H = hashes.SHA384``: an instance of the constant.
        constant = _constant(node.func, scope) if depth < _MAX_CONSTANT_DEPTH else None  # type: ignore[attr-defined]
        if constant is None or type(constant[0]) not in (ast.Name, ast.Attribute):
            return None
        return _entry(constant[0], table, constant[1], depth + 1)
    if kind is not ast.Name and kind is not ast.Attribute:
        return None
    qualname = _resolve(node, scope)
    if qualname is not None and table is not None:
        entry = table.by_symbol(_canonical(qualname))
        if entry is not None:
            return entry
    if depth < _MAX_CONSTANT_DEPTH:
        constant = _constant(node, scope)
        if constant is not None:
            return _entry(constant[0], table, constant[1], depth + 1)
    if qualname is None and kind is ast.Attribute and table is not None and table.suffixes:
        # e.g. MODE_ECB on a cipher module imported in a way we cannot
        # resolve: the enclosing call already matched a cipher rule.
        target = table.suffixes.get(node.attr)  # type: ignore[attr-defined]
        return None if target is None else table.entries[target]
    return None


# --------------------------------------------------------------------------
# Non-security context heuristic (docs/specs/cbom.md §7 Phase 4)
# --------------------------------------------------------------------------

_CONTEXT_FAMILIES = frozenset({"MD5", "SHA-1"})
_SINK_WORDS = frozenset({"cache", "etag", "checksum", "dedup", "dedupe"})
# Credential words: a name that says any of these is never a sink, and a
# digest whose input or enclosing function says one is never non-security.
# "key" alone is deliberately absent (``cache_key`` is the canonical sink).
_VETO_WORDS = frozenset({"password", "passwd", "pwd", "passphrase", "pass", "secret", "token",
                         "credential", "credentials", "creds", "auth", "session", "private",
                         "privkey", "apikey", "otp", "pin", "signature", "sig", "sign",
                         "signing", "hmac", "nonce", "salt"})
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_DIGEST_METHODS = frozenset({"digest", "hexdigest"})
_METADATA_ATTRS = frozenset({"digest_size", "block_size", "name"})
_HEADER_SETTERS = frozenset({"set", "add", "setdefault", "set_header", "add_header"})
_CONTAINER_METHODS = frozenset({"get", "set", "add", "setdefault", "pop", "discard"})
_SCOPE_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef, ast.Module)
_MAX_FLOW_DEPTH = 8
_REJECT, _NEUTRAL, _SINK = 0, 1, 2


def _word(word: str) -> str:
    word = word.lower()
    if word.endswith("s") and word[:-1] in _SINK_WORDS:
        return word[:-1]
    return word


def _words(name: str) -> set[str]:
    """Lower-cased words of an identifier (snake_case, camelCase, digits),
    plus each adjacent pair joined (``ETag`` -> ``etag``, ``api_key`` ->
    ``apikey``); a plural ``s`` on a sink word is dropped."""
    words = _WORD.findall(name)
    candidates = {_word(w) for w in words}
    candidates.update(_word(a + b) for a, b in zip(words, words[1:]))
    return candidates


def _credential(name: object) -> bool:
    return type(name) is str and len(name) <= _MAX_STR_LITERAL and not _words(name).isdisjoint(_VETO_WORDS)


def _matches(name: object) -> bool:
    """True when an identifier or literal key names a cache/ETag/checksum/
    dedupe value: one of its words (split on non-alphanumerics and camelCase;
    two adjacent words may join, so ``ETag`` is ``etag``; a plural ``s`` is
    ignored) is a sink word and none is a veto word."""
    if type(name) is not str or len(name) > _MAX_STR_LITERAL:
        return False
    candidates = _words(name)
    return not candidates.isdisjoint(_SINK_WORDS) and candidates.isdisjoint(_VETO_WORDS)


def _named(node: ast.expr) -> bool:
    """A Name or Attribute whose (last) name is a sink name."""
    kind = type(node)
    if kind is ast.Name:
        return _matches(node.id)  # type: ignore[attr-defined]
    return kind is ast.Attribute and _matches(node.attr)  # type: ignore[attr-defined]


class _Flow:
    """Decides whether an MD5/SHA-1 call is non-security. Heuristic, and
    deliberately conservative: anything not listed here means "no context".

    * ``usedforsecurity=False`` as a literal keyword: non-security, even when
      the input is credential-named: it is the developer's explicit API
      declaration, so it wins over the name heuristics below. Any other
      ``usedforsecurity`` value: never non-security.
    * Credential veto: never non-security when an enclosing function is
      credential-named (``def hash_password``) or the digest's input (call
      arguments, ``h.update(...)`` arguments, and the values assigned to
      names read there, transitively) mentions a credential word.
    * Otherwise the call's value (through ``.digest()``/``.hexdigest()`` and
      f-string interpolation) must reach at least one sink and nothing else.
      Sinks: assignment to an attribute named like a sink (``self.etag =``);
      to a subscript with a sink-named literal key (``headers['ETag'] =``) or
      a sink-named container (``cache[k] =``); a sink-named keyword argument
      (``etag=``); a dict-literal value under a sink-named literal key; the
      value argument of ``x.set/add/setdefault/set_header/add_header('<sink
      key>', value)`` (header setters such as ``set('ETag', v)``); ``return``
      from a sink-named function (``def cache_key(...)``); use as the key of
      a sink-named container (``dedupe_seen[d]``) or as a positional argument
      of its ``get/set/add/setdefault/pop/discard`` method
      (``cache.get(d)``, ``seen_checksums.add(d)``).
    * Assignment to a plain name follows the name: it must be bound exactly
      once in its scope (no global/nonlocal, parameter, import, def, del or
      rebinding) and every read of it must itself flow only into sinks; a
      hasher variable may also be fed by ``h.update(...)`` statements. A
      sink-named variable is a sink itself (unused is fine); any other
      variable needs at least one read reaching a sink."""

    __slots__ = ("tree", "parents", "names", "memo")

    def __init__(self, tree: ast.Module) -> None:
        self.tree = tree
        self.parents: dict[ast.AST, ast.AST] | None = None
        self.names: dict[ast.AST, dict[str, list]] = {}
        # (scope, name, depth) -> verdict; keeps a name read k times per hop
        # from costing k**depth.
        self.memo: dict[tuple, int] = {}

    def non_security(self, call: ast.Call) -> bool:
        for keyword in call.keywords:
            if keyword.arg == "usedforsecurity":
                value = keyword.value
                return type(value) is ast.Constant and value.value is False  # type: ignore[attr-defined]
        current = self.parent_map().get(call)
        while current is not None:
            if type(current) in _FUNCS and _credential(current.name):  # type: ignore[attr-defined]
                return False
            current = self.parents.get(current)
        inputs = list(call.args)
        inputs.extend(k.value for k in call.keywords)
        if self._tainted(inputs, call):
            return False
        return self._value(call, 0) == _SINK

    def _index(self, scope: ast.AST) -> dict[str, list]:
        index = self.names.get(scope)
        if index is None:
            index = self.names[scope] = _name_index(scope)
        return index

    def _tainted(self, exprs: list, at: ast.AST) -> bool:
        """True when any of ``exprs`` (or a value assigned to a name read in
        them, followed within the scope of ``at``) names a credential."""
        scope = self._scope(at)
        index = self._index(scope) if scope is not None else {}
        seen: set[str] = set()
        todo = list(exprs)
        while todo:
            for node in ast.walk(todo.pop()):
                kind = type(node)
                if kind is ast.Name:
                    name = node.id  # type: ignore[attr-defined]
                    if name in seen:
                        continue
                    seen.add(name)
                    if _credential(name):
                        return True
                    entry = index.get(name)
                    if entry is not None:
                        for store in entry[3]:
                            value = getattr(self.parents.get(store), "value", None)  # type: ignore[union-attr]
                            if value is not None and value is not store:
                                todo.append(value)
                elif kind is ast.Attribute and _credential(node.attr):  # type: ignore[attr-defined]
                    return True
        return False

    def parent_map(self) -> dict[ast.AST, ast.AST]:
        if self.parents is None:
            self.parents = {child: node for node in ast.walk(self.tree)
                            for child in ast.iter_child_nodes(node)}
        return self.parents

    def ref_use(self, ref: ast.AST) -> str | None:
        """Where a reference (a symbol not called) is used: "argument" (a
        call argument), "dict_value", "other"; None when it is no use of the
        algorithm at all: a type check (``isinstance``/``issubclass``), a
        comparison operand, or part of an annotation."""
        parents = self.parent_map()
        parent = parents.get(ref)
        kind = type(parent)
        if kind is ast.Compare:
            return None
        if kind is ast.Tuple and _type_check(parents.get(parent)):
            return None
        use = "other"
        if kind is ast.Call and any(a is ref for a in parent.args):  # type: ignore[union-attr]
            if _type_check(parent):
                return None
            use = "argument"
        elif kind is ast.keyword:
            use = "argument"
        elif kind is ast.Dict and any(v is ref for v in parent.values):  # type: ignore[union-attr]
            use = "dict_value"
        child = ref
        while parent is not None and not isinstance(child, ast.stmt):
            if getattr(parent, "annotation", None) is child or getattr(parent, "returns", None) is child:
                return None
            child, parent = parent, parents.get(parent)
        return use

    def enclosing_method(self, call: ast.Call) -> str | None:
        """``m`` when ``call`` is a direct argument (positional or keyword)
        of a method call ``<receiver>.m(...)``, else None."""
        parents = self.parent_map()
        parent = parents.get(call)
        if type(parent) is ast.keyword:
            parent = parents.get(parent)
        elif type(parent) is not ast.Call or not any(a is call for a in parent.args):  # type: ignore[union-attr]
            return None
        if type(parent) is not ast.Call or type(parent.func) is not ast.Attribute:  # type: ignore[union-attr]
            return None
        return parent.func.attr  # type: ignore[union-attr]

    def dict_siblings(self, ref: ast.AST) -> list[ast.expr]:
        """The other values of the dict literal ``ref`` is a value of."""
        table = self.parent_map().get(ref)
        if type(table) is not ast.Dict:
            return []
        return [v for v in table.values if v is not ref]  # type: ignore[attr-defined]

    def hmac_table_value(self, ref: ast.AST) -> bool:
        """True for a constructor reference that is a value in a dict literal
        under a string key naming HMAC, directly or one table up (paramiko's
        ``{"hmac-sha1": {"class": sha1, "size": 20}}``): the hash there is an
        HMAC digest, not a bare hash."""
        self.parent_map()
        node = ref
        for _ in range(2):
            table = self.parents.get(node)
            if type(table) is not ast.Dict:
                return False
            for key, value in zip(table.keys, table.values):  # type: ignore[attr-defined]
                if value is node and type(key) is ast.Constant and isinstance(key.value, str) \
                        and "hmac" in key.value.lower():  # type: ignore[attr-defined]
                    return True
            node = table
        return False

    def metadata_only(self, call: ast.Call, used: list[int]) -> bool:
        """True for a fresh hash object that never hashes anything and is
        only read for ``.digest_size``/``.block_size``/``.name`` (paramiko's
        ``os.urandom(sha1().digest_size)``): no data argument (arguments the
        rule consumed, such as ``hashlib.new``'s name, and
        ``usedforsecurity`` don't count), and either that attribute read
        directly or a once-bound name whose every read is such an attribute."""
        if any(id(a) not in used for a in call.args):
            return False
        for keyword in call.keywords:
            if keyword.arg != "usedforsecurity" and id(keyword.value) not in used:
                return False
        parents = self.parent_map()
        parent = parents.get(call)
        if type(parent) is ast.Attribute:
            return parent.attr in _METADATA_ATTRS  # type: ignore[attr-defined]
        if type(parent) is not ast.Assign or len(parent.targets) != 1:  # type: ignore[attr-defined]
            return False
        target = parent.targets[0]  # type: ignore[attr-defined]
        scope = self._scope(parent)
        if type(target) is not ast.Name or scope is None:
            return False
        stores, uses, bad, _ = self._index(scope).get(target.id, (0, (), True, ()))
        if bad or stores != 1 or not uses:
            return False
        for use in uses:
            attribute = parents.get(use)
            if type(attribute) is not ast.Attribute or attribute.attr not in _METADATA_ATTRS:  # type: ignore[attr-defined]
                return False
        return True

    def _scope(self, node: ast.AST) -> ast.AST | None:
        parents = self.parents
        current = parents.get(node)  # type: ignore[union-attr]
        while current is not None and not isinstance(current, _SCOPE_NODES):
            current = parents.get(current)  # type: ignore[union-attr]
        return current

    def _value(self, node: ast.AST, depth: int) -> int:
        parents = self.parents
        while True:
            parent = parents.get(node)  # type: ignore[union-attr]
            kind = type(parent)
            if kind is ast.Attribute:
                grand = parents.get(parent)  # type: ignore[union-attr]
                if type(grand) is not ast.Call or grand.func is not parent:  # type: ignore[union-attr]
                    return _REJECT
                attr = parent.attr  # type: ignore[union-attr]
                if attr in _DIGEST_METHODS and not grand.args and not grand.keywords:  # type: ignore[union-attr]
                    node = grand
                    continue
                if (attr == "update" and type(node) is ast.Name
                        and type(parents.get(grand)) is ast.Expr):  # type: ignore[union-attr]
                    if self._tainted([*grand.args, *(k.value for k in grand.keywords)], grand):  # type: ignore[union-attr]
                        return _REJECT
                    return _NEUTRAL
                return _REJECT
            if kind is ast.FormattedValue:
                grand = parents.get(parent)  # type: ignore[union-attr]
                if parent.value is node and type(grand) is ast.JoinedStr:  # type: ignore[union-attr]
                    node = grand
                    continue
                return _REJECT
            break
        if kind is ast.Assign:
            if parent.value is not node:  # type: ignore[union-attr]
                return _REJECT
            return min(self._target(t, depth) for t in parent.targets)  # type: ignore[union-attr]
        if kind is ast.AnnAssign:
            if parent.value is not node:  # type: ignore[union-attr]
                return _REJECT
            return self._target(parent.target, depth)  # type: ignore[union-attr]
        if kind is ast.keyword:
            return _SINK if _matches(parent.arg) else _REJECT  # type: ignore[union-attr]
        if kind is ast.Return:
            scope = self._scope(parent)  # type: ignore[arg-type]
            if type(scope) in _FUNCS and _matches(scope.name):  # type: ignore[union-attr]
                return _SINK
            return _REJECT
        if kind is ast.Dict:
            for key, value in zip(parent.keys, parent.values):  # type: ignore[union-attr]
                if value is node:
                    return _SINK if type(key) is ast.Constant and _matches(key.value) else _REJECT
            return _REJECT
        if kind is ast.Subscript:
            if parent.slice is node and _named(parent.value):  # type: ignore[union-attr]
                return _SINK
            return _REJECT
        if kind is ast.Call:
            func, args = parent.func, parent.args  # type: ignore[union-attr]
            if type(func) is not ast.Attribute or node not in args:
                return _REJECT
            if func.attr in _CONTAINER_METHODS and _named(func.value):
                return _SINK
            if (func.attr in _HEADER_SETTERS and len(args) == 2 and args[1] is node
                    and not parent.keywords  # type: ignore[union-attr]
                    and type(args[0]) is ast.Constant and _matches(args[0].value)):
                return _SINK
        return _REJECT

    def _target(self, target: ast.expr, depth: int) -> int:
        kind = type(target)
        if kind is ast.Name:
            return self._name(target, depth)  # type: ignore[arg-type]
        if kind is ast.Attribute:
            return _SINK if _matches(target.attr) else _REJECT  # type: ignore[attr-defined]
        if kind is ast.Subscript:
            key = target.slice  # type: ignore[attr-defined]
            if type(key) is ast.Constant and _matches(key.value):
                return _SINK
            if _named(target.value):  # type: ignore[attr-defined]
                return _SINK
        return _REJECT

    def _name(self, target: ast.Name, depth: int) -> int:
        if depth >= _MAX_FLOW_DEPTH:
            return _REJECT
        scope = self._scope(target)
        if scope is None:
            return _REJECT
        key = (scope, target.id, depth)
        result = self.memo.get(key)
        if result is not None:
            return result
        result = self.memo[key] = self._name_uncached(scope, target.id, depth)
        return result

    def _name_uncached(self, scope: ast.AST, name: str, depth: int) -> int:
        stores, uses, bad, _ = self._index(scope).get(name, (0, (), True, ()))
        if bad or stores != 1:
            return _REJECT
        sink = _matches(name)
        for use in uses:
            result = self._value(use, depth + 1)
            if result == _REJECT:
                return _REJECT
            sink = sink or result == _SINK
        return _SINK if sink else _NEUTRAL


def _name_index(scope: ast.AST) -> dict[str, list]:
    """name -> [stores, loads, bad, store nodes] over ``scope``'s whole subtree (nested
    scopes included, which only ever makes the heuristic more conservative);
    ``bad`` marks names also bound or declared some other way."""
    index: dict[str, list] = {}

    def info(name: str) -> list:
        entry = index.get(name)
        if entry is None:
            entry = index[name] = [0, [], False, []]
        return entry

    for node in ast.walk(scope):
        kind = type(node)
        if kind is ast.Name:
            entry = info(node.id)  # type: ignore[attr-defined]
            ctx = type(node.ctx)  # type: ignore[attr-defined]
            if ctx is ast.Load:
                entry[1].append(node)
            elif ctx is ast.Store:
                entry[0] += 1
                entry[3].append(node)
            else:
                entry[2] = True
        elif kind is ast.Global or kind is ast.Nonlocal:
            for name in node.names:  # type: ignore[attr-defined]
                info(name)[2] = True
        elif kind is ast.arg:
            info(node.arg)[2] = True  # type: ignore[attr-defined]
        elif kind in _FUNCS or kind is ast.ClassDef:
            if node is not scope:
                info(node.name)[2] = True  # type: ignore[attr-defined]
        elif kind is ast.alias:
            info(node.asname or node.name.partition(".")[0])[2] = True  # type: ignore[attr-defined]
        elif kind is ast.ExceptHandler or kind is ast.MatchAs or kind is ast.MatchStar:
            if node.name:  # type: ignore[attr-defined]
                info(node.name)[2] = True  # type: ignore[attr-defined]
        elif kind is ast.MatchMapping:
            if node.rest:  # type: ignore[attr-defined]
                info(node.rest)[2] = True  # type: ignore[attr-defined]
    return index


def _apply(rule: _Rule, node: ast.expr, canonical: str, evidence: str, scope: _Scope,
           consumed: set[int], out: list[dict], file_path: str, flow: _Flow) -> None:
    base = dict(rule.base)
    if rule.self_table is not None:
        entry = rule.self_table.by_symbol(canonical)
        if entry is not None:
            for target, source in rule.self_fields.items():
                base[target] = entry[source]
    if rule.within:
        method = flow.enclosing_method(node) if type(node) is ast.Call else None  # type: ignore[arg-type]
        patch = rule.within.get(method) if method is not None else None
        if patch is None:
            return
        base.update(patch)
    variants = [base]
    used: list[int] = []
    if rule.siblings is not None and type(node) is not ast.Call:
        table, fields = rule.siblings
        patches = []
        for sibling in flow.dict_siblings(node):
            entry = _entry(sibling, table, scope)
            if entry is not None:
                patch = {t: entry[s] for t, s in fields.items()}
                if patch not in patches:
                    patches.append(patch)
        if patches:
            variants = [{**base, **p} for p in patches]
    if type(node) is ast.Call:
        for arg in rule.args:
            value = _find_arg(node, arg)  # type: ignore[arg-type]
            if value is _UNREADABLE:
                continue
            if value is None:
                if arg.default is None:
                    continue
                entries = [arg.default]
            else:
                elements = value.elts if type(value) in (ast.List, ast.Tuple, ast.Set) else (value,)  # type: ignore[union-attr]
                entries = []
                for element in elements:
                    entry = _entry(element, arg.table, scope)
                    if entry is not None:
                        entries.append(entry)
                        used.append(id(element))
                if not entries:
                    continue
            patches = [{t: e[s] for t, s in arg.fields.items()} for e in entries]
            variants = [{**v, **p} for v in variants for p in patches]
    if (type(node) is ast.Call and all(v["primitive"] == "hash" for v in variants)
            and flow.metadata_only(node, used)):  # type: ignore[arg-type]
        return
    emitted = False
    line = node.lineno
    for v in variants:
        if not v["family"]:
            continue
        emitted = True
        detection = {
            "asset_type": v["asset_type"], "primitive": v["primitive"], "family": v["family"],
            "parameter": v["parameter"], "mode": v["mode"], "oid": v["oid"],
            "file_path": file_path, "line": line, "rule_id": rule.id,
            "evidence": evidence, "detector": DETECTOR,
        }
        if (v["primitive"] == "hash" and v["family"] in _CONTEXT_FAMILIES
                and type(node) is ast.Call and flow.non_security(node)):  # type: ignore[arg-type]
            detection["context"] = "non-security"
        out.append(detection)
    if emitted:
        consumed.update(used)


# Hash rules whose references in an HMAC table are HMACs (hashlib
# constructors and cryptography hash classes).
_HASH_RULES = frozenset({"ZCB-PY-0001", "ZCB-PY-0026"})


def _type_check(node: ast.AST | None) -> bool:
    """``isinstance(...)`` / ``issubclass(...)``."""
    return (type(node) is ast.Call and type(node.func) is ast.Name  # type: ignore[union-attr]
            and node.func.id in _TYPE_CHECKS)  # type: ignore[union-attr]


def _hash_name(family: str, parameter: str) -> str:
    """A digest's display name as HMAC's parameter: SHA-256, SHA3-384, SHA-1, MD5."""
    if family == "SHA-2" and parameter:
        return f"SHA-{parameter}"
    if family == "SHA-3" and parameter:
        return f"SHA3-{parameter}"
    return family


def detect_source(tree: ast.Module, file_path: str) -> list[dict]:
    """Detections for one parsed module (unsorted, may contain duplicates)."""
    out: list[dict] = []
    consumed: set[int] = set()
    flow = _Flow(tree)
    for node, scope, is_call in _collect(tree):
        if id(node) in consumed:
            continue
        target = node.func if is_call else node  # type: ignore[attr-defined]
        if type(target) is not ast.Name and type(target) is not ast.Attribute:
            continue
        qualname = _resolve(target, scope)
        if qualname is None:
            continue
        canonical = _canonical(qualname)
        rule = (_CALL_RULES if is_call else _REF_RULES).get(canonical)
        if rule is None:
            continue
        if not is_call:
            use = flow.ref_use(node)
            if use is None or (rule.ref_in != "any" and use != rule.ref_in):
                continue
        first = len(out)
        _apply(rule, node, canonical, qualname, scope, consumed, out, file_path, flow)
        if not is_call and rule.id in _HASH_RULES and flow.hmac_table_value(node):
            for d in out[first:]:
                d.update(family="HMAC", primitive="mac", parameter=_hash_name(d["family"], d["parameter"]))
    return out


# --------------------------------------------------------------------------
# Tree walk
# --------------------------------------------------------------------------

def scan(root: str, is_excluded: Callable[[str], bool], stats: dict | None = None) -> list[dict]:
    """Detections for every ``*.py`` under ``root``, sorted by (file_path,
    line, rule_id, ...). ``is_excluded`` gets repo-relative POSIX paths of
    directories (no trailing slash; True prunes the subtree) and of files.
    ``.git`` is always skipped and symlinks are never followed. ``stats``,
    if given, receives counters: files_seen, files_parsed, files_skipped
    (not regular / too large / unreadable) and parse_errors."""
    counts = {"files_seen": 0, "files_parsed": 0, "files_skipped": 0, "parse_errors": 0}
    found: list[dict] = []
    for rel, data in walk(root, is_excluded, lambda name: name.endswith(".py"), counts):
        if not _PREFILTER.search(data):
            continue
        found.extend(run_file(counts, rel, lambda: _analyse(data, rel, counts)))
    if stats is not None:
        stats.update(counts)
    return finalize(found)


def _analyse(data: bytes, rel: str, counts: dict) -> list[dict]:
    try:
        tree = ast.parse(data, filename="<scanned>")
        counts["files_parsed"] += 1
        return detect_source(tree, rel)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        counts["parse_errors"] += 1
        not_inspected(counts, rel, PARSE_ERROR)
        _log.debug("cbom python: skipped unparsable file %s", rel)
        return []
