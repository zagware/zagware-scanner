"""CBOM detector for infrastructure as code (docs/specs/cbom.md §7 Phase 4):
the cryptography a Terraform, CloudFormation or ARM template *chooses*: KMS
and Key Vault key specs, certificate key algorithms, and the minimum TLS
version behind load balancer, CDN, API and database security policies.

Terraform (``*.tf``) is tokenized by :mod:`zagware_cbom.lex_hcl`; JSON
(``*.tf.json``, CloudFormation, ARM) is read by the same tokenizer so lines are
known; CloudFormation YAML by the conservative reader in
:mod:`zagware_cbom.iac_tree` (no YAML library). Nothing is evaluated: only
literal attribute values count, so ``"${var.spec}"``, ``!Ref Spec``,
``{"Ref": ...}`` and ARM ``[parameters(...)]`` report nothing. The matching is
data-driven, from ``rules/iac.json``.

Scanned trees are attacker-authored: symlinks are never followed, only
regular files up to ``MAX_FILE_BYTES`` are read, files that name none of the
rules' resource types are never parsed, and a detection carries no source
text: ``evidence`` is the matched rule symbol (``aws_lb_listener.ssl_policy``)
and parameters come from the rule tables or small integer literals.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterator
from pathlib import Path

from .common import ASSET_TYPES, FAMILIES, MAX_FILE_BYTES, PRIMITIVES, finalize, run_file, walk
from .iac_tree import Obj, Scalar, hcl_resources, json_root, yaml_roots
from .lex_hcl import tokenize

DETECTOR = "zagware:iac"

_RULES_PATH = Path(__file__).with_name("rules") / "iac.json"

_RULE_ID = re.compile(r"ZCB-IAC-\d{4}\Z")
_NON_ALNUM = re.compile(r"[^a-z0-9]")
_KINDS = frozenset({"value", "key", "pair", "flag"})
_ENTRY_FIELDS = frozenset({"asset_type", "family", "primitive", "parameter", "mode", "also", "size", "absent"})
# Longer literals are not enum values and are never normalised.
_MAX_LITERAL = 128
_MAX_KEY_BITS = 65536
# The scanner caps evidence at 120 characters.
_MAX_SYMBOL = 120

__all__ = ["DETECTOR", "RULES_VERSION", "MAX_FILE_BYTES", "detect_source", "scan"]


def _norm(text: str) -> str:
    return _NON_ALNUM.sub("", text.lower())


def _split_symbol(symbol: str) -> tuple[str, tuple[str, ...]]:
    """``AWS::KMS::Key.KeySpec`` -> (``AWS::KMS::Key``, (``KeySpec``,)). The
    type ends at the first ``.`` after its last ``::`` or ``/``."""
    start = max(symbol.rfind("::") + 2, symbol.rfind("/") + 1, 0)
    dot = symbol.find(".", start)
    if dot <= 0:
        return symbol, ()
    keys = tuple(symbol[dot + 1:].split("."))
    return symbol[:dot], keys if all(keys) else ()


def _type_flavour(rtype: str) -> str:
    if "::" in rtype:
        return "cfn"
    return "arm" if "/" in rtype else "tf"


def _type_key(rtype: str) -> str:
    """Lookup key of a resource type: ARM types are case-insensitive."""
    return rtype.lower() if _type_flavour(rtype) == "arm" else rtype


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------

def _check_detection(where: str, d: dict, asset_type: str, primitive: str) -> None:
    if d.get("family") not in FAMILIES:
        raise ValueError(f"{where}: family not in vocabulary")
    if d.get("primitive", primitive) not in PRIMITIVES:
        raise ValueError(f"{where}: primitive not recognised")
    if d.get("asset_type", asset_type) not in ASSET_TYPES:
        raise ValueError(f"{where}: asset_type not recognised")
    if not isinstance(d.get("parameter"), str) or not isinstance(d.get("mode", ""), str):
        raise ValueError(f"{where}: parameter and mode must be strings")
    if d.get("mode", "") != d.get("mode", "").lower():
        raise ValueError(f"{where}: modes are lowercase")


class _Table:
    __slots__ = ("name", "entries", "strings")

    def __init__(self, name: str, spec: dict) -> None:
        self.name = name
        self.entries: dict[str, dict] = spec.get("entries") or {}
        self.strings: dict[str, str] = spec.get("strings", {})
        if not spec.get("note") or not self.entries:
            raise ValueError(f"table {name}: needs a note and entries")
        for key in (*self.entries, *self.strings):
            if _norm(key) != key:
                raise ValueError(f"table {name}: key {key!r} is not normalised")
        for key, target in self.strings.items():
            if target not in self.entries:
                raise ValueError(f"table {name}: {key!r} -> unknown entry {target!r}")
        for key, entry in self.entries.items():
            where = f"table {name}: entry {key!r}"
            if set(entry) - _ENTRY_FIELDS:
                raise ValueError(f"{where}: unknown fields {sorted(set(entry) - _ENTRY_FIELDS)}")
            if entry.get("size", "bits") not in ("bits", "curve"):
                raise ValueError(f"{where}: size must be bits or curve")
            for extra in entry.get("also", ()):
                if set(extra) - _ENTRY_FIELDS or "asset_type" not in extra:
                    raise ValueError(f"{where}: an 'also' detection needs its own asset_type")

    def get(self, key: str) -> dict | None:
        return self.entries.get(self.strings.get(key, key))


def _lookup(tables: list[_Table], value: str) -> dict | None:
    if len(value) > _MAX_LITERAL:
        return None
    key = _norm(value)
    for table in tables:
        entry = table.get(key)
        if entry is not None:
            return entry
    return None


class _Default:
    __slots__ = ("symbol", "keys", "entry", "when")

    def __init__(self, symbol: str, keys: tuple[str, ...], entry: dict,
                 when: dict[str, tuple[frozenset[str], bool, bool]]) -> None:
        self.symbol = symbol
        self.keys = keys
        self.entry = entry
        self.when = when


class _Rule:
    __slots__ = ("id", "kind", "symbols", "asset_type", "primitive", "material_type", "tables", "curve_tables",
                 "size_attrs", "names", "name_keys", "value_keys", "defaults")

    def __init__(self, spec: dict, tables: dict[str, _Table]) -> None:
        rid = spec.get("id", "")
        if not isinstance(rid, str) or not _RULE_ID.match(rid) or not spec.get("note"):
            raise ValueError(f"rule {rid!r}: needs a ZCB-IAC-NNNN id and a note")
        self.id: str = rid
        self.kind: str = spec.get("kind", "")
        if self.kind not in _KINDS:
            raise ValueError(f"{rid}: unknown kind {self.kind!r}")
        self.asset_type: str = spec.get("asset_type", "")
        if self.asset_type not in ASSET_TYPES:
            raise ValueError(f"{rid}: bad asset_type")
        self.primitive: str = spec.get("primitive", "")
        if self.primitive and self.primitive not in PRIMITIVES:
            raise ValueError(f"{rid}: primitive not recognised")
        self.material_type: str = spec.get("material_type", "")
        if self.material_type and (self.material_type not in ("private-key", "public-key")
                                   or self.asset_type != "related-crypto-material"):
            raise ValueError(f"{rid}: material_type is private-key or public-key, on related-crypto-material")

        def resolve(names: list[str]) -> list[_Table]:
            if not names or any(n not in tables for n in names):
                raise ValueError(f"{rid}: unknown table in {names!r}")
            return [tables[n] for n in names]

        self.tables = resolve(spec.get("tables", []))
        for table in self.tables:
            for key, entry in table.entries.items():
                where = f"{rid} table {table.name} entry {key!r}"
                _check_detection(where, entry, self.asset_type, self.primitive)
                for extra in entry.get("also", ()):
                    _check_detection(where, extra, self.asset_type, self.primitive)
                if ("size" in entry or "absent" in entry) and self.kind != "key":
                    raise ValueError(f"{where}: 'size'/'absent' are for key rules")
                if "absent" in entry and "size" not in entry:
                    raise ValueError(f"{where}: 'absent' needs 'size'")

        symbols = spec.get("symbols", [])
        self.symbols: dict[str, tuple[str, tuple[str, ...]]] = {}
        for symbol in symbols:
            rtype, keys = _split_symbol(symbol) if isinstance(symbol, str) else ("", ())
            if not keys or len(symbol) > _MAX_SYMBOL or symbol in self.symbols:
                raise ValueError(f"{rid}: bad or duplicate symbol {symbol!r}")
            self.symbols[symbol] = (rtype, keys)
        if not self.symbols:
            raise ValueError(f"{rid}: needs symbols")

        self.curve_tables: list[_Table] = []
        self.size_attrs: dict[str, str] = {}
        if self.kind == "key":
            self.curve_tables = resolve(spec.get("curve_tables", []))
            self.size_attrs = spec.get("size_attrs", {})
            if set(self.size_attrs) != {"bits", "curve"}:
                raise ValueError(f"{rid}: a key rule needs size_attrs for bits and curve")
        elif "size_attrs" in spec or "curve_tables" in spec:
            raise ValueError(f"{rid}: size_attrs/curve_tables are for key rules")

        self.names = frozenset(_norm(n) for n in spec.get("names", []))
        self.name_keys: list[str] = spec.get("name_keys", [])
        self.value_keys: list[str] = spec.get("value_keys", [])
        if (self.kind in ("pair", "flag")) != bool(self.name_keys and self.value_keys):
            raise ValueError(f"{rid}: name_keys/value_keys are for (and required by) pair and flag rules")
        if (self.kind == "pair") != bool(self.names):
            raise ValueError(f"{rid}: names are for (and required by) pair rules")

        self.defaults: dict[str, _Default] = {}
        for d in spec.get("defaults", []):
            symbol = d.get("symbol")
            if self.kind != "value" or symbol not in self.symbols:
                raise ValueError(f"{rid}: a default needs a value rule and one of its symbols")
            rtype, keys = self.symbols[symbol]
            rtype = _type_key(rtype)
            entry = _lookup(self.tables, d.get("value") or "")
            if entry is None or rtype in self.defaults:
                raise ValueError(f"{rid}: default {d.get('value')!r} for {rtype} does not resolve or repeats")
            when = {}
            for attr, allowed in d.get("when", {}).items():
                if not isinstance(allowed, list) or not allowed or \
                        any(v is not None and not isinstance(v, str) for v in allowed):
                    raise ValueError(f"{rid}: 'when' takes a list of strings or null")
                when[attr] = (frozenset(_norm(v) for v in allowed if isinstance(v, str) and v != "*"),
                              None in allowed, "*" in allowed)
            self.defaults[rtype] = _Default(symbol, keys, entry, when)


class _Rules:
    def __init__(self) -> None:
        raw = _RULES_PATH.read_bytes()
        doc = json.loads(raw)
        if doc.get("schema") != 1 or not doc.get("about") or not doc.get("attribution"):
            raise ValueError("iac.json: needs schema 1, about and attribution")
        tables = {name: _Table(name, spec) for name, spec in doc["tables"].items()}
        self.by_id: dict[str, _Rule] = {}
        # resource type -> [(rule, [(symbol, keys)])]
        self.by_type: dict[str, list[tuple[_Rule, list[tuple[str, tuple[str, ...]]]]]] = {}
        for spec in doc["rules"]:
            rule = _Rule(spec, tables)
            if rule.id in self.by_id:
                raise ValueError(f"duplicate rule id {rule.id}")
            self.by_id[rule.id] = rule
            per_type: dict[str, list[tuple[str, tuple[str, ...]]]] = {}
            for symbol, (rtype, keys) in rule.symbols.items():
                per_type.setdefault(_type_key(rtype), []).append((symbol, keys))
            for rtype, paths in per_type.items():
                self.by_type.setdefault(rtype, []).append((rule, paths))
        flavours: dict[str, set[str]] = {"tf": set(), "cfn": set(), "arm": set()}
        for rtype in self.by_type:
            flavours[_type_flavour(rtype)].add(rtype)
        # A nested ARM child resource is typed relative to its parent
        # ("keys" under "Microsoft.KeyVault/vaults"), so prefilter on parents.
        # ARM types are case-insensitive ("Microsoft.Cache/Redis").
        arm_words = {t.rsplit("/", k)[0] for t in flavours["arm"] for k in range(t.count("/"))}
        self.tf_prefilter = re.compile(
            rb"\b(?:" + b"|".join(re.escape(t.encode()) for t in sorted(flavours["tf"])) + rb")\b")
        self.doc_prefilter = re.compile(
            b"|".join(re.escape(t.encode()) for t in sorted(flavours["cfn"]))
            + b"|(?i:" + b"|".join(re.escape(t.encode()) for t in sorted(arm_words)) + b")")
        self.version = hashlib.sha256(raw).hexdigest()[:12]


_RULES = _Rules()
RULES_VERSION = _RULES.version


# --------------------------------------------------------------------------
# Resources
# --------------------------------------------------------------------------

def _objs(nodes) -> Iterator[Obj]:
    return (n for n in nodes if isinstance(n, Obj))


def _literal(obj: Obj, keys: list[str]) -> Scalar | None:
    for key in keys:
        for node in obj.fields.get(key, ()):
            if type(node) is Scalar and node.value is not None:
                return node
    return None


def _tf_json_resources(root) -> Iterator[tuple[str, Obj]]:
    """``{"resource": {"TYPE": {"NAME": {...}}}}`` (each level may be a list)."""
    if not isinstance(root, Obj):
        return
    for by_type in _objs(root.fields.get("resource", ())):
        for rtype, named in by_type.fields.items():
            for names in _objs(named):
                for bodies in names.fields.values():
                    for body in _objs(bodies):
                        yield rtype, body


def _cfn_resources(root) -> Iterator[tuple[str, Obj]]:
    """``Resources: {Name: {Type: AWS::..., Properties: {...}}}``; the body is
    Properties (empty when absent, at the resource's line)."""
    if not isinstance(root, Obj):
        return
    for resources in _objs(root.fields.get("Resources", ())):
        for nodes in resources.fields.values():
            for res in _objs(nodes):
                rtype = _literal(res, ["Type"])
                if rtype is None:
                    continue
                props = next(_objs(res.fields.get("Properties", ())), None)
                yield rtype.value, props if props is not None else Obj({}, res.line)


_ARM_DEPLOYMENT = "microsoft.resources/deployments"


def _arm_template(template, depth: int = 0) -> Iterator[tuple[str, Obj]]:
    """The resources of an ARM template: ``resources`` is a list, or, in a
    ``languageVersion`` 2.0 template, an object keyed by symbolic name."""
    if not isinstance(template, Obj):
        return
    symbolic = _literal(template, ["languageVersion"]) is not None
    yield from _arm_resources(template, "", depth, symbolic)


def _arm_resources(owner: Obj, parent: str, depth: int, symbolic: bool) -> Iterator[tuple[str, Obj]]:
    """``owner.resources``: ``[{type, properties, resources: [...]}]``; a
    nested child's type may be relative to its parent's. Types are
    lowercased (ARM resource types are case-insensitive). The inline template
    of a ``Microsoft.Resources/deployments`` resource (``properties.template``)
    is a template of its own; ``existing`` resources are references, not
    deployments."""
    if depth > 8:
        return
    for res in _objs(owner.fields.get("resources", ())):
        if symbolic and "type" not in res.fields:
            for named in res.fields.values():
                yield from _arm_resource(named, parent, depth, symbolic)
        else:
            yield from _arm_resource((res,), parent, depth, symbolic)


def _arm_resource(nodes, parent: str, depth: int, symbolic: bool) -> Iterator[tuple[str, Obj]]:
    for res in _objs(nodes):
        node = _literal(res, ["type"])
        if node is None or len(node.value) > _MAX_LITERAL:
            continue
        rtype = (node.value if "/" in node.value or not parent else f"{parent}/{node.value}").lower()
        existing = _literal(res, ["existing"])
        if existing is None or existing.value != "true":
            yield rtype, res
        yield from _arm_resources(res, rtype, depth + 1, symbolic)
        if rtype == _ARM_DEPLOYMENT:
            for props in _objs(res.fields.get("properties", ())):
                for template in _objs(props.fields.get("template", ())):
                    yield from _arm_template(template, depth + 1)


def _resources(src: str, kind: str) -> Iterator[tuple[str, Obj]]:
    if kind == "tf":
        yield from hcl_resources(tokenize(src))
        return
    if kind == "tfjson":
        yield from _tf_json_resources(json_root(tokenize(src)))
        return
    if kind == "template":
        kind = "json" if src.lstrip(" \t\r\n\ufeff").startswith("{") else "yaml"
    roots = [json_root(tokenize(src))] if kind == "json" else yaml_roots(src)
    for root in roots:
        yield from _cfn_resources(root)
        if kind == "json":
            yield from _arm_template(root)


# --------------------------------------------------------------------------
# Matching
# --------------------------------------------------------------------------

def _children(obj: Obj, key: str) -> list:
    """``obj.key``, plus the ``content`` of ``dynamic "key"`` blocks."""
    out = list(obj.fields.get(key, ()))
    for dyn in _objs(obj.fields.get("dynamic", ())):
        for block in _objs(dyn.fields.get(key, ())):
            out.extend(_objs(block.fields.get("content", ())))
    return out


def _follow(body: Obj, keys: tuple[str, ...]) -> Iterator[tuple[Obj, object]]:
    """(parent, node) for every node at the path *keys* under *body*."""
    objs = [body]
    for key in keys[:-1]:
        objs = [o for parent in objs for o in _objs(_children(parent, key))]
    for parent in objs:
        for node in _children(parent, keys[-1]):
            yield parent, node


def _default_line(body: Obj, keys: tuple[str, ...]) -> int | None:
    """Line of the innermost existing block on the path to an omitted
    attribute, or None when a block on the way is not a literal object (a
    YAML ``!If``, an ``Fn::If``/``Ref`` object, an expression): the attribute
    may be set in there, so the default cannot be assumed."""
    obj = body
    for key in keys[:-1]:
        children = _children(obj, key)
        if not children:
            break
        nxt = children[0]
        if not isinstance(nxt, Obj) or any(k == "Ref" or k.startswith("Fn::") for k in nxt.fields):
            return None
        obj = nxt
    return obj.line


def _when_holds(body: Obj, when: dict[str, tuple[frozenset[str], bool, bool]]) -> bool:
    for attr, (allowed, absent_ok, any_ok) in when.items():
        nodes = body.fields.get(attr)
        if not nodes:
            if not absent_ok:
                return False
            continue
        if any_ok:
            continue
        node = nodes[0]
        if type(node) is not Scalar or node.value is None or len(node.value) > _MAX_LITERAL \
                or _norm(node.value) not in allowed:
            return False
    return True


def _key_parameter(rule: _Rule, entry: dict, parent: Obj) -> str:
    nodes = parent.fields.get(rule.size_attrs[entry["size"]])
    if not nodes:
        return entry.get("absent", "")
    node = nodes[0]
    if type(node) is not Scalar or node.value is None:
        return ""
    if entry["size"] == "bits":
        text = node.value
        return str(int(text)) if text.isdigit() and len(text) <= 6 and 0 < int(text) <= _MAX_KEY_BITS else ""
    found = _lookup(rule.curve_tables, node.value)
    return found["parameter"] if found else ""


def _emit(rule: _Rule, entry: dict, line: int, symbol: str, file_path: str, out: list[dict],
          parameter: str | None = None) -> None:
    for i, d in enumerate((entry, *entry.get("also", ()))):
        asset_type = d.get("asset_type", rule.asset_type)
        found = {
            "asset_type": asset_type,
            "primitive": d.get("primitive", rule.primitive),
            "family": d["family"],
            "parameter": parameter if parameter is not None and i == 0 else d["parameter"],
            "mode": d.get("mode", ""),
            "oid": "",
            "file_path": file_path,
            "line": line,
            "rule_id": rule.id,
            "evidence": symbol,
            "detector": DETECTOR,
        }
        if rule.material_type and asset_type == "related-crypto-material":
            found["material_type"] = rule.material_type
        out.append(found)


def _apply(rule: _Rule, rtype: str, body: Obj, paths: list[tuple[str, tuple[str, ...]]],
           file_path: str, out: list[dict]) -> None:
    present = False
    for symbol, keys in paths:
        for parent, node in _follow(body, keys):
            present = True
            if rule.kind in ("value", "key"):
                if type(node) is not Scalar or node.value is None:
                    continue
                entry = _lookup(rule.tables, node.value)
                if entry is not None:
                    param = _key_parameter(rule, entry, parent) if "size" in entry else None
                    _emit(rule, entry, node.line, symbol, file_path, out, param)
                continue
            if not isinstance(node, Obj):
                continue
            name = _literal(node, rule.name_keys)
            if name is None or len(name.value) > _MAX_LITERAL:
                continue
            value = _literal(node, rule.value_keys)
            if rule.kind == "pair":
                if _norm(name.value) in rule.names and value is not None:
                    entry = _lookup(rule.tables, value.value)
                    if entry is not None:
                        _emit(rule, entry, value.line, symbol, file_path, out)
            elif value is not None and value.value.lower() == "true":
                entry = _lookup(rule.tables, name.value)
                if entry is not None:
                    _emit(rule, entry, name.line, symbol, file_path, out)
    default = rule.defaults.get(rtype)
    if default is not None and not present and _when_holds(body, default.when):
        line = _default_line(body, default.keys)
        if line is not None:
            _emit(rule, default.entry, line, default.symbol, file_path, out)


# --------------------------------------------------------------------------
# Entry points
# --------------------------------------------------------------------------

_KIND_SUFFIXES = ((".tf.json", "tfjson"), (".tf", "tf"), (".json", "json"), (".yaml", "yaml"),
                  (".yml", "yaml"), (".template", "template"))


def _kind(name: str) -> str | None:
    for suffix, kind in _KIND_SUFFIXES:
        if name.endswith(suffix) and len(name) > len(suffix):
            return kind
    return None


def detect_source(src: str, file_path: str, kind: str | None = None) -> list[dict]:
    """Detections for one file's text (unsorted). *kind* is ``tf``,
    ``tfjson``, ``json`` (CloudFormation or ARM), ``yaml`` (CloudFormation) or
    ``template`` (CloudFormation, JSON or YAML by content); by default it
    follows the file name."""
    kind = kind or _kind(file_path.rpartition("/")[2])
    if kind not in ("tf", "tfjson", "json", "yaml", "template"):
        raise ValueError(f"unknown IaC file kind {kind!r}")
    out: list[dict] = []
    for rtype, body in _resources(src, kind):
        for rule, paths in _RULES.by_type.get(rtype, ()):
            _apply(rule, rtype, body, paths, file_path, out)
    return out


def scan(root: str, is_excluded: Callable[[str], bool], stats: dict | None = None) -> list[dict]:
    """Detections for every ``*.tf``, ``*.tf.json``, ``*.json``, ``*.yaml``,
    ``*.yml`` and ``*.template`` file under ``root``, sorted by (file_path,
    line, rule_id, ...). ``is_excluded`` gets repo-relative POSIX paths of
    directories (no trailing slash; True prunes the subtree) and of files.
    ``.git`` is always skipped and symlinks are never followed. ``stats``, if
    given, receives counters: files_seen, files_parsed (passed the byte
    prefilter and were parsed), files_skipped (not regular / too large /
    unreadable) and files_prefiltered (name no rule's resource type, never
    parsed)."""
    counts = {"files_seen": 0, "files_parsed": 0, "files_skipped": 0, "files_prefiltered": 0}
    found: list[dict] = []
    for rel, data in walk(root, is_excluded, lambda name: _kind(name) is not None, counts):
        kind = _kind(rel.rpartition("/")[2])
        prefilter = _RULES.tf_prefilter if kind in ("tf", "tfjson") else _RULES.doc_prefilter
        if not prefilter.search(data):
            counts["files_prefiltered"] += 1
            continue
        counts["files_parsed"] += 1
        found.extend(run_file(counts, rel, lambda: detect_source(data.decode("utf-8", errors="replace"), rel, kind)))
    if stats is not None:
        stats.update(counts)
    return finalize(found)
