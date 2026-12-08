"""Non-security hashing heuristic over C-family token lists (docs/specs/cbom.md
§Phase 6 item 1), shared by the tokenizer detectors: PHP, JavaScript /
TypeScript, Java / Kotlin and C#. It follows the Python and Go semantics in
docs/cbom/classification.md §"Non-security hashing (heuristic)".

API
---

    ctx = Context(tokens, lang)            # lang: php | js | java | kotlin | csharp
    ctx.non_security(i) -> bool           # i: index of the called name of the
                                          # digest call (``md5`` in ``md5($x)``,
                                          # ``createHash`` in
                                          # ``crypto.createHash('md5')...``)
    ctx.non_security_span(start, end)     # the same for any expression span

``tokens`` is a :class:`.clike.Token` list from ``clike.tokenize``,
``lex_php.tokenize`` or ``lex_csharp.tokenize``. Optional ``pair`` (a
:func:`.clike.partners`-shaped list) and ``n`` (number of real tokens, when
the list carries sentinels past ``n``) avoid recomputing what the detector
already has. Build one ``Context`` per file and only when a candidate digest
call exists: the first query builds every index in one pass (O(n)); every
query after that is bounded by constant caps, and local-name verdicts are
memoised per (scope, name, depth), so a file costs O(n) overall. Set
``"context": "non-security"`` on an MD5 / SHA-1 *digest* detection (never on
HMAC, signatures or KDFs) when ``non_security`` returns True.

What it decides
---------------

The call's value is followed through: wrapping parentheses; string
concatenation (PHP ``.``, ``+`` elsewhere); interpolation into a template
string as a bare name (``"key:$key"``, ``${key}``, C# ``{key}``);
pass-through methods on the value (``.digest('hex')``, ``.update(x)`` in a
JS chain, ``.ComputeHash(x)``); encoders whose other arguments are literals
(``bin2hex``, ``base64_encode``, ``Convert.ToHexString``, ``new
BigInteger(1, d)``); formatters (``sprintf('<literal>', ..., v)``); PHP
``hash_final($ctx)``. It must reach at least one sink and nothing else. Sinks:

- assignment to a member named like a sink (``$this->etag =``, ``x.cacheKey =``);
- assignment to a subscript with a sink-named literal key (``$h['ETag'] =``)
  or on a sink-named container (``$cache[$k] =``), or use as the key of a
  sink-named container (``$seen_checksums[$d]``);
- an array / object literal value or named argument under a sink-named key
  (``'etag' => $v``, ``{etag: v}``, ``f(etag: v)``);
- an argument of a function or method whose own name is sink-named
  (``wp_cache_get($key)``, ``cacheSet(k)``), or of a container method
  (``get``/``set``/``add``/``put``/``has``/``delete``/``remember``...) on a
  sink-named receiver (``cache.set(k, v)``, ``Cache::get($k)``);
- the value of a header setter with a sink-named literal key
  (``res.setHeader('ETag', v)``), or PHP ``header('ETag: ' . $v)``;
- ``return`` from a named, sink-named function or method (never a closure).

Assignment to a local name follows the name (up to 8 hops) within its
top-level function (PHP: also the file scope, unless the file includes other
files, uses ``global`` / ``$GLOBALS`` / variable variables / ``extract``...):
it must be assigned exactly once there (no parameter, compound assignment,
``++``/``--``, reference, ``global``/``static``, ``out``/``ref``) and every
use must itself flow only into sinks or be neutral (a hasher fed by
``h.update(x);`` / ``hash_update($ctx, $x);`` statements, PHP ``unset``). A
sink-named name is a sink itself (unused is fine). Outside functions (other
languages: module and class level) a name is a sink only when sink-named.

Credential veto: no context when an enclosing function's name, or any
identifier in the digest expression, in the arguments of what feeds the
hasher, or in what a name used there was assigned from (up to 8 hops),
contains a credential word. Words split on punctuation, camelCase and digits;
two adjacent words may join (``ETag``, ``apiKey``); a plural ``s`` is
ignored. Sink words: cache, etag, checksum, dedup, dedupe. A name with a
credential word is never a sink. ``key`` alone is not a credential word.

Anything not listed means "no context". Nothing here executes scanned code.
"""
from __future__ import annotations

import re

from .clike import Token, partners

LANGS = ("php", "js", "java", "kotlin", "csharp")

SINK_WORDS = frozenset({"cache", "etag", "checksum", "dedup", "dedupe"})
VETO_WORDS = frozenset({
    "password", "passwd", "pwd", "passphrase", "pass", "secret", "token", "credential", "creds",
    "cred", "auth", "session", "private", "privkey", "apikey", "otp", "pin", "signature", "sig",
    "sign", "signing", "hmac", "nonce", "salt",
})
MAX_FLOW_DEPTH = 8

_REJECT, _NEUTRAL, _SINK = 0, 1, 2
_MAX_NAME = 64
_MAX_STEPS = 64       # value extensions per flow
_MAX_SCAN = 256       # tokens scanned for one operand, target or tail
_MAX_TAINT = 512      # tokens scanned for one credential check
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_EOF = Token("eof", "", 0)
_PAD = [_EOF] * 8

_CONTAINER_METHODS = frozenset({
    "get", "set", "add", "put", "has", "contains", "containskey", "delete", "remove", "pop",
    "discard", "setdefault", "load", "store", "loadorstore", "getifpresent", "trygetvalue",
    "tryadd", "getoradd", "getorcreate", "remember", "forget", "exists", "replace",
})
_HEADER_SETTERS = frozenset({
    "set", "add", "setheader", "set_header", "addheader", "add_header", "append", "header",
    "withheader", "put",
})
# A ``(`` after one of these is not a call / function name.
_KEYWORDS = frozenset({
    "if", "elseif", "for", "foreach", "while", "switch", "catch", "with", "using", "lock",
    "fixed", "synchronized", "when", "match", "try", "do", "return", "echo", "print", "yield",
    "case", "throw", "and", "or", "xor", "not", "in", "await", "else", "list", "array", "declare", "typeof", "instanceof", "sizeof", "nameof", "is", "as",
})
_TYPE_WORDS = frozenset({"class", "new", "interface", "object", "enum", "record", "struct", "trait"})
_DECL_WORDS = frozenset({"var", "let", "const", "val"})
_PHP_OPAQUE = frozenset({
    "extract", "parse_str", "compact", "get_defined_vars", "eval", "include", "include_once",
    "require", "require_once",
})
_PHP_FILE_OPAQUE = _PHP_OPAQUE | {"global", "$GLOBALS"}
_HEADER_LINE = re.compile(r"\s*([A-Za-z][A-Za-z0-9_-]*)\s*:")


class _Profile:
    __slots__ = ("concat", "encoders", "formatters", "passthrough", "feeder_methods",
                 "feeder_funcs", "finalizers", "neutral_funcs", "header_funcs")

    def __init__(self, concat: str, encoders: set[str] = frozenset(), formatters: set[str] = frozenset(),
                 passthrough: set[str] = frozenset(), feeder_methods: set[str] = frozenset(),
                 feeder_funcs: set[str] = frozenset(), finalizers: set[str] = frozenset(),
                 neutral_funcs: set[str] = frozenset(), header_funcs: set[str] = frozenset()) -> None:
        self.concat = concat
        self.encoders = frozenset(encoders)
        self.formatters = frozenset(formatters)
        self.passthrough = frozenset(passthrough)
        self.feeder_methods = frozenset(feeder_methods)
        self.feeder_funcs = frozenset(feeder_funcs)
        self.finalizers = frozenset(finalizers)
        self.neutral_funcs = frozenset(neutral_funcs)
        self.header_funcs = frozenset(header_funcs)


_JVM_ENCODERS = {"encodehexstring", "encodehex", "printhexbinary", "encodetostring", "tohexstring",
                 "biginteger", "encodebase64string", "encodebase64urlsafestring", "tohex", "hex"}
_PROFILES = {
    "php": _Profile(".", encoders={"bin2hex", "base64_encode", "strtolower", "strtoupper"},
                    formatters={"sprintf"}, feeder_funcs={"hash_update", "hash_update_file", "hash_update_stream"},
                    finalizers={"hash_final"}, neutral_funcs={"unset"}, header_funcs={"header"}),
    "js": _Profile("+", passthrough={"digest", "update", "tostring", "hex"},
                   feeder_methods={"update", "write"}),
    "java": _Profile("+", encoders=_JVM_ENCODERS, formatters={"format"},
                     passthrough={"digest"}, feeder_methods={"update"}),
    "kotlin": _Profile("+", encoders=_JVM_ENCODERS, formatters={"format"},
                       passthrough={"digest", "tohexstring", "tohex"}, feeder_methods={"update"}),
    "csharp": _Profile("+", encoders={"tohexstring", "tohexstringlower", "tobase64string", "tostring"},
                       formatters={"format"},
                       passthrough={"computehash", "gethashandreset", "getcurrenthash"},
                       feeder_methods={"transformblock", "appenddata"}),
}


# --------------------------------------------------------------------------
# Names
# --------------------------------------------------------------------------

def _norm(word: str) -> str:
    w = word.lower()
    if len(w) > 1 and w[-1] == "s" and (w[:-1] in SINK_WORDS or w[:-1] in VETO_WORDS):
        return w[:-1]
    return w


def _words(name: str) -> set[str]:
    words = _WORD.findall(name)
    out = {_norm(w) for w in words}
    out.update(_norm(a + b) for a, b in zip(words, words[1:]))
    return out


def sink_name(name: str) -> bool:
    """A name or literal key naming a cache / ETag / checksum / dedupe value
    (and no credential)."""
    if len(name) > _MAX_NAME:
        return False
    words = _words(name)
    return not words.isdisjoint(SINK_WORDS) and words.isdisjoint(VETO_WORDS)


def credential_name(name: str) -> bool:
    return len(name) <= _MAX_NAME and not _words(name).isdisjoint(VETO_WORDS)


# --------------------------------------------------------------------------
# Template holes
# --------------------------------------------------------------------------

_PHP_HOLE = re.compile(r"\{\$([A-Za-z_\x80-\uffff][\w\x80-\uffff]*)\}|\$\{([A-Za-z_]\w*)\}"
                       r"|\$([A-Za-z_\x80-\uffff][\w\x80-\uffff]*)(\[|->)?")
_IDENT = re.compile(r"\$?[A-Za-z_][A-Za-z0-9_]*")


def _brace_holes(text: str, opener: str) -> list[str]:
    """Bodies of ``${...}`` (opener ``${``) or ``{...}`` (opener ``{``, ``{{``
    is a literal brace) holes, braces nested."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        j = text.find(opener, i)
        if j < 0:
            break
        if opener == "{" and text.startswith("{{", j):
            i = j + 2
            continue
        k, depth = j + len(opener), 1
        while k < n and depth:
            c = text[k]
            depth += (c == "{") - (c == "}")
            k += 1
        out.append(text[j + len(opener):k - 1])
        i = k
    return out


def _holes(text: str, lang: str) -> tuple[list[str], list[str]]:
    """(names interpolated bare, every other identifier in a hole)."""
    simple: list[str] = []
    other: list[str] = []
    if lang == "php":
        for m in _PHP_HOLE.finditer(text):
            if m.group(1):
                simple.append("$" + m.group(1))
            elif m.group(2):
                simple.append("$" + m.group(2))
            elif m.group(4):
                other.append("$" + m.group(3))
            else:
                simple.append("$" + m.group(3))
        # {$expr->x}, {$a['b']}: whatever is not a bare name is opaque.
        for body in _brace_holes(text, "{$"):
            if not re.fullmatch(r"[A-Za-z_]\w*", body):
                other.extend("$" + w if not w.startswith("$") else w for w in _IDENT.findall(body))
        return simple, other
    if lang == "kotlin":
        simple.extend(m.group(1) for m in re.finditer(r"\$([A-Za-z_]\w*)", text))
    for body in _brace_holes(text, "{" if lang == "csharp" else "${"):
        head, rest = body, ""
        if lang == "csharp":  # {name,align:format}
            cut = min((i for i in (body.find(","), body.find(":")) if i >= 0), default=len(body))
            head, rest = body[:cut], body[cut:]
        if re.fullmatch(r"\s*[A-Za-z_]\w*\s*", head):
            simple.append(head.strip())
            other.extend(_IDENT.findall(rest))
        else:
            other.extend(_IDENT.findall(body))
    return simple, other


# --------------------------------------------------------------------------
# The file
# --------------------------------------------------------------------------

class _Func:
    __slots__ = ("start", "body", "end", "name", "parent")

    def __init__(self, start: int, body: int, end: int, name: str | None) -> None:
        self.start = start  # parameter list (or the single arrow parameter)
        self.body = body    # the body's {
        self.end = end      # the body's }
        self.name = name
        self.parent = -1


class _Name:
    __slots__ = ("stores", "uses", "bad", "defs")

    def __init__(self) -> None:
        self.stores = 0
        self.uses: list[int] = []   # token index (a template token for a hole)
        self.bad = False
        self.defs: list[tuple[int, int]] = []


class Context:
    """Answers "is this MD5/SHA-1 digest used only as a cache key / ETag /
    checksum / dedupe value?" for one tokenized file (see module docstring)."""

    def __init__(self, tokens: list[Token], lang: str, pair: list[int] | None = None,
                 n: int | None = None) -> None:
        if lang not in LANGS:
            raise ValueError(f"unknown language {lang!r}")
        self.lang = lang
        self.php = lang == "php"
        self.prof = _PROFILES[lang]
        self.n = len(tokens) if n is None else n
        # Sentinels at the end: lookahead past n and toks[-1] lookbehind read EOF.
        self.toks: list[Token] = tokens[:self.n] + _PAD
        if pair is None:
            pair = partners(self.toks)
        self.pair = pair
        self._built = False

    # ---- public --------------------------------------------------------------

    def non_security(self, i: int) -> bool:
        """For the call whose name is at token ``i`` (followed by ``(``)."""
        if not (0 <= i < self.n and self._is(i + 1, "(")):
            return False
        close = self.pair[i + 1]
        if close <= i + 1:
            return False
        return self.non_security_span(self._chain_start(i), close + 1)

    def non_security_span(self, start: int, end: int) -> bool:
        """For the expression occupying tokens [start, end)."""
        if not (0 <= start < end <= self.n):
            return False
        self._build()
        f = self.inner[start]
        while f >= 0:
            name = self.funcs[f].name
            if name is not None and credential_name(name.lstrip("$")):
                return False
            f = self.funcs[f].parent
        if self._tainted(start, end, self.top[start]):
            return False
        return self._flow(start, end, 0) == _SINK

    def function_at(self, k: int) -> tuple[int, int, int] | None:
        """(parameter start, body ``{``, body ``}``) of the innermost function
        containing token k, or None at file / class level."""
        if not 0 <= k < self.n:
            return None
        self._build()
        f = self.inner[k]
        if f < 0:
            return None
        fn = self.funcs[f]
        return fn.start, fn.body, fn.end

    def enclosing(self, k: int) -> int:
        """Index of the innermost open bracket around token k, or -1."""
        if not 0 <= k < self.n:
            return -1
        self._build()
        return self.encl[k]

    # ---- token helpers --------------------------------------------------------

    def _is(self, k: int, value: str) -> bool:
        t = self.toks[k]
        return t.kind == "punct" and t.value == value

    def _punct(self, k: int) -> str:
        t = self.toks[k]
        return t.value if t.kind == "punct" else ""

    def _ident(self, k: int) -> str:
        t = self.toks[k]
        return t.value if t.kind == "ident" else ""

    def _member_op_before(self, k: int) -> int:
        """Start index of a member operator ending right before k, or -1."""
        if k < 1:
            return -1
        if self.php:
            if self._is(k - 1, ">") and self._is(k - 2, "-"):
                return k - 3 if self._is(k - 3, "?") else k - 2
            if self._is(k - 1, ":") and self._is(k - 2, ":"):
                return k - 2
            return -1
        if self._is(k - 1, ".") and not self._is(k - 2, "."):
            return k - 2 if self._is(k - 2, "?") or self._is(k - 2, "!") and self._is(k - 3, "!") else k - 1
        if self._is(k - 1, ":") and self._is(k - 2, ":"):
            return k - 2
        return -1

    def _member_after(self, q: int) -> int:
        """Index of the member name after a member operator starting at q, or -1."""
        if self.php:
            if self._is(q, "?"):
                q += 1
            if self._is(q, "-") and self._is(q + 1, ">") and self.toks[q + 2].kind == "ident":
                return q + 2
            if self._is(q, ":") and self._is(q + 1, ":") and self.toks[q + 2].kind == "ident":
                return q + 2
            return -1
        if self._is(q, "?") and self._is(q + 1, "."):
            q += 1
        if self._is(q, ".") and not self._is(q + 1, ".") and self.toks[q + 1].kind == "ident":
            return q + 1
        return -1

    def _concat(self, k: int) -> bool:
        c = self.prof.concat
        return (self._is(k, c) and not self._is(k + 1, "=") and not self._is(k + 1, c)
                and not self._is(k - 1, c))

    def _plain_assign(self, k: int) -> bool:
        if not self._is(k, "="):
            return False
        nxt = self._punct(k + 1)
        if nxt in ("=", ">"):
            return False
        return self._punct(k - 1) not in ("=", "!", "<", ">", "+", "-", "*", "/", "%", ".", "&", "|",
                                          "^", "?", "~", ":")

    def _is_name(self, k: int) -> bool:
        t = self.toks[k]
        if t.kind != "ident" or self._member_op_before(k) >= 0:
            return False
        if self.php:
            return t.value.startswith("$") and t.value != "$this"
        return t.value != "this"

    def _stmt_end(self, q: int) -> bool:
        t = self.toks[q]
        if t.kind == "eof" or (t.kind == "punct" and t.value in ";}"):
            return True
        if self.php or t.line <= self.toks[q - 1].line:
            return False
        return not (t.kind == "punct" and t.value in ".?:+-*/%&|=<>[(,")

    def _stmt_start(self, k: int) -> bool:
        if k == 0:
            return True
        prev = self.toks[k - 1]
        if prev.kind == "punct" and prev.value in ";{}":
            return True
        return (not self.php and prev.line < self.toks[k].line
                and (prev.kind != "punct" or prev.value in ")]"))

    # ---- one-pass indexes -------------------------------------------------------

    def _build(self) -> None:
        if self._built:
            return
        self._built = True
        n, toks, pair = self.n, self.toks, self.pair
        # Innermost open bracket around each token, and value ends.
        encl = [-1] * (n + 1)
        stack: list[int] = []
        for k in range(n):
            while stack and pair[stack[-1]] < k:
                stack.pop()
            encl[k] = stack[-1] if stack else -1
            t = toks[k]
            if t.kind == "punct" and t.value in "([{" and pair[k] > k:
                stack.append(k)
        self.encl = encl
        ends = [n] * (n + 1)
        for k in range(n - 1, -1, -1):
            t = toks[k]
            if t.kind == "punct":
                if t.value in "([{" and pair[k] > k:
                    ends[k] = ends[pair[k] + 1]
                    continue
                if t.value in ",;)]}":
                    ends[k] = k
                    continue
            ends[k] = ends[k + 1]
        self.ends = ends
        self._functions()
        self._index()
        self.memo: dict[tuple, int] = {}
        self.taint: dict[tuple, bool] = {}

    def _functions(self) -> None:
        n, toks, pair = self.n, self.toks, self.pair
        funcs: list[_Func] = []
        params = bytearray(n + 8)
        for b in range(n):
            if not self._is(b, "{") or pair[b] <= b:
                continue
            j = b - 1
            name: str | None = None
            pstart = pend = -1
            if self._is(j, ">") and (self._is(j - 1, "=") or (not self.php and self._is(j - 1, "-"))):
                # Arrow function / lambda with a block body: anonymous.
                k = j - 2
                if self._is(k, ")") and 0 <= pair[k] < k:
                    pstart, pend = pair[k], k
                elif toks[k].kind == "ident":
                    pstart = pend = k
                else:
                    continue
            else:
                k = j
                if not self._is(k, ")"):
                    # Return type / throws clause: ``): ?string {``, ``) throws X {``.
                    steps = 0
                    while k >= 0 and steps < 16 and not self._is(k, ")"):
                        t = toks[k]
                        if t.kind != "ident" and not (t.kind == "punct" and t.value in "?:<>,.|&[]\\"):
                            break
                        k -= 1
                        steps += 1
                    if not self._is(k, ")"):
                        continue
                    after = toks[k + 1]
                    if not (self._is(k + 1, ":") or (after.kind == "ident" and after.value in ("throws", "where"))):
                        continue
                o = pair[k]
                if not 0 <= o < k:
                    continue
                before = o - 1
                if self.php and self._ident(before).lower() == "use" and self._is(before - 1, ")"):
                    for u in range(o + 1, k):
                        params[u] = 1  # closure use-list: also a binding
                    k = before - 1
                    o = pair[k]
                    if not 0 <= o < k:
                        continue
                    before = o - 1
                word = self._ident(before)
                low = word.lower()
                if not word:
                    continue
                if low not in ("function", "fn"):
                    if low in _KEYWORDS or self._ident(before - 1).lower() in _TYPE_WORDS:
                        continue
                    name = word
                pstart, pend = o, k
            for u in range(pstart, pend + 1):
                params[u] = 1
            funcs.append(_Func(pstart, b, pair[b], name))
        funcs.sort(key=lambda f: f.start)
        inner = [-1] * (n + 8)
        top = [-1] * (n + 8)
        stack: list[int] = []
        fi = 0
        for k in range(n):
            while stack and funcs[stack[-1]].end < k:
                stack.pop()
            while fi < len(funcs) and funcs[fi].start == k:
                if funcs[fi].end >= k:
                    funcs[fi].parent = stack[-1] if stack else -1
                    stack.append(fi)
                fi += 1
            if stack:
                inner[k] = stack[-1]
                top[k] = stack[0]
        self.funcs, self.inner, self.top, self.params = funcs, inner, top, params

    def _index(self) -> None:
        n, toks = self.n, self.toks
        names: dict[tuple[int, str], _Name] = {}
        opaque: set[int] = set()
        file_ok = True

        def entry(scope: int, name: str) -> _Name:
            e = names.get((scope, name))
            if e is None:
                e = names[(scope, name)] = _Name()
            return e

        for k in range(n):
            t = toks[k]
            if t.kind == "template":
                simple, other = _holes(t.value, self.lang)
                scope = self.top[k]
                for name in simple:
                    entry(scope, name).uses.append(k)
                for name in other:
                    entry(scope, name).bad = True
                continue
            if self.php:
                if t.kind == "punct" and t.value == "$" and (toks[k + 1].kind == "ident" or self._is(k + 1, "{")):
                    opaque.add(self.top[k])
                    file_ok = False
                elif t.kind == "ident" and (t.value.lower() in _PHP_FILE_OPAQUE or t.value == "$GLOBALS"):
                    file_ok = False
                    if t.value.lower() in _PHP_OPAQUE:
                        opaque.add(self.top[k])
            elif t.kind == "ident" and t.value == "eval" and self.lang == "js":
                opaque.add(self.top[k])
            if not self._is_name(k):
                continue
            e = entry(self.top[k], t.value)
            if self.params[k]:
                e.bad = True
                continue
            prev = self._punct(k - 1)
            nxt = self._punct(k + 1)
            after2 = self._punct(k + 2)
            if (self.php and prev == "&") or (prev in ("+", "-") and self._is(k - 2, prev)):
                e.bad = True  # reference, ++$x / --$x
                continue
            pw = self._ident(k - 1).lower()
            if (self.php and pw in ("global", "static")) or (self.lang == "csharp" and pw in ("out", "ref")):
                e.bad = True
                continue
            if self._plain_assign(k + 1):
                e.stores += 1
                e.defs.append((k + 2, self.ends[k + 2]))
                continue
            if ((nxt in ("+", "-") and after2 == nxt)
                    or (nxt in ("+", "-", "*", "/", "%", "|", "&", "^") and after2 == "=")
                    or (self.php and nxt == "." and after2 == "=")
                    or (nxt in ("?", "*", "<", ">") and after2 == nxt and self._is(k + 3, "="))):
                e.bad = True  # compound assignment, x++ / x--
                continue
            if pw in _DECL_WORDS and (nxt in (";", ",") or toks[k + 1].line > t.line):
                continue  # declaration without a value
            e.uses.append(k)
        self.names = names
        self.opaque = opaque
        self.file_ok = file_ok

    # ---- credential veto --------------------------------------------------------

    def _tainted(self, s: int, e: int, scope: int, depth: int = 0) -> bool:
        if e - s > _MAX_TAINT:
            return True
        toks = self.toks
        for k in range(s, e):
            t = toks[k]
            if t.kind == "ident":
                if credential_name(t.value.lstrip("$\\")):
                    return True
                if self._is_name(k) and self._name_tainted(scope, t.value, depth):
                    return True
            elif t.kind == "template":
                simple, other = _holes(t.value, self.lang)
                for name in simple + other:
                    if credential_name(name.lstrip("$")) or self._name_tainted(scope, name, depth):
                        return True
        return False

    def _name_tainted(self, scope: int, name: str, depth: int) -> bool:
        if depth >= MAX_FLOW_DEPTH:
            return False
        key = (scope, name, depth)
        hit = self.taint.get(key)
        if hit is not None:
            return hit
        self.taint[key] = False  # a name in its own value adds nothing
        info = self.names.get((scope, name))
        result = False
        if info is not None:
            for s, e in info.defs[:16]:
                if self._tainted(s, e, scope, depth + 1):
                    result = True
                    break
        self.taint[key] = result
        return result

    # ---- value flow ---------------------------------------------------------------

    def _callee(self, open_i: int) -> tuple[str, int, str]:
        """(called name as written, without namespace; its index; receiver
        name or '') for the call whose ``(`` is at open_i; ('', -1, '') if none."""
        k = open_i - 1
        name = self._ident(k)
        if not name or name.lower() in _KEYWORDS:
            return "", -1, ""
        m = self._member_op_before(k)
        receiver = self._ident(m - 1) if m > 0 else ""
        return name.rsplit("\\", 1)[-1], k, receiver.lstrip("$\\")

    def _chain_start(self, k: int) -> int:
        """Start of the receiver chain ending with the name at k."""
        for _ in range(_MAX_SCAN):
            m = self._member_op_before(k)
            if m < 1 or self.toks[m - 1].kind != "ident":
                return k
            k = m - 1
        return k

    def _operand_start(self, k: int) -> int:
        """Start of the operand ending at k (a literal, name, call, index,
        member chain or parenthesised group), or -1."""
        toks, pair = self.toks, self.pair
        for _ in range(_MAX_SCAN):
            if k < 0:
                return -1
            t = toks[k]
            if t.kind == "punct" and t.value in ")]":
                o = pair[k]
                if not 0 <= o < k:
                    return -1
                prev = toks[o - 1] if o > 0 else _EOF
                if (prev.kind == "ident" and prev.value.lower() not in _KEYWORDS) or (
                        prev.kind == "punct" and prev.value in ")]"):
                    k = o - 1
                    continue
                return o
            if t.kind in ("ident", "string", "number", "template"):
                m = self._member_op_before(k)
                if m > 0:
                    k = m - 1
                    continue
                return k
            return -1
        return -1

    def _operand_end(self, k: int) -> int:
        toks, pair = self.toks, self.pair
        t = toks[k]
        if t.kind == "punct" and t.value == "(" and pair[k] > k:
            k = pair[k] + 1
        elif t.kind in ("ident", "string", "number", "template"):
            k += 1
        else:
            return -1
        for _ in range(_MAX_SCAN):
            if self._punct(k) in ("(", "[") and pair[k] > k:
                k = pair[k] + 1
                continue
            m = self._member_after(k)
            if m < 0:
                return k
            k = m + 1
        return -1

    def _flow(self, s: int, e: int, depth: int, name_use: bool = False) -> int:
        toks, pair, prof = self.toks, self.pair, self.prof
        for _ in range(_MAX_STEPS):
            # Method call on the value: pass-through, or a hasher feeder statement.
            m = self._member_after(e)
            if m >= 0:
                if not self._is(m + 1, "(") or pair[m + 1] <= m + 1:
                    return _REJECT
                method = toks[m].value.lower()
                close = pair[m + 1]
                if self._tainted(m + 2, close, self.top[s]):
                    return _REJECT
                if (name_use and method in prof.feeder_methods and self._stmt_start(s)
                        and self._stmt_end(close + 1)):
                    return _NEUTRAL
                if method in prof.passthrough:
                    e = close + 1
                    name_use = False
                    continue
                return _REJECT
            if self._concat(e) or self._concat(s - 1):
                j = s - 1
                while self._concat(j):
                    st = self._operand_start(j - 1)
                    if st < 0:
                        return _REJECT
                    s, j = st, st - 1
                j = e
                while self._concat(j):
                    en = self._operand_end(j + 1)
                    if en < 0:
                        return _REJECT
                    e, j = en, en
                name_use = False
                continue
            if self._is(s - 1, "(") and self._is(e, ")") and pair[s - 1] == e:
                callee = self._callee(s - 1)[0]
                prev = toks[s - 2] if s >= 2 else _EOF
                if not callee and not (prev.kind == "punct" and prev.value in ")]"):
                    s, e = s - 1, e + 1
                    continue
            break
        else:
            return _REJECT
        return self._context(s, e, depth, name_use)

    def _context(self, s: int, e: int, depth: int, name_use: bool) -> int:
        toks, pair = self.toks, self.pair
        p, q = s - 1, e
        before = toks[p] if p >= 0 else _EOF
        bp = before.value if before.kind == "punct" else ""
        # Expression-bodied member: C# ``Name(...) => v;`` / ``Type Name => v;``,
        # Kotlin ``fun name(...)[: T] = v``: a return from Name.
        member = self._expression_member(p)
        if member is not None:
            return _SINK if self._stmt_end(q) and sink_name(member) else _REJECT
        # Assignment.
        if self._plain_assign(p):
            return self._assign(p, q, depth)
        # return from a named sink function.
        if before.kind == "ident" and before.value.lower() == "return":
            if not self._stmt_end(q):
                return _REJECT
            f = self.inner[s]
            if f >= 0 and self.funcs[f].name is not None and sink_name(self.funcs[f].name.lstrip("$")):
                return _SINK
            return _REJECT
        after = self._punct(q)
        # 'key' => value (PHP arrays).
        if self.php and bp == ">" and self._is(p - 1, "=") and after in (",", "]", ")"):
            key = toks[p - 2]
            if self._punct(p - 3) in ("[", "(", ",") and key.kind in ("string", "ident"):
                return _SINK if sink_name(key.value.lstrip("\\$")) else _REJECT
            return _REJECT
        # key: value (object literals, named arguments).
        if bp == ":" and not self._is(p - 1, ":") and after in (",", "}", ")"):
            key = toks[p - 1]
            if key.kind in ("ident", "string") and self._punct(p - 2) in ("{", ",", "("):
                return _SINK if sink_name(key.value.lstrip("$")) else _REJECT
            return _REJECT
        # Key of a sink-named container.
        if bp == "[" and after == "]" and pair[p] == q:
            base = self._ident(p - 1)
            return _SINK if base and sink_name(base.lstrip("$\\")) else _REJECT
        # Call argument.
        if bp in ("(", ",") and after in (")", ","):
            o = self.encl[s]
            if o < 0 or not self._is(o, "(") or pair[o] <= o:
                return _REJECT
            return self._argument(o, s, e, depth, name_use)
        return _REJECT

    def _expression_member(self, p: int) -> str | None:
        """Name of the C# / Kotlin member whose expression body starts after p."""
        toks, pair = self.toks, self.pair
        if self.lang == "csharp" and self._is(p, ">") and self._is(p - 1, "="):
            k = p - 2
            if self._is(k, ")"):
                o = pair[k]
                if not 0 < o < k:
                    return None
                k = o - 1  # the method name; a lambda's ( follows = ( , or return
            name = self._ident(k)
            if not name or name.lower() in _KEYWORDS:
                return None
            prev = toks[k - 1]
            if prev.kind == "ident" and prev.value.lower() not in _KEYWORDS | {"new", "var", "await"} or (
                    prev.kind == "punct" and prev.value in ">?]"):
                return name
            return None
        if self.lang == "kotlin" and self._plain_assign(p):
            k = p - 1
            if not self._is(k, ")"):
                steps = 0
                while steps < 16 and not self._is(k, ":"):
                    t = toks[k]
                    if t.kind != "ident" and not (t.kind == "punct" and t.value in "?<>.,"):
                        return None
                    k -= 1
                    steps += 1
                k -= 1
                if not self._is(k, ")"):
                    return None
            o = pair[k]
            if not 0 < o < k:
                return None
            name = self._ident(o - 1)
            fun = o - 2 if self._ident(o - 2) == "fun" else o - 4 if self._is(o - 2, ".") else -1
            return name if name and fun >= 0 and self._ident(fun) == "fun" else None
        return None

    def _argument(self, o: int, s: int, e: int, depth: int, name_use: bool) -> int:
        toks, pair, prof = self.toks, self.pair, self.prof
        close = pair[o]
        name, ci, receiver = self._callee(o)
        if not name:
            return _REJECT
        callee = name.lower()
        sole = s == o + 1 and e == close
        first = s == o + 1
        if self.php and name_use and callee in prof.neutral_funcs and self._stmt_end(close + 1):
            return _NEUTRAL
        if name_use and first and callee in prof.feeder_funcs:
            if self._stmt_start(self._chain_start(ci)) and self._stmt_end(close + 1):
                return _REJECT if self._tainted(e, close, self.top[s]) else _NEUTRAL
            return _REJECT
        start = self._chain_start(ci)
        if self._ident(start - 1).lower() == "new":
            start -= 1
        whole = (start, close + 1)
        if name_use and first and callee in prof.finalizers:
            return self._flow(*whole, depth)
        if callee in prof.encoders:
            if self._other_args_literal(o, s, e):
                return self._flow(*whole, depth)
        if callee in prof.formatters and not first:
            if toks[o + 1].kind == "string" and self._is(o + 2, ","):
                return self._flow(*whole, depth)
        if self.php and callee in prof.header_funcs and sole:
            m = _HEADER_LINE.match(toks[s].value) if toks[s].kind in ("string", "template") else None
            return _SINK if m and sink_name(m.group(1)) else _REJECT
        if (callee in _HEADER_SETTERS and self._is(s - 1, ",") and e == close and s - 1 == o + 2
                and toks[o + 1].kind == "string" and sink_name(toks[o + 1].value)):
            return _SINK
        if sink_name(name):
            return _SINK
        if receiver and callee in _CONTAINER_METHODS and sink_name(receiver):
            return _SINK
        return _REJECT

    def _other_args_literal(self, o: int, s: int, e: int) -> bool:
        close = self.pair[o]
        k = o + 1
        while k < close:
            if k == s:
                k = e
            else:
                t = self.toks[k]
                if t.kind not in ("string", "number") and not (
                        self.php and t.kind == "ident" and t.value.lower() in ("true", "false")):
                    return False
                k += 1
            if k < close:
                if not self._is(k, ","):
                    return False
                k += 1
        return True

    def _assign(self, p: int, q: int, depth: int) -> int:
        toks, pair = self.toks, self.pair
        t_end = p - 1
        t = toks[t_end]
        named_arg = (self.lang in ("kotlin", "csharp") and t.kind == "ident"
                     and self._punct(t_end - 1) in ("(", ",") and self._punct(q) in (")", ","))
        if named_arg:
            return _SINK if sink_name(t.value) else _REJECT
        if not self._stmt_end(q):
            return _REJECT
        if t.kind == "ident":
            if self._member_op_before(t_end) >= 0:
                return _SINK if sink_name(t.value.lstrip("$")) else _REJECT
            if not self._is_name(t_end) or self._plain_assign(t_end - 1):
                return _REJECT
            return self._name(self.top[t_end], t.value, depth)
        if t.kind == "punct" and t.value == "]":
            o = pair[t_end]
            if not 0 <= o < t_end:
                return _REJECT
            if t_end - o == 2 and toks[o + 1].kind == "string" and sink_name(toks[o + 1].value):
                return _SINK
            base = self._ident(o - 1)
            if base and sink_name(base.lstrip("$\\")):
                return _SINK
        return _REJECT

    def _name(self, scope: int, name: str, depth: int) -> int:
        if depth >= MAX_FLOW_DEPTH:
            return _REJECT
        plain = name.lstrip("$")
        if scope < 0 and not (self.php and self.file_ok):
            return _SINK if sink_name(plain) else _REJECT
        if scope in self.opaque:
            return _REJECT
        key = (scope, name, depth)
        hit = self.memo.get(key)
        if hit is not None:
            return hit
        self.memo[key] = _REJECT  # a use reaching its own name again is not a sink
        info = self.names.get((scope, name))
        result = _REJECT
        if info is not None and not info.bad and info.stores == 1:
            result = _SINK if sink_name(plain) else _NEUTRAL
            for u in info.uses:
                f = self._flow(u, u + 1, depth + 1, name_use=self.toks[u].kind != "template")
                if f == _REJECT:
                    result = _REJECT
                    break
                if f == _SINK:
                    result = _SINK
        self.memo[key] = result
        return result


__all__ = ["LANGS", "MAX_FLOW_DEPTH", "SINK_WORDS", "VETO_WORDS", "Context", "credential_name", "sink_name"]
