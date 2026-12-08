"""Ruby tokenizer for the CBOM Ruby detector (docs/specs/cbom.md §7 Phase 4).

Produces :class:`zagware_cbom.clike.Token` lists, so the structure helpers in
:mod:`.clike` work on them. Token kinds:

- ``ident``: identifiers, keywords, constants, ``@ivar``, ``@@cvar``, ``$global``;
  a method name keeps a trailing ``?`` / ``!``.
- ``string``: a literal with no interpolation (``'…'``, ``"…"``, ``%q()``,
  ``%Q()``/``%()`` without ``#{}``, ``<<~'EOS'`` and non-interpolating heredocs).
  ``value`` is the decoded text.
- ``template``: anything interpolated (``"#{x}"``, ``#@x``), backtick commands,
  ``%x()``. Never a literal; ``value`` is empty. The code inside ``#{…}`` is
  tokenized too (up to a small nesting depth) and follows the template token,
  wrapped in ``(`` ``)``, so ``"#{Digest::MD5.hexdigest(x)}"`` is still seen.
- ``symbol``: ``:name``, ``:"name"``, ``%s()`` and ``%i[]`` elements. ``value`` is
  the name without the colon (an interpolated ``:"…#{}"`` is a template).
  Symbols are a distinct kind so a symbol is never mistaken for a string by
  code that expects one, but the Ruby detector reads both as literals
  (``ssl_version = :TLSv1`` and ``= 'TLSv1'`` mean the same thing).
- ``number``, ``char`` (``?a``), ``regex`` (``/…/``, ``%r{}``; ``value`` empty).
- ``punct``: always one character. ``::`` is two ``:`` tokens, ``=>`` is ``=``
  then ``>``, ``&.`` is ``&`` then ``.``. A hash label ``key:`` is an ``ident``
  followed by ``:``. ``%w[a b]`` / ``%i[a b]`` become ``[ 'a' , 'b' ]``.

Comments (``#`` and ``=begin``/``=end``) and everything after ``__END__`` are
dropped. ``/`` and ``%`` start a literal only where a value is expected (after
an operator, at a statement start, or after a method name with a space before
and none after, as Ruby itself decides); otherwise they are operators. A
heredoc opener whose terminator never appears is read as ``<<``.

The tokenizer never raises on malformed input: unterminated constructs run to
the end of the text, and every scan is linear in the input size.
"""
from __future__ import annotations

import re

from .clike import Token

_IDENT = re.compile(r"[^\W\d]\w*")
_NUMBER = re.compile(
    r"0[xX][0-9a-fA-F_]*|0[bB][01_]*|0[oO][0-7_]*|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?[ri]?")
_IVAR = re.compile(r"@@?[^\W\d]\w*")
_GVAR = re.compile(r"\$(?:\w+|[^\s\w])")
_SYMBOL = re.compile(r"(?:@@?|\$)?[^\W\d]\w*[?!=]?")
_HEREDOC = re.compile(r"<<([~-]?)(?:(['\"`])([^'\"`\r\n]+)\2|([A-Za-z_]\w*))")
_EQ_END = re.compile(r"^=end(?:[ \t\r].*)?$", re.M)
_REGEX_FLAGS = re.compile(r"[a-z]*")
_WORDS = re.compile(r"\S+")
_SQ_ESCAPE = re.compile(r"\\([\\'])")
_DQ_ESCAPE = re.compile(r"\\(.)", re.S)
_DQ_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "s": " ", "e": "\x1b", "a": "\a", "b": "\b",
               "f": "\f", "v": "\v"}

_BRACKETS = {"(": ")", "[": "]", "{": "}", "<": ">"}
# After these words an operator follows (they are values).
_VALUE_WORDS = frozenset(("end", "self", "true", "false", "nil", "super", "__FILE__", "__LINE__",
                          "__method__", "__dir__"))
# After these words a value follows.
_EXPR_WORDS = frozenset(("if", "unless", "while", "until", "and", "or", "not", "return", "when", "in",
                         "then", "else", "elsif", "do", "case", "yield", "break", "next", "begin",
                         "rescue", "ensure", "puts", "print", "p", "raise"))
_PERCENT_KINDS = "qQwWiIrsx"
_SPACE = " \t\r\f\v"
_MAX_DEPTH = 4


def tokenize(src: str) -> list[Token]:
    """Tokens of the Ruby source *src*."""
    out: list[Token] = []
    _lex(src, 1, out, 0)
    return out


def _is_word_start(c: str) -> bool:
    return c.isalpha() or c == "_" or ord(c) > 127


def _value_expected(out: list[Token], src: str, i: int, nl: bool, width: int) -> bool:
    """Whether the operator-looking text at ``src[i:i+width]`` starts a value
    (regex, percent literal, heredoc, ``?c``) rather than an operator."""
    if not out or nl:
        return True
    last = out[-1]
    # An operator method's name (`def /(x)`, `def self./(x)`) is no value.
    if (last.kind == "ident" and last.value == "def") or (
            last.kind == "punct" and last.value == "." and len(out) >= 3
            and out[-3].kind == "ident" and out[-3].value == "def"):
        return False
    if last.kind == "punct":
        return last.value not in ")]}"
    if last.kind != "ident":
        return False
    word = last.value
    if word in _VALUE_WORDS:
        return False
    if word in _EXPR_WORDS:
        return True
    if word[0] in "@$":
        return False
    nxt = src[i + width] if i + width < len(src) else " "
    return i > 0 and src[i - 1] in " \t" and nxt not in " \t\r\n="


def _interp_end(src: str, i: int) -> int:
    """Index just past the ``}`` closing an interpolation whose code starts at
    *i* (nested strings and interpolations are skipped), or ``len(src)``."""
    n = len(src)
    # Each frame is a code block (open brace count) or a double-quoted string (-1).
    stack = [1]
    while i < n:
        c = src[i]
        if stack[-1] < 0:
            if c == "\\":
                i += 2
                continue
            if c == '"' or c == "`":
                stack.pop()
            elif c == "#" and i + 1 < n and src[i + 1] == "{":
                stack.append(1)
                i += 2
                continue
            i += 1
            continue
        if c == "{":
            stack[-1] += 1
        elif c == "}":
            stack[-1] -= 1
            if stack[-1] == 0:
                stack.pop()
                if not stack:
                    return i + 1
        elif c == '"' or c == "`":
            stack.append(-1)
        elif c == "'":
            i = _sq_end(src, i + 1, "'")
            continue
        i += 1
    return n


def _sq_end(src: str, i: int, close: str) -> int:
    """Index past the unescaped *close* of a non-interpolating body from *i*."""
    n = len(src)
    while i < n:
        c = src[i]
        if c == "\\":
            i += 2
            continue
        if c == close:
            return i + 1
        i += 1
    return n


def _body(src: str, i: int, close: str, open_: str | None, interp: bool) -> tuple[int, list[tuple[int, int]], bool]:
    """Scan a literal body from *i* to its *close* delimiter (nesting on
    *open_*). Returns (index past the close, ``#{}`` code spans, interpolated?)."""
    n = len(src)
    depth = 0
    spans: list[tuple[int, int]] = []
    templ = False
    while i < n:
        c = src[i]
        if c == "\\":
            i += 2
            continue
        if interp and c == "#" and i + 1 < n:
            nxt = src[i + 1]
            if nxt == "{":
                end = _interp_end(src, i + 2)
                spans.append((i + 2, end - 1 if src[end - 1:end] == "}" else end))
                templ = True
                i = end
                continue
            if nxt in "@$":
                templ = True
        if open_ is not None and c == open_:
            depth += 1
        elif c == close:
            if depth == 0:
                return i + 1, spans, templ
            depth -= 1
        i += 1
    return n, spans, templ


def _content(src: str, start: int, end: int, close: str) -> str:
    """Body text between *start* and *end* (which is past the close, if any)."""
    return src[start:end - 1] if end > start and src[end - 1] == close else src[start:end]


def _dq_decode(text: str) -> str:
    return _DQ_ESCAPE.sub(lambda m: _DQ_ESCAPES.get(m.group(1), m.group(1)), text)


def _interp_spans(text: str) -> tuple[list[tuple[int, int]], bool]:
    """``#{}`` spans of a heredoc body, and whether it interpolates at all."""
    _, spans, templ = _body(text, 0, "\0\0", None, True)
    return spans, templ


def _lex(src: str, line: int, out: list[Token], depth: int) -> None:
    n = len(src)
    i = 0
    nl = True
    # Heredocs opened on the current line: (token index, body kind, terminator).
    pending: list[tuple[int, str, re.Pattern[str]]] = []
    missing: set[tuple[str, str]] = set()
    found: dict[tuple[str, str], tuple[re.Pattern[str], int]] = {}

    def inner(base: int, spans: list[tuple[int, int]], at_line: int) -> None:
        if depth >= _MAX_DEPTH:
            return
        # Spans are ordered: count newlines from the previous span, not from base.
        sub_line = at_line
        for a, b in spans:
            sub_line += src.count("\n", base, a)
            base = a
            toks: list[Token] = []
            _lex(src[a:b], sub_line, toks, depth + 1)
            if toks:
                out.append(Token("punct", "(", sub_line))
                out.extend(toks)
                out.append(Token("punct", ")", toks[-1].line))

    def label_after(j: int) -> int:
        """Emit ':' for a ``"key": value`` label right after a string."""
        if j < n and src[j] == ":" and not src.startswith("::", j):
            out.append(Token("punct", ":", line))
            return j + 1
        return j

    while i < n:
        c = src[i]
        if c == "\n":
            line += 1
            i += 1
            nl = True
            if pending:
                i, line = _heredoc_bodies(src, i, line, pending, out, depth)
                pending = []
            continue
        if c in _SPACE:
            i += 1
            continue
        if c == "\\" and i + 1 < n and src[i + 1] == "\n":
            line += 1
            i += 2
            continue
        if c == "#":
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        bol = i == 0 or src[i - 1] == "\n"
        if bol and c == "=" and src.startswith("=begin", i) and (i + 6 == n or src[i + 6] in " \t\r\n"):
            m = _EQ_END.search(src, i + 6)
            stop = n if m is None else m.end()
            line += src.count("\n", i, stop)
            i = stop
            continue
        if bol and c == "_" and src.startswith("__END__", i) and (i + 7 == n or src[i + 7] in "\r\n"):
            break
        start = i
        if _is_word_start(c):
            m = _IDENT.match(src, i)
            if m is None:
                out.append(Token("punct", c, line))
                i += 1
                nl = False
                continue
            j = m.end()
            if j < n and src[j] in "?!" and not src.startswith("=", j + 1):
                j += 1
            out.append(Token("ident", src[i:j], line))
            if j < n and src[j] == ":" and not src.startswith("::", j):
                out.append(Token("punct", ":", line))
                j += 1
            i = j
        elif c.isdigit():
            m = _NUMBER.match(src, i)
            j = m.end() if m else i + 1
            out.append(Token("number", src[i:j], line))
            i = j
        elif c == "@" or c == "$":
            m = (_IVAR if c == "@" else _GVAR).match(src, i)
            if m is None:
                out.append(Token("punct", c, line))
                i += 1
            else:
                out.append(Token("ident", m.group(), line))
                i = m.end()
        elif c == "'":
            j = _sq_end(src, i + 1, "'")
            out.append(Token("string", _SQ_ESCAPE.sub(r"\1", _content(src, i + 1, j, "'")), line))
            line += src.count("\n", i, j)
            i = label_after(j)
        elif c == '"' or c == "`":
            j, spans, templ = _body(src, i + 1, c, None, True)
            if templ or c == "`":
                out.append(Token("template", "", line))
                inner(i, spans, line)
            else:
                out.append(Token("string", _dq_decode(_content(src, i + 1, j, c)), line))
            line += src.count("\n", i, j)
            i = label_after(j) if c == '"' else j
        elif c == ":":
            if src.startswith("::", i):
                out.append(Token("punct", ":", line))
                out.append(Token("punct", ":", line))
                i += 2
            elif i + 1 < n and src[i + 1] in "\"'":
                q = src[i + 1]
                if q == "'":
                    j = _sq_end(src, i + 2, q)
                    out.append(Token("symbol", _SQ_ESCAPE.sub(r"\1", _content(src, i + 2, j, q)), line))
                else:
                    j, spans, templ = _body(src, i + 2, q, None, True)
                    if templ:
                        out.append(Token("template", "", line))
                        inner(i, spans, line)
                    else:
                        out.append(Token("symbol", _dq_decode(_content(src, i + 2, j, q)), line))
                line += src.count("\n", i, j)
                i = j
            elif i + 1 < n and (_is_word_start(src[i + 1]) or src[i + 1] in "@$"):
                m = _SYMBOL.match(src, i + 1)
                if m is None:
                    out.append(Token("punct", ":", line))
                    i += 1
                else:
                    j = m.end()
                    if src[j - 1] == "=" and (src.startswith(">", j) or src.startswith("=", j)
                                              or src.startswith("~", j)):
                        j -= 1
                    out.append(Token("symbol", src[i + 1:j], line))
                    i = j
            else:
                out.append(Token("punct", ":", line))
                i += 1
        elif c == "/" and _value_expected(out, src, i, nl, 1):
            j, _, _ = _body(src, i + 1, "/", None, True)
            j = _REGEX_FLAGS.match(src, j).end()
            out.append(Token("regex", "", line))
            line += src.count("\n", i, j)
            i = j
        elif c == "%" and _value_expected(out, src, i, nl, 1) and (j := _percent(src, i, line, out, inner)) > i:
            line += src.count("\n", i, j)
            i = j
        elif c == "<" and src.startswith("<<", i) and _value_expected(out, src, i, nl, 2) \
                and (m := _HEREDOC.match(src, i)) is not None \
                and (term := _terminator(src, i, m, missing, found)) is not None:
            quote = m.group(2) or ""
            kind = "string" if quote == "'" else "template" if quote == "`" else "interp"
            out.append(Token("template", "", line))
            pending.append((len(out) - 1, kind, term))
            i = m.end()
        elif c == "?" and _value_expected(out, src, i, nl, 1) and i + 1 < n and src[i + 1] not in " \t\r\n" \
                and not (i + 2 < n and src[i + 1] != "\\" and (src[i + 2].isalnum() or src[i + 2] == "_")):
            j = min(n, i + (3 if src[i + 1] == "\\" else 2))
            out.append(Token("char", src[i + 1:j], line))
            i = j
        else:
            out.append(Token("punct", c, line))
            i += 1
        if i > start:
            nl = False


def _terminator(src: str, i: int, m: re.Match[str], missing: set[tuple[str, str]],
                found: dict[tuple[str, str], tuple[re.Pattern[str], int]]) -> re.Pattern[str] | None:
    """The terminator-line pattern of the heredoc opened at *i*, or None when
    no such line follows (then ``<<`` is an operator). *found* caches the
    first terminator seen per heredoc kind, so many openers of the same
    heredoc do not each search the rest of the file."""
    mode = m.group(1)
    ident = m.group(3) or m.group(4)
    key = (mode, ident)
    if key in missing:
        return None
    nl = src.find("\n", i)
    if nl < 0:
        return None
    hit = found.get(key)
    if hit is not None and hit[1] > nl:
        return hit[0]
    indent = r"[ \t]*" if mode else ""
    term = hit[0] if hit is not None else re.compile(rf"^{indent}{re.escape(ident)}[ \t]*\r?$", re.M)
    t = term.search(src, nl + 1)
    if t is None:
        missing.add(key)
        return None
    found[key] = (term, t.start())
    return term


def _heredoc_bodies(src: str, i: int, line: int, pending: list[tuple[int, str, re.Pattern[str]]],
                    out: list[Token], depth: int) -> tuple[int, int]:
    """Consume the bodies of the heredocs opened on the previous line, in order."""
    n = len(src)
    for index, kind, term in pending:
        m = term.search(src, i)
        stop = n if m is None else m.end()
        body = src[i:m.start()] if m is not None else src[i:]
        tok_line = out[index].line
        if kind == "interp":
            spans, templ = _interp_spans(body)
            if templ:
                out[index] = Token("template", "", tok_line)
                if depth < _MAX_DEPTH:
                    sub_line, prev = line, 0
                    for a, b in spans:
                        toks: list[Token] = []
                        sub_line += body.count("\n", prev, a)
                        prev = a
                        _lex(body[a:b], sub_line, toks, depth + 1)
                        if toks:
                            out.append(Token("punct", "(", sub_line))
                            out.extend(toks)
                            out.append(Token("punct", ")", toks[-1].line))
            else:
                out[index] = Token("string", _dq_decode(body), tok_line)
        elif kind == "string":
            out[index] = Token("string", body, tok_line)
        line += src.count("\n", i, stop)
        i = stop
        if i < n and src[i] == "\n":
            i += 1
            line += 1
    return i, line


def _percent(src: str, i: int, line: int, out: list[Token], inner) -> int:
    """Emit the percent literal at *i*; returns the index past it, or *i* if
    ``%`` is not a literal here."""
    n = len(src)
    j = i + 1
    if j + 1 < n and src[j] in _PERCENT_KINDS and not src[j + 1].isalnum() and src[j + 1] not in " \t\r\n_":
        kind = src[j]
        j += 1
    elif j < n and not src[j].isalnum() and src[j] not in " \t\r\n=_":
        kind = "Q"
    else:
        return i
    open_ = src[j]
    close = _BRACKETS.get(open_, open_)
    nested = open_ if open_ in _BRACKETS else None
    interp = kind in "QWIrx"
    end, spans, templ = _body(src, j + 1, close, nested, interp)
    text = _content(src, j + 1, end, close)
    if kind == "r":
        end = _REGEX_FLAGS.match(src, end).end()
        out.append(Token("regex", "", line))
    elif kind == "x" or (kind == "Q" and templ):
        out.append(Token("template", "", line))
        inner(j, spans, line)
    elif kind == "q":
        out.append(Token("string", _SQ_ESCAPE.sub(r"\1", text), line))
    elif kind == "Q":
        out.append(Token("string", _dq_decode(text), line))
    elif kind == "s":
        out.append(Token("symbol", text, line))
    else:
        elem_kind = "string" if kind in "wW" else "symbol"
        out.append(Token("punct", "[", line))
        first = True
        at, prev = line, 0
        for w in _WORDS.finditer(text):
            at += text.count("\n", prev, w.start())
            prev = w.start()
            if not first:
                out.append(Token("punct", ",", at))
            first = False
            word = w.group()
            if kind in "WI" and ("#{" in word or "#@" in word or "#$" in word):
                out.append(Token("template", "", at))
            else:
                out.append(Token(elem_kind, word, at))
        out.append(Token("punct", "]", at + text.count("\n", prev)))
    return end
