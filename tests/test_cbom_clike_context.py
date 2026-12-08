"""The shared non-security hashing heuristic over C-family tokens
(src/zagware_cbom/clike_context.py; docs/cbom/classification.md
§Non-security hashing). The detectors' own suites test the wiring per rule;
these test the decision itself, per language, on the token stream."""
from __future__ import annotations

import time

import pytest

from zagware_cbom import clike, lex_csharp, lex_php
from zagware_cbom.clike_context import Context, credential_name, sink_name


def _tokens(src: str, lang: str):
    if lang == "php":
        return lex_php.tokenize(src)
    if lang == "csharp":
        return lex_csharp.tokenize(src)
    return clike.tokenize(src, lang)


def _verdict(src: str, lang: str, call: str) -> bool:
    """non_security() for the first call named *call* in *src*."""
    toks = _tokens(src, lang)
    i = next(k for k, t in enumerate(toks) if t.value == call and toks[k + 1].value == "(")
    return Context(toks, lang).non_security(i)


@pytest.mark.parametrize("name,sink,credential", [
    ("cacheKey", True, False),
    ("ETag", True, False),
    ("etag_value", True, False),
    ("checksums", True, False),
    ("dedupeSet", True, False),
    ("passwordCache", False, True),   # a credential word wins
    ("sessionCacheKey", False, True),
    ("apiKey", False, True),          # api + key join
    ("cache_key", True, False),       # key alone is not a credential
    ("digest", False, False),
    ("x" * 100, False, False),        # over the name cap: neither
])
def test_name_words(name, sink, credential):
    assert sink_name(name) is sink
    assert credential_name(name) is credential


CASES = [
    # (language, source, call name, expected)
    ("js", "res.setHeader('ETag', crypto.createHash('md5').update(body).digest('hex'));", "createHash", True),
    ("js", "const cacheKey = crypto.createHash('sha1').update(q).digest('hex');", "createHash", True),
    ("js", "cache.set(crypto.createHash('md5').update(k).digest('hex'), v);", "createHash", True),
    ("js", "if (crypto.createHash('md5').update(a).digest('hex') === b) {}", "createHash", False),
    ("js", "const token = crypto.createHash('md5').update(a).digest('hex');", "createHash", False),
    ("js", "function cacheKey(password) { return crypto.createHash('md5').update(password).digest('hex'); }",
     "createHash", False),
    ("java", "class A { String etag(byte[] b) { return hex(MessageDigest.getInstance(\"MD5\").digest(b)); } }",
     "getInstance", True),
    ("kotlin", "fun cacheKey(b: ByteArray) = MessageDigest.getInstance(\"MD5\").digest(b).toHex()",
     "getInstance", True),  # an expression body is the named function's return
    ("kotlin", "fun authKey(b: ByteArray) = MessageDigest.getInstance(\"MD5\").digest(b).toHex()",
     "getInstance", False),
    ("csharp", "class A { string ETag(byte[] b) { return Convert.ToHexString(MD5.HashData(b)); } }",
     "HashData", True),
    ("csharp", "class A { void F() { var sig = MD5.HashData(b); Send(sig); } }", "HashData", False),
    ("php", "<?php wp_cache_set(md5($q), $v);", "md5", True),
    ("php", "<?php $h = md5($x); if ($h == $y) {}", "md5", False),
]


@pytest.mark.parametrize("lang,src,call,expected", CASES, ids=[f"{c[0]}-{n}" for n, c in enumerate(CASES)])
def test_verdict_per_language(lang, src, call, expected):
    assert _verdict(src, lang, call) is expected


def test_local_name_chain_is_followed_up_to_the_hop_limit():
    hops = "\n".join(f"$v{n + 1} = $v{n};" for n in range(7))
    near = f"<?php function f() {{ $v0 = md5($x);\n{hops}\nwp_cache_set($v7, 1); }}"
    assert _verdict(near, "php", "md5") is True
    hops = "\n".join(f"$v{n + 1} = $v{n};" for n in range(12))
    far = f"<?php function f() {{ $v0 = md5($x);\n{hops}\nwp_cache_set($v12, 1); }}"
    assert _verdict(far, "php", "md5") is False


def test_name_assigned_twice_is_not_followed():
    src = "<?php function f() { $k = md5($x); $k = $y; wp_cache_set($k, 1); }"
    assert _verdict(src, "php", "md5") is False


def test_credential_in_what_feeds_the_hasher_vetoes():
    src = "const h = crypto.createHash('md5'); h.update(userPassword); cache.set(h.digest('hex'), 1);"
    assert _verdict(src, "js", "createHash") is False


def test_unknown_language_is_rejected():
    with pytest.raises(ValueError):
        Context([], "python")


def test_out_of_range_and_non_call_indices_are_false():
    toks = _tokens("<?php md5;", "php")
    ctx = Context(toks, "php")
    assert ctx.non_security(-1) is False
    assert ctx.non_security(10_000) is False
    assert ctx.non_security(0) is False


def test_cost_is_linear_in_file_size():
    """A file of many digests must not cost quadratically: each query is
    bounded once the indexes are built."""
    def run(n: int) -> float:
        src = "<?php\n" + "".join(f"wp_cache_set(md5($a{k}), {k});\n" for k in range(n))
        toks = _tokens(src, "php")
        calls = [k for k, t in enumerate(toks) if t.value == "md5"]
        ctx = Context(toks, "php")
        start = time.perf_counter()
        assert all(ctx.non_security(k) for k in calls)
        return time.perf_counter() - start
    small, large = run(2_000), run(8_000)
    assert large < small * 12 + 0.5
