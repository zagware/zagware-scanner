"""Phase 4 Ruby CBOM detector (docs/specs/cbom.md §7 Phase 4): rules are data
(src/zagware_cbom/rules/ruby.json); every rule id has a positive case here
and the coverage guard below fails when a rule is added without one."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import textwrap
import time
from pathlib import Path

import pytest

import scanner
from zagware_cbom import ruby_detector as det
from zagware_cbom.lex_ruby import tokenize

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_FILE = REPO_ROOT / "src" / "zagware_cbom" / "rules" / "ruby.json"
RUBY_APP = Path(__file__).resolve().parent / "fixtures" / "cbom" / "ruby-app"


def _never(_path: str) -> bool:
    return False


def _write(root: Path, rel: str, source: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(source))
    return path


def _scan_src(tmp_path: Path, source: str, name: str = "m.rb") -> set[tuple[str, str, str, str]]:
    _write(tmp_path, name, source)
    return {(d["rule_id"], d["family"], d["parameter"], d["mode"]) for d in det.scan(str(tmp_path), _never)}


# (source, expected {(rule_id, family, parameter, mode)}); the source must
# produce exactly the expected set.
POSITIVE: list[tuple[str, set[tuple[str, str, str, str]]]] = [
    ("Digest::MD5.hexdigest(x)\n::Digest::SHA1.digest x\nDigest::SHA256.file(p).hexdigest\nDigest::RMD160.new\n"
     "Digest::SHA512.base64digest(x)\nDigest::SHA2.hexdigest(x)\n",
     {("ZCB-RB-0001", "MD5", "", ""), ("ZCB-RB-0001", "SHA-1", "", ""), ("ZCB-RB-0001", "SHA-2", "256", ""),
      ("ZCB-RB-0001", "RIPEMD-160", "", ""), ("ZCB-RB-0001", "SHA-2", "512", "")}),
    ("Digest::SHA2.new\nDigest::SHA2.new(384)\nDigest::SHA2.new(bits)\n",
     {("ZCB-RB-0002", "SHA-2", "256", ""), ("ZCB-RB-0002", "SHA-2", "384", ""), ("ZCB-RB-0002", "SHA-2", "", "")}),
    ("OpenSSL::Digest::SHA1.new\nOpenSSL::Digest::MD5.hexdigest(x)\nOpenSSL::Digest::SHA384.digest(x)\n",
     {("ZCB-RB-0003", "SHA-1", "", ""), ("ZCB-RB-0003", "MD5", "", ""), ("ZCB-RB-0003", "SHA-2", "384", "")}),
    ("OpenSSL::Digest.new('SHA1')\nOpenSSL::Digest.hexdigest('SHA3-512', d)\nOpenSSL::Digest.new(name)\n"
     "OpenSSL::Digest.new('attacker-text')\n",
     {("ZCB-RB-0004", "SHA-1", "", ""), ("ZCB-RB-0004", "SHA-3", "512", "")}),
    ("OpenSSL::HMAC.hexdigest('sha1', k, d)\nOpenSSL::HMAC.digest(OpenSSL::Digest::MD5.new, k, d)\n"
     "OpenSSL::HMAC.new(k, 'SHA512')\nOpenSSL::HMAC.new(k, digest)\n",
     {("ZCB-RB-0005", "HMAC", "SHA-1", ""), ("ZCB-RB-0005", "HMAC", "MD5", ""), ("ZCB-RB-0005", "HMAC", "SHA-512", ""),
      ("ZCB-RB-0005", "HMAC", "", "")}),
    ("OpenSSL::Cipher.new('des-ede3')\nOpenSSL::Cipher.new('aes-128-ecb')\nOpenSSL::Cipher.new('rc4')\n"
     "OpenSSL::Cipher.new('bf-cbc')\nOpenSSL::Cipher.new('chacha20-poly1305')\nOpenSSL::Cipher::Cipher.new('aes256')\n"
     "OpenSSL::Cipher.new('des-ede3-cbc')\nOpenSSL::Cipher.new('camellia-128-cbc')\nOpenSSL::Cipher.new(algo)\n",
     {("ZCB-RB-0006", "3DES", "", "ecb"), ("ZCB-RB-0006", "AES", "128", "ecb"), ("ZCB-RB-0006", "RC4", "", ""),
      ("ZCB-RB-0006", "Blowfish", "", "cbc"), ("ZCB-RB-0006", "ChaCha20-Poly1305", "256", ""),
      ("ZCB-RB-0006", "AES", "256", "cbc"), ("ZCB-RB-0006", "3DES", "", "cbc")}),
    ("OpenSSL::Cipher::AES.new(256, :GCM)\nOpenSSL::Cipher::AES128.new(:ECB)\nOpenSSL::Cipher::AES192.new\n"
     "OpenSSL::Cipher::AES.new('128-CTR')\nOpenSSL::Cipher::DES.new(:EDE3)\nOpenSSL::Cipher::DES.new\n"
     "OpenSSL::Cipher::BF.new(:ECB)\nOpenSSL::Cipher::RC4.new\nOpenSSL::Cipher::AES256.new(mode)\n"
     "OpenSSL::Cipher::CAST5.new(:CBC)\nOpenSSL::Cipher::RC2.new(:CBC)\n",
     {("ZCB-RB-0007", "AES", "256", "gcm"), ("ZCB-RB-0007", "AES", "128", "ecb"), ("ZCB-RB-0007", "AES", "192", "cbc"),
      ("ZCB-RB-0007", "AES", "128", "ctr"), ("ZCB-RB-0007", "3DES", "", "ecb"), ("ZCB-RB-0007", "DES", "", "cbc"),
      ("ZCB-RB-0007", "Blowfish", "", "ecb"), ("ZCB-RB-0007", "RC4", "", ""), ("ZCB-RB-0007", "AES", "256", ""),
      ("ZCB-RB-0007", "CAST5", "", "cbc"), ("ZCB-RB-0007", "RC2", "", "cbc")}),
    ("OpenSSL::PKey::RSA.new(1024)\nOpenSSL::PKey::RSA.generate(4096, 65537)\nOpenSSL::PKey::RSA.new(File.read(p))\n",
     {("ZCB-RB-0008", "RSA", "1024", ""), ("ZCB-RB-0008", "RSA", "4096", ""), ("ZCB-RB-0008", "RSA", "", "")}),
    ("OpenSSL::PKey::DSA.generate(1024)\n", {("ZCB-RB-0009", "DSA", "1024", "")}),
    ("OpenSSL::PKey::DH.new(1024)\nOpenSSL::PKey::DH.generate 2048\n",
     {("ZCB-RB-0010", "DH", "1024", ""), ("ZCB-RB-0010", "DH", "2048", "")}),
    ("OpenSSL::PKey::EC.generate('prime256v1')\nOpenSSL::PKey::EC.new('secp384r1')\n"
     "OpenSSL::PKey::EC::Group.new('secp256k1')\nOpenSSL::PKey::EC.new(pem)\n",
     {("ZCB-RB-0011", "ECDSA", "P-256", ""), ("ZCB-RB-0011", "ECDSA", "P-384", ""),
      ("ZCB-RB-0011", "ECDSA", "secp256k1", ""), ("ZCB-RB-0011", "ECDSA", "", "")}),
    ("OpenSSL::PKey.generate_key('ED25519')\nOpenSSL::PKey.generate_key('X25519')\n"
     "OpenSSL::PKey.generate_key('RSA', 'rsa_keygen_bits' => 1024)\n"
     "OpenSSL::PKey.generate_key('EC', ec_paramgen_curve: 'P-384')\n"
     "OpenSSL::PKey.generate_parameters('DSA', { 'dsa_paramgen_bits' => 2048 })\n"
     "OpenSSL::PKey.generate_parameters('DH', 'dh_paramgen_prime_len' => 1024, 'rsa_keygen_bits' => 512)\n"
     "OpenSSL::PKey.generate_key(params)\n",
     {("ZCB-RB-0012", "EdDSA", "Ed25519", ""), ("ZCB-RB-0012", "X25519", "", ""), ("ZCB-RB-0012", "RSA", "1024", ""),
      ("ZCB-RB-0012", "ECDSA", "P-384", ""), ("ZCB-RB-0012", "DSA", "2048", ""), ("ZCB-RB-0012", "DH", "1024", "")}),
    ("OpenSSL::PKCS5.pbkdf2_hmac(p, s, 1000, 32, 'md5')\nOpenSSL::PKCS5.pbkdf2_hmac(p, s, 1, 32, OpenSSL::Digest::SHA512.new)\n",
     {("ZCB-RB-0013", "PBKDF2", "MD5", ""), ("ZCB-RB-0013", "PBKDF2", "SHA-512", "")}),
    ("OpenSSL::PKCS5.pbkdf2_hmac_sha1(p, s, 1000, 32)\n", {("ZCB-RB-0014", "PBKDF2", "SHA-1", "")}),
    ("OpenSSL::KDF.pbkdf2_hmac(p, salt: s, iterations: 1, length: 32, hash: 'SHA1')\n",
     {("ZCB-RB-0015", "PBKDF2", "SHA-1", "")}),
    ("OpenSSL::KDF.hkdf(ikm, salt: s, info: i, length: 32, hash: 'SHA256')\n", {("ZCB-RB-0016", "HKDF", "SHA-256", "")}),
    ("OpenSSL::KDF.scrypt(p, salt: s, N: 16384, r: 8, p: 1, length: 32)\n", {("ZCB-RB-0017", "scrypt", "", "")}),
    ("SecureRandom.hex(16)\nSecureRandom.uuid\nOpenSSL::Random.random_bytes(16)\nRbNaCl::Random.random_bytes(32)\n",
     {("ZCB-RB-0018", "CSPRNG", "", "")}),
    ("BCrypt::Password.create(secret, cost: 12)\nBCrypt::Engine.generate_salt\n", {("ZCB-RB-0019", "bcrypt", "", "")}),
    ("class User < ApplicationRecord\n  has_secure_password\nend\n", {("ZCB-RB-0020", "bcrypt", "", "")}),
    ("RbNaCl::SecretBox.new(key)\nRbNaCl::SimpleBox.from_secret_key(key)\n",
     {("ZCB-RB-0021", "XSalsa20-Poly1305", "256", "")}),
    ("RbNaCl::PrivateKey.generate\nRbNaCl::Box.new(pk, sk)\nX25519::Scalar.generate\n",
     {("ZCB-RB-0022", "X25519", "", "")}),
    ("RbNaCl::SigningKey.generate\nEd25519::SigningKey.generate\n", {("ZCB-RB-0023", "EdDSA", "Ed25519", "")}),
    ("RbNaCl::AEAD::XChaCha20Poly1305IETF.new(key)\n", {("ZCB-RB-0024", "ChaCha20-Poly1305", "256", "")}),
    ("RbNaCl::PasswordHash.scrypt(p, s, ops, mem)\nSCrypt::Password.create(p)\n", {("ZCB-RB-0025", "scrypt", "", "")}),
    ("RbNaCl::PasswordHash.argon2id(p, s, 2, 2**16, 32)\nArgon2::Password.create(p)\n",
     {("ZCB-RB-0026", "Argon2", "", "")}),
    ("RbNaCl::Hash.sha256(m)\nRbNaCl::Hash.blake2b(m, digest_size: 32)\n",
     {("ZCB-RB-0027", "SHA-2", "256", ""), ("ZCB-RB-0027", "BLAKE2", "", "")}),
    ("RbNaCl::HMAC::SHA512256.auth(k, m)\n", {("ZCB-RB-0028", "HMAC", "SHA-512/256", "")}),
    ("JWT.encode(payload, key, 'RS256')\nJWT.encode(payload, key)\nJWT.encode(payload, nil, 'none')\n"
     "JWT.encode(payload, key, alg)\n",
     {("ZCB-RB-0029", "RSA", "", ""), ("ZCB-RB-0029", "HMAC", "SHA-256", ""), ("ZCB-RB-0029", "JWT-none", "", "")}),
    ("JWT.decode(t, k, true, algorithm: 'none')\nJWT.decode(t, k, true, { 'algorithms' => ['HS512', 'ES256'] })\n"
     "JWT.decode(t, k, true)\nJWT.decode(t, k, true, opts)\n",
     {("ZCB-RB-0030", "JWT-none", "", ""), ("ZCB-RB-0030", "HMAC", "SHA-512", ""), ("ZCB-RB-0030", "ECDSA", "P-256", "")}),
    ("require 'openssl'\nctx = OpenSSL::SSL::SSLContext.new\nctx.ssl_version = :SSLv3\nctx.min_version = 'TLSv1_1'\n"
     "ctx&.max_version = OpenSSL::SSL::TLS1_3_VERSION\nctx.ssl_version = :SSLv23\nctx.min_version = v\n",
     {("ZCB-RB-0031", "SSL", "3", ""), ("ZCB-RB-0031", "TLS", "1.1", ""), ("ZCB-RB-0031", "TLS", "1.3", "")}),
    ("Net::HTTP.start(host, 443, use_ssl: true, ssl_version: :TLSv1)\nctx.set_params(:min_version => :TLS1_2)\n",
     {("ZCB-RB-0032", "TLS", "1.0", ""), ("ZCB-RB-0032", "TLS", "1.2", "")}),
    ("OpenSSL::SSL::SSLContext.new(:TLSv1_1)\nOpenSSL::SSL::SSLContext.new\n", {("ZCB-RB-0033", "TLS", "1.1", "")}),
    ("ActiveSupport::MessageEncryptor.new(key, cipher: 'aes-128-ecb')\nActiveSupport::MessageEncryptor.new(key)\n"
     "ActiveSupport::MessageEncryptor.new(key, cipher: name)\n",
     {("ZCB-RB-0034", "AES", "128", "ecb"), ("ZCB-RB-0034", "AES", "256", "")}),
    ("ActiveSupport::MessageVerifier.new(secret)\nActiveSupport::MessageVerifier.new(secret, digest: 'SHA256')\n",
     {("ZCB-RB-0035", "HMAC", "SHA-1", ""), ("ZCB-RB-0035", "HMAC", "SHA-256", "")}),
    ("ActiveSupport::KeyGenerator.new(secret, iterations: 1000)\n"
     "ActiveSupport::KeyGenerator.new(secret, hash_digest_class: OpenSSL::Digest::SHA1)\n",
     {("ZCB-RB-0036", "PBKDF2", "", ""), ("ZCB-RB-0036", "PBKDF2", "SHA-1", "")}),
    ("Rails.application.config.active_support.hash_digest_class = OpenSSL::Digest::SHA1\n"
     "ActiveSupport::Digest.hash_digest_class = ::Digest::MD5\n",
     {("ZCB-RB-0037", "SHA-1", "", ""), ("ZCB-RB-0037", "MD5", "", "")}),
    ("config.active_support.key_generator_hash_digest_class = OpenSSL::Digest::SHA1\n"
     "config.active_record.encryption.hash_digest_class = OpenSSL::Digest::SHA256\n",
     {("ZCB-RB-0038", "PBKDF2", "SHA-1", ""), ("ZCB-RB-0038", "PBKDF2", "SHA-256", "")}),
    ("totp = ROTP::TOTP.new(secret, issuer: 'Lobsters')\nROTP::HOTP.new(secret, digest: 'sha256')\n",
     {("ZCB-RB-0039", "HMAC", "SHA-1", ""), ("ZCB-RB-0039", "HMAC", "SHA-256", "")}),
    ("register_algorithm(new('HS384', OpenSSL::Digest::SHA384))\nuse(::Digest::MD5)\n"
     "configure(digest: OpenSSL::Digest::SHA1)\n",
     {("ZCB-RB-0040", "HMAC", "SHA-384", ""), ("ZCB-RB-0040", "MD5", "", ""), ("ZCB-RB-0040", "SHA-1", "", "")}),
    ("key.sign_pss('SHA256', data, salt_length: :digest, mgf1_hash: 'SHA256')\n"
     "key.verify_pss(alg, sig, data, salt_length: :auto, mgf1_hash: alg)\n",
     {("ZCB-RB-0041", "RSA", "", "pss")}),
    ("raise 'x' unless signing_key.is_a?(::OpenSSL::PKey::RSA)\nsigning_key.sign(OpenSSL::Digest.new(alg), data)\n"
     "signing_key.sign('SHA256', data, rsa_padding_mode: 'pss')\n"
     "k = OpenSSL::PKey::EC.generate('prime256v1')\nk.verify('SHA256', sig, data)\n",
     {("ZCB-RB-0042", "RSA", "", "pkcs1v15"), ("ZCB-RB-0042", "RSA", "", ""), ("ZCB-RB-0011", "ECDSA", "P-256", ""),
      ("ZCB-RB-0042", "ECDSA", "", "")}),
]


@pytest.mark.parametrize("source,expected", POSITIVE, ids=[sorted(e)[0][0] for _, e in POSITIVE])
def test_rule_positive(tmp_path, source, expected):
    assert _scan_src(tmp_path, source) == expected


def test_every_rule_has_a_positive_case():
    rule_ids = {r["id"] for r in json.loads(RULES_FILE.read_text())["rules"]}
    covered = {rid for _, expected in POSITIVE for rid, *_ in expected}
    assert rule_ids - covered == set()
    assert covered <= rule_ids


def test_rules_file_ids_are_unique_stable_and_noted():
    rules = json.loads(RULES_FILE.read_text())["rules"]
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids))
    assert ids == sorted(ids)
    assert all(r["note"].strip() for r in rules)
    assert det.RULES_VERSION == hashlib.sha256(RULES_FILE.read_bytes()).hexdigest()[:12]


@pytest.mark.parametrize("source,family,parameter,mode,classical,severity", [
    ("Digest::MD5.hexdigest(x)\n", "MD5", "", "", "broken", "HIGH"),
    ("OpenSSL::Cipher.new('des-ede3')\n", "3DES", "", "ecb", "broken", "HIGH"),
    ("OpenSSL::PKey::RSA.new(1024)\n", "RSA", "1024", "", "broken", "HIGH"),
    ("require 'openssl'\nctx.min_version = OpenSSL::SSL::TLS1_VERSION\n", "TLS", "1.0", "", "broken", "HIGH"),
    ("JWT.decode(t, k, true, algorithm: 'none')\n", "JWT-none", "", "", "broken", "HIGH"),
    ("OpenSSL::HMAC.hexdigest('sha1', k, d)\n", "HMAC", "SHA-1", "", "deprecated", "MEDIUM"),
])
def test_spec_acceptance_classification(source, family, parameter, mode, classical, severity):
    found = det.detect_source(source, "app/x.rb")
    assert [(d["family"], d["parameter"], d["mode"]) for d in found] == [(family, parameter, mode)]
    finding = scanner._cbom_from_detection(found[0])
    assert finding is not None
    assert (finding["classical_status"], finding["severity"]) == (classical, severity)
    assert finding["detector"] == "zagware:ruby"


def test_spec_acceptance_aes_256_gcm_is_inventory():
    found = det.detect_source("cipher = OpenSSL::Cipher::AES.new(256, :GCM)\n", "app/x.rb")
    assert [(d["rule_id"], d["family"], d["parameter"], d["mode"], d["primitive"], d["evidence"]) for d in found] == [
        ("ZCB-RB-0007", "AES", "256", "gcm", "ae", "OpenSSL::Cipher::AES.new")]
    finding = scanner._cbom_from_detection(found[0])
    assert (finding["classical_status"], finding["quantum_status"], finding["severity"]) == (
        "acceptable", "resistant", None)


def _emittable() -> set[tuple[str, str]]:
    """Every (family, parameter) a rule can produce from its base, self table,
    argument/value tables, inline defaults and fallbacks (integer sizes aside)."""
    doc = json.loads(RULES_FILE.read_text())
    out: set[tuple[str, str]] = set()
    for spec in doc["rules"]:
        base = {f: spec.get(f, "") for f in ("family", "parameter")}
        if base["family"]:
            out.add((base["family"], base["parameter"]))
        for c in spec.get("classes", {}).values():
            out.add((c["fallback"]["family"], c["fallback"]["parameter"]))
        sources = [spec[k] for k in ("self", "value") if k in spec] + spec.get("args", [])
        for src in sources:
            fields = src["fields"]
            fields = {f: f for f in fields} if isinstance(fields, list) else fields
            entries = list(doc["tables"][src["table"]]["entries"].values()) if src.get("table") else []
            if isinstance(src.get("default"), dict):
                entries.append(src["default"])
            for entry in entries:
                d = dict(base)
                for target, source in fields.items():
                    if target in d and source in entry:
                        d[target] = entry[source]
                for family in [d["family"]] + sorted(src.get("when_family", [])):
                    if family:
                        out.add((family, d["parameter"]))
    return out


def test_every_emitted_family_parameter_is_classified():
    """No (family, parameter) a rule can emit falls through to 'unknown'
    classification by accident (unknown parameters are fine: '?' rows)."""
    found = [{"family": d["family"], "parameter": d["parameter"]} for d in det.scan(str(RUBY_APP), _never)]
    for _, expected in POSITIVE:
        found.extend({"family": f, "parameter": p} for _, f, p, _ in expected)
    found.extend({"family": f, "parameter": p} for f, p in _emittable() if not (f in ("TLS", "DTLS") and p == ""))
    for d in found:
        classical, _ = scanner._classify(d["family"], d["parameter"])
        assert classical != "unknown", (d["family"], d["parameter"])


NEGATIVE = {
    "comments": "# Digest::MD5.hexdigest(x)\n=begin\nOpenSSL::Cipher.new('des')\n=end\nx = 1 # OpenSSL::PKey::RSA.new(512)\n",
    "strings": "s = 'Digest::MD5.hexdigest(x)'\nt = \"OpenSSL::Cipher.new('des')\"\nu = %q(Digest::SHA1.new)\n"
               "v = %w[Digest::MD5 SecureRandom.hex]\n",
    "heredoc text": "puts <<~EOS\n  Digest::MD5.hexdigest(x)\n  EOS\nputs <<-'RAW'\n  OpenSSL::Cipher.new('rc4')\n  RAW\n",
    "regex literal": "r = /Digest::MD5.hexdigest\\(x\\)/\nq = %r{OpenSSL::Cipher.new('des')}\n",
    "interpolated algorithm name": "OpenSSL::Cipher.new(\"aes-#{bits}-cbc\")\nOpenSSL::Digest.new(\"sha#{n}\")\n"
                                   "JWT.decode(t, k, true, algorithm: \"#{alg}\")\n",
    "user classes": "MyDigest::MD5.hexdigest(x)\nFoo::Digest::MD5.hexdigest(x)\nApp::OpenSSL::Cipher.new('des')\n"
                    "obj.Digest::MD5\nmd5.hexdigest(x)\nfoo.has_secure_password\ndef has_secure_password; end\n",
    "method merely sharing a rule prefix": "Digest::MD5.hexdigests(x)\nOpenSSL::Cipher.newish('des')\n"
                                            "OpenSSL::Cipher.ciphers\n",
    "TLS-looking assignment outside a TLS file": "conf.ssl_version = :TLSv1\nopts = { min_version: :TLS1 }\n",
    "not a TLS version": "require 'openssl'\nctx.min_version = '1.2.3'\ngem.min_version = :x\nctx.ssl_version = :SSLv23\n",
    "local variable, not an attribute": "require 'openssl'\nssl_version = :TLSv1\n",
    "splat hides the argument": "OpenSSL::Cipher.new(*args)\nOpenSSL::Digest.new(*a)\nJWT.decode(t, k, true, **opts)\n",
    "rebound name is not a constant": "alg = 'des'\nalg = params[:alg]\nOpenSSL::Cipher.new(alg)\n",
    "after __END__": "x = 1\n__END__\nDigest::MD5.hexdigest(x)\n",
    "digest class in a type check or not passed whole": (
        "x.is_a?(OpenSSL::Digest::SHA256)\nfoo(OpenSSL::Digest::SHA1.name)\nh = OpenSSL::Digest::SHA1\n"),
    "signature methods without proof": (
        "k.sign(OpenSSL::Digest.new(alg), d)\nkey.sign_pss(alg, data)\njwa.sign(data: x, signing_key: k)\n"
        "key.is_a?(OpenSSL::PKey::RSA)\nkey.sign(payload)\nkey.sign(nil, data)\n"),
}


@pytest.mark.parametrize("source", NEGATIVE.values(), ids=NEGATIVE.keys())
def test_negative(tmp_path, source):
    assert _scan_src(tmp_path, source) == set()


MD5 = {("ZCB-RB-0001", "MD5", "", "")}
FORMS = {
    "no parentheses": ("Digest::MD5.hexdigest x if y\n", MD5),
    "leading scope operator": ("::Digest::MD5.hexdigest(x)\n", MD5),
    "inside string interpolation": ("url = \"https://g/#{Digest::MD5.hexdigest(e)}?s=80\"\n", MD5),
    "inside an interpolating heredoc": ("body = <<~EOS\n  #{Digest::MD5.hexdigest(e)}\nEOS\n", MD5),
    "safe navigation": ("Digest::MD5&.hexdigest(x)\n", MD5),
    "constant alias": ("H = Digest::MD5\nH.hexdigest(x)\nC = OpenSSL::Cipher\nC::AES128.new(:ECB)\n",
                       MD5 | {("ZCB-RB-0007", "AES", "128", "ecb")}),
    "include OpenSSL": ("include OpenSSL\nCipher.new('rc4')\nPKey::RSA.generate(512)\n",
                        {("ZCB-RB-0006", "RC4", "", ""), ("ZCB-RB-0008", "RSA", "512", "")}),
    "constant bound once, frozen": ("ALG = 'aes-256-ecb'.freeze\nOpenSSL::Cipher.new(ALG)\n",
                                    {("ZCB-RB-0006", "AES", "256", "ecb")}),
    "local bound once": ("bits = 2048\nOpenSSL::PKey::RSA.new(bits)\n", {("ZCB-RB-0008", "RSA", "2048", "")}),
    "symbol and percent literals": ("OpenSSL::Cipher.new(:'des-ede3-cbc')\nOpenSSL::HMAC.new(k, %q(sha1))\n",
                                    {("ZCB-RB-0006", "3DES", "", "cbc"), ("ZCB-RB-0005", "HMAC", "SHA-1", "")}),
    "multi-line arguments": ("JWT.decode(\n  token,\n  key,\n  true,\n  algorithms: %w[\n    none\n  ]\n)\n",
                             {("ZCB-RB-0030", "JWT-none", "", "")}),
    "string label and arrow keys": ("JWT.decode(t, k, true, \"algorithm\": 'none')\n"
                                    "JWT.decode(t, k, true, :algorithms => [:HS384])\n",
                                    {("ZCB-RB-0030", "JWT-none", "", ""), ("ZCB-RB-0030", "HMAC", "SHA-384", "")}),
    "digest object passed by value is not reported twice": (
        "OpenSSL::HMAC.digest(OpenSSL::Digest::SHA1.new, k, d)\nOpenSSL::Digest::SHA1.new\n",
        {("ZCB-RB-0005", "HMAC", "SHA-1", ""), ("ZCB-RB-0003", "SHA-1", "", "")}),
    "block after the call": ("Digest::SHA1.new.tap { |d| d << x }\nSecureRandom.hex do end\n",
                             {("ZCB-RB-0001", "SHA-1", "", ""), ("ZCB-RB-0018", "CSPRNG", "", "")}),
    "ssl_version ||=": ("require 'net/http'\nhttp.ssl_version ||= 'TLSv1'\n", {("ZCB-RB-0031", "TLS", "1.0", "")}),
    "receiver proven to be two key types": (
        "k = OpenSSL::PKey::RSA.new(p)\nk = OpenSSL::PKey::EC.new(p)\nk.sign(OpenSSL::Digest.new(a), d)\n",
        {("ZCB-RB-0008", "RSA", "", ""), ("ZCB-RB-0011", "ECDSA", "", "")}),
    "operator method definition is not a regex": (
        "def self./(username)\n  find_by! username:\nend\nROTP::TOTP.new(s)\n", {("ZCB-RB-0039", "HMAC", "SHA-1", "")}),
    "TOTP secret": ("u.totp_secret = ROTP::Base32.random\n", {("ZCB-RB-0018", "CSPRNG", "", "")}),
}


@pytest.mark.parametrize("source,expected", FORMS.values(), ids=FORMS.keys())
def test_source_forms(tmp_path, source, expected):
    assert _scan_src(tmp_path, source) == expected


@pytest.mark.parametrize("arg,parameter", [
    ("1024", "1024"), ("0x400", "1024"), ("2_048", "2048"), ("n", ""), ("'2048'", ""), ("99999999", ""), ("-1", ""),
    ("1024 * 2", ""), ("\"#{n}\"", ""), ("(4096)", "4096"),
])
def test_key_size_literal_vs_non_literal(tmp_path, arg, parameter):
    assert _scan_src(tmp_path, f"OpenSSL::PKey::RSA.new({arg})\n") == {("ZCB-RB-0008", "RSA", parameter, "")}


def test_lexer_token_kinds():
    src = ("x = :TLSv1\ny = :\"a b\"\nz = %i[c d]\nh = { k: 1, 'm' => 2 }\nA::B\nr = a / b\ns = x.split /,/\n"
           "t = \"#{q}\"\nc = ?a\n")
    toks = [(t.kind, t.value) for t in tokenize(src)]
    assert ("symbol", "TLSv1") in toks and ("symbol", "a b") in toks
    assert toks[toks.index(("ident", "z")) + 2:toks.index(("ident", "z")) + 7] == [
        ("punct", "["), ("symbol", "c"), ("punct", ","), ("symbol", "d"), ("punct", "]")]
    assert toks[toks.index(("ident", "k")) + 1] == ("punct", ":")
    assert toks[toks.index(("ident", "A")):toks.index(("ident", "A")) + 4] == [
        ("ident", "A"), ("punct", ":"), ("punct", ":"), ("ident", "B")]
    assert ("regex", "") in toks and toks.count(("punct", "/")) == 1
    assert ("template", "") in toks and ("char", "a") in toks


def test_output_carries_no_source_text(tmp_path):
    _write(tmp_path, "m.rb", (
        "OpenSSL::Cipher.new('aes-256-gcm').tap { |c| c.key = 'TOPSECRETKEYBYTES0123456789abcdef' }\n"
        "JWT.decode(t, 'TOPSECRETHMACKEY', true, algorithms: ['TOPSECRETALG', 'HS512'])\n"
        "OpenSSL::Digest.new('TOPSECRETDIGEST')\n"))
    found = det.scan(str(tmp_path), _never)
    assert {(d["family"], d["parameter"]) for d in found} == {("AES", "256"), ("HMAC", "SHA-512")}
    assert "TOPSECRET" not in json.dumps(found)


def test_fixture_ruby_app_full_set():
    stats: dict = {}
    found = det.scan(str(RUBY_APP), _never, stats)
    assert all(d["detector"] == "zagware:ruby" and set(d) == {
        "asset_type", "primitive", "family", "parameter", "mode", "oid", "file_path", "line", "rule_id",
        "evidence", "detector"} for d in found)
    assert [(d["file_path"], d["line"], d["rule_id"], d["asset_type"], d["primitive"], d["family"], d["parameter"],
             d["mode"]) for d in found] == [
        ("app/models/user.rb", 2, "ZCB-RB-0020", "algorithm", "kdf", "bcrypt", "", ""),
        ("app/models/user.rb", 4, "ZCB-RB-0018", "algorithm", "drbg", "CSPRNG", "", ""),
        ("app/services/legacy_crypto.rb", 11, "ZCB-RB-0001", "algorithm", "hash", "MD5", "", ""),
        ("app/services/legacy_crypto.rb", 15, "ZCB-RB-0006", "algorithm", "block-cipher", "3DES", "", "ecb"),
        ("app/services/legacy_crypto.rb", 22, "ZCB-RB-0007", "algorithm", "ae", "AES", "256", "gcm"),
        ("app/services/legacy_crypto.rb", 32, "ZCB-RB-0008", "algorithm", "pke", "RSA", "1024", ""),
        ("app/services/legacy_crypto.rb", 36, "ZCB-RB-0005", "algorithm", "mac", "HMAC", "SHA-1", ""),
        ("app/services/tls_client.rb", 7, "ZCB-RB-0031", "protocol", "other", "TLS", "1.0", ""),
        ("app/services/tls_client.rb", 8, "ZCB-RB-0031", "protocol", "other", "TLS", "1.2", ""),
        ("app/services/tls_client.rb", 10, "ZCB-RB-0031", "protocol", "other", "TLS", "1.3", ""),
        ("app/services/tls_client.rb", 15, "ZCB-RB-0029", "algorithm", "mac", "HMAC", "SHA-256", ""),
        ("app/services/tls_client.rb", 19, "ZCB-RB-0030", "algorithm", "other", "JWT-none", "", ""),
        ("app/services/tls_client.rb", 19, "ZCB-RB-0030", "algorithm", "signature", "RSA", "", ""),
        ("config/initializers/security.rb", 1, "ZCB-RB-0037", "algorithm", "hash", "SHA-1", "", ""),
        ("config/initializers/security.rb", 2, "ZCB-RB-0038", "algorithm", "kdf", "PBKDF2", "SHA-256", ""),
        ("lib/tasks/keys.rake", 3, "ZCB-RB-0011", "algorithm", "signature", "ECDSA", "P-256", ""),
        ("lib/tasks/keys.rake", 4, "ZCB-RB-0012", "algorithm", "signature", "EdDSA", "Ed25519", ""),
        ("lib/tasks/keys.rake", 5, "ZCB-RB-0013", "algorithm", "kdf", "PBKDF2", "SHA-256", ""),
    ]
    assert {d["evidence"] for d in found if (d["file_path"], d["line"]) in (
        ("app/services/legacy_crypto.rb", 36), ("app/services/tls_client.rb", 7),
        ("config/initializers/security.rb", 1))} == {
        "OpenSSL::HMAC.hexdigest", "ssl_version=", "active_support.hash_digest_class="}
    # Gemfile names no crypto API and is never tokenized.
    assert stats == {"files_seen": 6, "files_parsed": 5, "files_skipped": 0, "files_prefiltered": 1}


def test_file_selection(tmp_path):
    md5 = "Digest::MD5.hexdigest(x)\n"
    for name in ("a.rb", "b.rake", "c.gemspec", "Rakefile", "Gemfile", "d.py", "e.erb", "f.rb.txt", "rakefile"):
        _write(tmp_path, name, md5)
    found = det.scan(str(tmp_path), _never)
    assert [d["file_path"] for d in found] == ["Gemfile", "Rakefile", "a.rb", "b.rake", "c.gemspec"]


def test_prefilter_skips_files_without_crypto(tmp_path):
    _write(tmp_path, "a.rb", "require 'json'\nx.hexdigest('md5')\nMyDigest::MD5.new\n")
    _write(tmp_path, "b.rb", "Digest::SHA1.hexdigest(x)\n")
    stats: dict = {}
    found = det.scan(str(tmp_path), _never, stats)
    assert [(d["file_path"], d["family"]) for d in found] == [("b.rb", "SHA-1")]
    assert stats == {"files_seen": 2, "files_parsed": 1, "files_skipped": 0, "files_prefiltered": 1}


@pytest.mark.parametrize("source", [
    "Digest::MD5.hexdigest('md5",
    "Digest::MD5.hexdigest(",
    "Digest::MD5.hexdigest(]",
    "OpenSSL::Cipher.new(\"aes-#{x(\"#{y}\"",
    "x = <<~EOS\n#{Digest::MD5.hexdigest(x)}\n",
    "=begin\nDigest::MD5.hexdigest(x)\n",
    "%w[ %Q{ %r( :\" ?\\",
    "}}}])) Digest::MD5.hexdigest(x) ((([[{{",
    "A = B\nB = A\nA::C.new\ninclude\ninclude A\n",
    "JWT.decode(t, k, true, algorithm:)\nJWT.decode(t, k, true, :algorithm =>)\nctx.ssl_version =\n",
    "\x00\ufffd\"#{" * 50 + "Digest::MD5.hexdigest(x)",
    "def f(a = 1, *b, **c, &d) = Digest::MD5.hexdigest(a)\n",
])
def test_malformed_input_never_raises(source):
    found = det.detect_source(source, "m.rb")
    assert all(d["family"] == "MD5" for d in found)


def test_deep_nesting_is_linear():
    depth = 20000
    source = "Digest::MD5.hexdigest(" * depth + "x" + ")" * depth + "\n" + "[" * depth + "]" * depth + "\n" \
        + "\"#{" * depth + "\n"
    found = det.detect_source(source, "m.rb")
    assert {(d["family"], d["line"]) for d in found} == {("MD5", 1)}


@pytest.mark.parametrize("source,line", [
    # Each of these recounted newlines from the literal's start per element (> 60 s before).
    ("# Digest::MD5\nx = %w[" + "a\n " * 250_000 + "]\nDigest::MD5.hexdigest(x)\n", 250_003),
    ('x = "' + "#{a}\n" * 150_000 + '"\nDigest::MD5.hexdigest(x)\n', 150_002),
    ("x = <<~E\n" + "#{a}\n" * 150_000 + "E\nDigest::MD5.hexdigest(x)\n", 150_003),
    # Many openers of one heredoc each searched the rest of the file for its
    # terminator (the unterminated ones then run to the end of the file).
    ("Digest::MD5.hexdigest(x)\na " + "<<A " * 30_000 + "\n" + "x\n" * 30_000 + "A\n", 1),
], ids=["word-list", "interpolations", "heredoc-interpolations", "heredoc-openers"])
def test_long_literals_are_linear(source, line):
    start = time.monotonic()
    found = det.detect_source(source, "m.rb")
    assert time.monotonic() - start < 5
    assert [d["line"] for d in found] == [line]


def test_line_numbers_inside_multiline_literals():
    src = ('x = %w[a\n b\n\n c]\ny = "#{p}\n#{q}"\nz = <<~E\n  #{r}\n\n  #{s}\nE\nt\n')
    lines = {t.value: t.line for t in tokenize(src) if t.kind in ("ident", "string")}
    assert {k: lines[k] for k in "abcpqrst"} == {
        "a": 1, "b": 2, "c": 4, "p": 5, "q": 6, "r": 8, "s": 10, "t": 12}


def test_scan_survives_garbage_files(tmp_path):
    (tmp_path / "bad.rb").write_bytes(b"require 'digest'\n\xff\xfe\x00" + b"%w[\"#{<<A " * 3000
                                      + b"Digest::MD5.hexdigest(")
    stats: dict = {}
    det.scan(str(tmp_path), _never, stats)
    assert stats["files_parsed"] == 1


def test_excluded_paths_and_git_are_pruned(tmp_path):
    md5 = "Digest::MD5.hexdigest(x)\n"
    for rel in ("app/a.rb", "app/skip.rb", "vendor/bundle/x.rb", ".git/hooks/h.rb", "docs/notes.txt"):
        _write(tmp_path, rel, md5)
    asked: list[str] = []

    def is_excluded(rel: str) -> bool:
        asked.append(rel)
        return rel == "vendor" or rel == "app/skip.rb"

    found = det.scan(str(tmp_path), is_excluded)
    assert [d["file_path"] for d in found] == ["app/a.rb"]
    assert "vendor" in asked and "app/skip.rb" in asked
    assert not any(a.startswith((".git", "vendor/")) for a in asked)


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks unsupported")
def test_symlinks_escaping_root_are_not_read(tmp_path, monkeypatch):
    outside = tmp_path / "outside"
    _write(outside, "secret.rb", "Digest::MD5.hexdigest(x)\n")
    repo = tmp_path / "repo"
    _write(repo, "ok.rb", "Digest::SHA1.hexdigest(x)\n")
    os.symlink(outside / "secret.rb", repo / "link.rb")
    os.symlink(outside, repo / "linkdir")
    read: list[str] = []
    import zagware_cbom.common as common
    real_read = common.read_regular
    monkeypatch.setattr(common, "read_regular", lambda p: read.append(p) or real_read(p))
    found = det.scan(str(repo), _never)
    assert [(d["file_path"], d["family"]) for d in found] == [("ok.rb", "SHA-1")]
    assert read == [str(repo / "ok.rb")]


def test_oversized_files_are_skipped(tmp_path):
    _write(tmp_path, "big.rb", "Digest::MD5.hexdigest(x)\n" + "#" * det.MAX_FILE_BYTES)
    stats: dict = {}
    assert det.scan(str(tmp_path), _never, stats) == []
    assert stats["files_skipped"] == 1


def test_output_is_deterministic_and_sorted(tmp_path):
    for name in ("b.rb", "a.rake", "c/z.rb"):
        _write(tmp_path, name, "JWT.decode(t, k, true, algorithms: ['none', 'HS256'])\nDigest::MD5.hexdigest(x)\n")
    first = det.scan(str(tmp_path), _never)
    assert first == det.scan(str(tmp_path), _never)
    keys = [(d["file_path"], d["line"], d["rule_id"]) for d in first]
    assert keys == sorted(keys)
    assert [d["file_path"] for d in first[::3]] == ["a.rake", "b.rb", "c/z.rb"]


def _load_rules_from(tmp_path: Path, monkeypatch, doc: dict) -> None:
    path = tmp_path / "ruby.json"
    path.write_text(json.dumps(doc))
    monkeypatch.setattr(det, "_RULES_PATH", path)
    det._Rules()


@pytest.mark.parametrize("mutate,message", [
    (lambda d: d["rules"].append(copy.deepcopy(d["rules"][1])), "duplicate rule id"),
    (lambda d: d["rules"][1].update(family="Rot13"), "family not in vocabulary"),
    (lambda d: d["rules"][1].update(id="ZCB-RB-1"), "ZCB-RB-NNNN"),
    (lambda d: d["rules"][1].update(symbols=["Digest::SHA2.new", "Digest::SHA2.new"]), "duplicate symbol"),
    (lambda d: d["rules"][2].update(symbols=["Digest::SHA2.new"]), "already matched"),
    (lambda d: d["rules"][1].update(symbols=["Digestt::SHA2.new"]), "no root"),
    (lambda d: d["rules"][1]["args"][0].update(table="nope"), "unknown table"),
    (lambda d: d["rules"][1]["args"][0].update(default="sha1024"), "does not resolve"),
    (lambda d: d["rules"][11]["args"][1].update(when_family=["Rot13"]), "when_family"),
    (lambda d: d["rules"][0]["self"].update(table="jwt_alg"), "missing from its self table"),
    (lambda d: d["rules"][3].pop("args"), "no family"),
    (lambda d: d["rules"][30].update(gate="nope"), "unknown gate"),
    (lambda d: d["rules"][30].update(symbols=["X.y"]), "do not apply"),
    (lambda d: d["tables"]["hash"]["strings"].update({"SHA-1": "sha1"}), "not normalised"),
    (lambda d: d["tables"]["hash"]["entries"]["md5"].update(primitive="hashish"), "primitive not recognised"),
    (lambda d: d["tables"]["openssl_cipher"]["patterns"][0].update(regex="aes(128)"), "groups"),
    (lambda d: d["rules"][6]["classes"]["OpenSSL::Cipher::AES.new"]["fallback"].pop("family"), "needs a family"),
    (lambda d: d["rules"][39]["refs"].append("Digest::Bogus"), "missing from its self table"),
    (lambda d: d["rules"][40].pop("class"), "needs props and a class"),
    (lambda d: d["rules"][41]["receiver"].update(table="jwt_alg"), "table of classes"),
])
def test_rules_file_validation(tmp_path, monkeypatch, mutate, message):
    doc = json.loads(RULES_FILE.read_text())
    mutate(doc)
    with pytest.raises(ValueError, match=message):
        _load_rules_from(tmp_path, monkeypatch, doc)
