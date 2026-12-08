"""Phase 4 PHP CBOM detector (docs/specs/cbom.md §7 Phase 4): rules are data
(src/zagware_cbom/rules/php.json); every rule id has a positive case here and
the coverage guard below fails when a rule is added without one."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import textwrap
from pathlib import Path

import pytest

import scanner
from zagware_cbom import lex_php
from zagware_cbom import php_detector as det

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_FILE = REPO_ROOT / "src" / "zagware_cbom" / "rules" / "php.json"
PHP_APP = Path(__file__).resolve().parent / "fixtures" / "cbom" / "php-app"

P = "<?php\n"
SECLIB = P + "use phpseclib3\\Crypt\\{RSA, EC, DSA, DH, AES, DES, TripleDES, RC4, Hash, Random};\n"
DEFUSE = P + "use Defuse\\Crypto\\Crypto;\nuse Defuse\\Crypto\\File;\nuse Defuse\\Crypto\\KeyProtectedByPassword;\n"


def _never(_path: str) -> bool:
    return False


def _write(root: Path, rel: str, source: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(source))
    return path


def _scan_src(tmp_path: Path, source: str, name: str = "m.php") -> set[tuple[str, str, str, str]]:
    _write(tmp_path, name, source)
    return {(d["rule_id"], d["family"], d["parameter"], d["mode"]) for d in det.scan(str(tmp_path), _never)}


# (source, expected {(rule_id, family, parameter, mode)}); the source must
# produce exactly the expected set.
POSITIVE: list[tuple[str, set[tuple[str, str, str, str]]]] = [
    (P + "md5($x);\nMD5_FILE($f);\n\\md5($y);\n", {("ZCB-PHP-0001", "MD5", "", "")}),
    (P + "sha1($x);\nsha1_file($f);\n", {("ZCB-PHP-0002", "SHA-1", "", "")}),
    (P + "hash('sha1', $x);\nhash_file('SHA512/256', $f);\nhash_init('sha3-384');\nhash('ripemd160', $x);\n"
     "hash('whirlpool', $x);\nhash('crc32b', $x);\nhash($algo, $x);\nhash(algo: 'md4', data: $x);\n",
     {("ZCB-PHP-0003", "SHA-1", "", ""), ("ZCB-PHP-0003", "SHA-2", "256", ""), ("ZCB-PHP-0003", "SHA-3", "384", ""),
      ("ZCB-PHP-0003", "RIPEMD-160", "", ""), ("ZCB-PHP-0003", "MD4", "", "")}),
    (P + "hash_hmac('sha1', $d, $k);\nhash_hmac_file('md5', $f, $k);\nhash_hmac($a, $d, $k);\n",
     {("ZCB-PHP-0004", "HMAC", "SHA-1", ""), ("ZCB-PHP-0004", "HMAC", "MD5", ""), ("ZCB-PHP-0004", "HMAC", "", "")}),
    (P + "hash_init('sha256', HASH_HMAC, $k);\nhash_init('md5', flags: HASH_HMAC, key: $k);\n",
     {("ZCB-PHP-0005", "HMAC", "SHA-256", ""), ("ZCB-PHP-0005", "HMAC", "MD5", "")}),
    (P + "hash_pbkdf2('sha1', $p, $s, 1000);\n", {("ZCB-PHP-0006", "PBKDF2", "SHA-1", "")}),
    (P + "hash_hkdf('sha512', $ikm);\n", {("ZCB-PHP-0007", "HKDF", "SHA-512", "")}),
    (P + "openssl_encrypt($d, 'aes-128-ecb', $k);\nopenssl_decrypt($d, 'AES-256-GCM', $k);\n"
     "openssl_encrypt($d, 'des-ede3-cbc', $k);\nopenssl_encrypt($d, 'bf-cbc', $k);\nopenssl_encrypt($d, 'rc4', $k);\n"
     "openssl_encrypt($d, 'chacha20-poly1305', $k);\nopenssl_encrypt($d, 'des-ecb', $k);\n"
     "openssl_encrypt($d, 'camellia-128-cbc', $k);\nopenssl_encrypt(cipher_algo: 'aes192', data: $d);\n",
     {("ZCB-PHP-0008", "AES", "128", "ecb"), ("ZCB-PHP-0008", "AES", "256", "gcm"), ("ZCB-PHP-0008", "3DES", "", "cbc"),
      ("ZCB-PHP-0008", "Blowfish", "", "cbc"), ("ZCB-PHP-0008", "RC4", "", ""),
      ("ZCB-PHP-0008", "ChaCha20-Poly1305", "256", ""), ("ZCB-PHP-0008", "DES", "", "ecb"),
      ("ZCB-PHP-0008", "AES", "192", "cbc")}),
    (P + "openssl_seal($d, $sealed, $ek, [$pub]);\nopenssl_open($s, $o, $ek, $priv, 'aes-256-cbc', $iv);\n",
     {("ZCB-PHP-0009", "RC4", "", ""), ("ZCB-PHP-0009", "AES", "256", "cbc")}),
    (P + "openssl_pkcs7_encrypt($i, $o, $c, [], 0, OPENSSL_CIPHER_RC2_40);\n"
     "openssl_cms_encrypt($i, $o, $c, [], 0, OPENSSL_ENCODING_SMIME, OPENSSL_CIPHER_AES_256_CBC);\n"
     "openssl_pkcs7_encrypt($i, $o, $c, []);\n",
     {("ZCB-PHP-0010", "RC2", "", "cbc"), ("ZCB-PHP-0010", "AES", "256", "cbc")}),
    (P + "openssl_pkey_new(['private_key_bits' => 1024, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);\n"
     "openssl_pkey_new(array('private_key_type' => OPENSSL_KEYTYPE_DSA, 'private_key_bits' => 2048));\n"
     "openssl_pkey_new(['private_key_type' => \\OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1']);\n"
     "openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_ED25519]);\nopenssl_pkey_new();\n"
     "openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_DH, 'private_key_bits' => $bits]);\n"
     "openssl_pkey_new($options);\nopenssl_pkey_new(['private_key_type' => $type]);\n",
     {("ZCB-PHP-0011", "RSA", "1024", ""), ("ZCB-PHP-0011", "DSA", "2048", ""), ("ZCB-PHP-0011", "ECDSA", "P-384", ""),
      ("ZCB-PHP-0011", "EdDSA", "Ed25519", ""), ("ZCB-PHP-0011", "RSA", "", ""), ("ZCB-PHP-0011", "DH", "", "")}),
    (P + "openssl_sign($d, $s, $k);\nopenssl_verify($d, $s, $k, OPENSSL_ALGO_SHA256);\n"
     "openssl_sign($d, $s, $k, OPENSSL_ALGO_MD5);\nopenssl_verify($d, $s, $k, 'sha384');\n",
     {("ZCB-PHP-0012", "SHA-1", "", ""), ("ZCB-PHP-0012", "SHA-2", "256", ""), ("ZCB-PHP-0012", "MD5", "", ""),
      ("ZCB-PHP-0012", "SHA-2", "384", "")}),
    (P + "openssl_sign($d, $s, $k, 'sha1WithRSAEncryption');\nopenssl_verify($d, $s, $k, 'ecdsa-with-SHA256');\n",
     {("ZCB-PHP-0012", "SHA-1", "", ""), ("ZCB-PHP-0013", "RSA", "", ""), ("ZCB-PHP-0012", "SHA-2", "256", ""),
      ("ZCB-PHP-0013", "ECDSA", "", "")}),
    (P + "openssl_digest($d, 'md5');\n", {("ZCB-PHP-0014", "MD5", "", "")}),
    (P + "openssl_pbkdf2($p, $s, 32, 1000);\nopenssl_pbkdf2($p, $s, 32, 1000, 'sha256');\n",
     {("ZCB-PHP-0015", "PBKDF2", "SHA-1", ""), ("ZCB-PHP-0015", "PBKDF2", "SHA-256", "")}),
    (P + "openssl_public_encrypt($d, $c, $pub);\nopenssl_private_decrypt($c, $d, $priv);\n",
     {("ZCB-PHP-0016", "RSA", "", "")}),
    (P + "openssl_csr_sign($csr, null, $k, 365, ['digest_alg' => 'sha1']);\n", {("ZCB-PHP-0017", "SHA-1", "", "")}),
    (P + "openssl_pkey_export($k, $o, $pw, ['encrypt_key_cipher' => OPENSSL_CIPHER_3DES]);\n",
     {("ZCB-PHP-0018", "3DES", "", "cbc")}),
    (SECLIB + "random_bytes(16);\nrandom_int(1, 6);\nopenssl_random_pseudo_bytes(32);\nRandom::string(8);\n"
     "new \\Random\\Engine\\Secure();\n", {("ZCB-PHP-0019", "CSPRNG", "", "")}),
    (P + "password_hash($p, PASSWORD_ARGON2I);\npassword_hash($p, PASSWORD_BCRYPT);\npassword_hash($p, null);\n"
     "password_needs_rehash($h, 'argon2id');\npassword_hash($p, $algo);\n",
     {("ZCB-PHP-0020", "Argon2", "", ""), ("ZCB-PHP-0020", "bcrypt", "", "")}),
    (P + "crypt($p, '$2y$10$' . $salt);\ncrypt($p, '$1$abcdefgh$');\ncrypt($p, '$6$rounds=5000$x$');\n"
     "crypt($p, 'ab');\ncrypt($p, $salt);\ncrypt($p, \"$2y$10$salt{$x}\");\n",
     {("ZCB-PHP-0021", "bcrypt", "", ""), ("ZCB-PHP-0021", "MD5", "", ""), ("ZCB-PHP-0021", "SHA-2", "512", ""),
      ("ZCB-PHP-0021", "DES", "", "")}),
    (P + "mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $k, $d, MCRYPT_MODE_ECB, $iv);\n"
     "mcrypt_decrypt(MCRYPT_3DES, $k, $d, 'cbc', $iv);\nmcrypt_encrypt(MCRYPT_ARCFOUR, $k, $d, MCRYPT_MODE_STREAM);\n"
     "mcrypt_encrypt(MCRYPT_RIJNDAEL_256, $k, $d, MCRYPT_MODE_CBC, $iv);\n",
     {("ZCB-PHP-0022", "AES", "", "ecb"), ("ZCB-PHP-0022", "3DES", "", "cbc"), ("ZCB-PHP-0022", "RC4", "", "")}),
    (P + "mcrypt_module_open(MCRYPT_DES, '', MCRYPT_MODE_ECB, '');\n", {("ZCB-PHP-0023", "DES", "", "ecb")}),
    (P + "mcrypt_cbc(MCRYPT_BLOWFISH, $k, $d, MCRYPT_ENCRYPT, $iv);\n", {("ZCB-PHP-0024", "Blowfish", "", "cbc")}),
    (P + "sodium_crypto_secretbox($m, $n, $k);\n", {("ZCB-PHP-0025", "XSalsa20-Poly1305", "256", "")}),
    (P + "sodium_crypto_box_seal($m, $pk);\nsodium_crypto_kx_keypair();\n", {("ZCB-PHP-0026", "X25519", "", "")}),
    (P + "sodium_crypto_sign_detached($m, $sk);\n", {("ZCB-PHP-0027", "EdDSA", "Ed25519", "")}),
    (P + "sodium_crypto_aead_aes256gcm_encrypt($m, $ad, $n, $k);\n", {("ZCB-PHP-0028", "AES", "256", "gcm")}),
    (P + "sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($m, $ad, $n, $k);\n",
     {("ZCB-PHP-0029", "ChaCha20-Poly1305", "256", "")}),
    (P + "sodium_crypto_stream_xor($m, $n, $k);\n", {("ZCB-PHP-0030", "Salsa20", "256", "")}),
    (P + "sodium_crypto_stream_xchacha20($len, $n, $k);\n", {("ZCB-PHP-0031", "ChaCha20", "256", "")}),
    (P + "sodium_crypto_auth($m, $k);\n", {("ZCB-PHP-0032", "HMAC", "SHA-512/256", "")}),
    (P + "sodium_crypto_generichash($m);\nsodium_crypto_generichash($m, $k, 16);\n"
     "sodium_crypto_generichash_init($k, SODIUM_CRYPTO_GENERICHASH_BYTES_MAX);\n",
     {("ZCB-PHP-0033", "BLAKE2", "256", ""), ("ZCB-PHP-0033", "BLAKE2", "128", ""),
      ("ZCB-PHP-0033", "BLAKE2", "512", "")}),
    (P + "sodium_crypto_pwhash_str($p, $ops, $mem);\n", {("ZCB-PHP-0034", "Argon2", "", "")}),
    (P + "sodium_crypto_pwhash_scryptsalsa208sha256_str($p, $ops, $mem);\n", {("ZCB-PHP-0035", "scrypt", "", "")}),
    (P + "stream_context_create(['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT "
     "| STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT]]);\n"
     "stream_context_create(['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLS_CLIENT]]);\n",
     {("ZCB-PHP-0036", "TLS", "1.0", ""), ("ZCB-PHP-0036", "TLS", "1.1", "")}),
    (P + "$o = ['ssl' => ['min_proto_version' => STREAM_CRYPTO_PROTO_SSLv3, "
     "'max_proto_version' => STREAM_CRYPTO_PROTO_TLSv1_3]];\n",
     {("ZCB-PHP-0037", "SSL", "3", ""), ("ZCB-PHP-0037", "TLS", "1.3", "")}),
    (P + "stream_socket_enable_crypto($s, true, STREAM_CRYPTO_METHOD_SSLv3_CLIENT);\n",
     {("ZCB-PHP-0038", "SSL", "3", "")}),
    (P + "stream_context_set_option($ctx, 'ssl', 'crypto_method', STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT);\n"
     "stream_context_set_option($ctx, 'http', 'crypto_method', STREAM_CRYPTO_METHOD_SSLv3_CLIENT);\n",
     {("ZCB-PHP-0039", "TLS", "1.1", "")}),
    (P + "stream_socket_client('tlsv1.0://' . $host . ':443');\nfsockopen('sslv3://example.com', 443);\n"
     "stream_socket_client('tls://example.com:443');\nstream_socket_client(\"tlsv1.0://$host\");\n",
     {("ZCB-PHP-0040", "TLS", "1.0", ""), ("ZCB-PHP-0040", "SSL", "3", "")}),
    (P + "curl_setopt_array($ch, [CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_0, "
     "CURLOPT_PROXY_SSLVERSION => CURL_SSLVERSION_TLSv1]);\n", {("ZCB-PHP-0041", "TLS", "1.0", "")}),
    (P + "curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_SSLv3);\n"
     "curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_TLSv1_3);\n"
     "curl_setopt($ch, CURLOPT_TIMEOUT, CURL_SSLVERSION_SSLv2);\n",
     {("ZCB-PHP-0042", "SSL", "3", ""), ("ZCB-PHP-0042", "TLS", "1.2", ""), ("ZCB-PHP-0042", "TLS", "1.3", "")}),
    (P + "use Firebase\\JWT\\JWT;\nJWT::encode($p, $k, 'RS256');\nJWT::encode($p, $k);\nJWT::sign($m, $k, 'ES512');\n"
         "JWT::encode($p, $k, 'PS384');\n",
     {("ZCB-PHP-0043", "RSA", "", "pkcs1v15"), ("ZCB-PHP-0043", "HMAC", "SHA-256", ""),
      ("ZCB-PHP-0043", "ECDSA", "P-521", ""), ("ZCB-PHP-0043", "RSA", "", "pss")}),
    (P + "\\Firebase\\JWT\\JWT::decode($t, $k, array('HS512', 'none'));\n",
     {("ZCB-PHP-0044", "HMAC", "SHA-512", ""), ("ZCB-PHP-0044", "JWT-none", "", "")}),
    (P + "use Firebase\\JWT\\Key as JwtKey;\nnew JwtKey($k, 'none');\nnew JwtKey($k, 'EdDSA');\n",
     {("ZCB-PHP-0045", "JWT-none", "", ""), ("ZCB-PHP-0045", "EdDSA", "", "")}),
    (P + "use Lcobucci\\JWT\\Configuration;\nuse Lcobucci\\JWT\\Signer;\nuse Lcobucci\\JWT\\Signer\\Hmac\\Sha256;\n"
     "Configuration::forSymmetricSigner(new Sha256(), $k);\nConfiguration::forUnsecuredSigner();\n"
     "Signer\\Ecdsa\\Sha384::create();\nnew Signer\\Rsa\\Sha512;\n",
     {("ZCB-PHP-0046", "HMAC", "SHA-256", ""), ("ZCB-PHP-0046", "JWT-none", "", ""),
      ("ZCB-PHP-0046", "ECDSA", "P-384", ""), ("ZCB-PHP-0046", "RSA", "", "")}),
    (SECLIB + "RSA::createKey(1024);\nRSA::createKey();\nRSA::createKey($bits);\n",
     {("ZCB-PHP-0047", "RSA", "1024", ""), ("ZCB-PHP-0047", "RSA", "2048", ""), ("ZCB-PHP-0047", "RSA", "", "")}),
    (SECLIB + "EC::createKey('secp256k1');\nEC::createKey('Ed25519');\nEC::createKey($curve);\n",
     {("ZCB-PHP-0048", "ECDSA", "secp256k1", ""), ("ZCB-PHP-0048", "EdDSA", "Ed25519", "")}),
    (SECLIB + "DSA::createKey(1024, 160);\nDH::createParameters(2048);\nDH::createParameters('diffie-hellman-group1-sha1');\n",
     {("ZCB-PHP-0049", "DSA", "1024", ""), ("ZCB-PHP-0049", "DH", "2048", ""), ("ZCB-PHP-0049", "DH", "", "")}),
    (SECLIB + "new AES('ecb');\nnew DES('cbc');\nnew TripleDES('3cbc');\nnew RC4();\nnew AES('gcm');\nnew AES($mode);\n",
     {("ZCB-PHP-0050", "AES", "", "ecb"), ("ZCB-PHP-0050", "DES", "", "cbc"), ("ZCB-PHP-0050", "3DES", "", "cbc"),
      ("ZCB-PHP-0050", "RC4", "", ""), ("ZCB-PHP-0050", "AES", "", "gcm"), ("ZCB-PHP-0050", "AES", "", "")}),
    (SECLIB + "new Hash('md5');\nnew Hash();\nnew Hash('sha1-96');\n",
     {("ZCB-PHP-0051", "MD5", "", ""), ("ZCB-PHP-0051", "SHA-2", "256", ""), ("ZCB-PHP-0051", "SHA-1", "", "")}),
    (DEFUSE + "Crypto::encrypt($m, $k);\nFile::decryptFile($i, $o, $k);\n", {("ZCB-PHP-0052", "AES", "256", "ctr")}),
    (DEFUSE + "Crypto::encryptWithPassword($m, $pw);\nKeyProtectedByPassword::createRandomPasswordProtectedKey($pw);\n",
     {("ZCB-PHP-0052", "AES", "256", "ctr"), ("ZCB-PHP-0053", "PBKDF2", "SHA-256", "")}),
    (DEFUSE + "Crypto::legacyDecrypt($c, $k);\n", {("ZCB-PHP-0054", "AES", "128", "cbc")}),
    (P + "use phpseclib3\\Crypt\\RSA;\n$k->withPadding(RSA::SIGNATURE_PSS);\n"
         "\\phpseclib3\\Crypt\\RSA::SIGNATURE_PKCS1;\n",
     {("ZCB-PHP-0056", "RSA", "", "pss"), ("ZCB-PHP-0057", "RSA", "", "pkcs1v15")}),
    # php-jwt's shape: the algorithm comes from a static table, and the switch
    # arm on the row's first element selects which rows reach each call.
    (P + "class J {\n  public static $algs = [\n    'RS256' => ['openssl', 'SHA256'],\n"
         "    'ES384' => ['openssl', 'SHA384'],\n    'HS512' => ['hash_hmac', 'SHA512'],\n  ];\n"
         "  static function sign($m, $k, $alg) {\n    list($function, $algorithm) = static::$algs[$alg];\n"
         "    switch ($function) {\n      case 'hash_hmac':\n        return hash_hmac($algorithm, $m, $k, true);\n"
         "      case 'openssl':\n        openssl_sign($m, $s, $k, $algorithm);\n        return $s;\n    }\n  }\n}\n",
     {("ZCB-PHP-0004", "HMAC", "SHA-512", ""), ("ZCB-PHP-0012", "SHA-2", "256", ""),
      ("ZCB-PHP-0012", "SHA-2", "384", ""), ("ZCB-PHP-0058", "RSA", "", "pkcs1v15"),
      ("ZCB-PHP-0058", "ECDSA", "P-384", "")}),
]


@pytest.mark.parametrize("source,expected", POSITIVE, ids=[sorted(e)[-1][0] for _, e in POSITIVE])
def test_rule_positive(tmp_path, source, expected):
    assert _scan_src(tmp_path, source) == expected


def test_every_rule_has_a_positive_case():
    rule_ids = {r["id"] for r in json.loads(RULES_FILE.read_text())["rules"]}
    covered = {rid for _, expected in POSITIVE for rid, *_ in expected}
    covered |= {rid for _, _, expected in RESOLUTION.values() for rid, *_ in expected}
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
    (P + "md5($x);\n", "MD5", "", "", "broken", "HIGH"),
    (P + "hash('sha1', $x);\n", "SHA-1", "", "", "broken", "HIGH"),
    (P + "openssl_encrypt($d, 'des-ede3-cbc', $k, 0, $iv);\n", "3DES", "", "cbc", "broken", "HIGH"),
    (P + "openssl_pkey_new(['private_key_bits' => 1024, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);\n",
     "RSA", "1024", "", "broken", "HIGH"),
    (P + "password_hash($p, PASSWORD_ARGON2ID);\n", "Argon2", "", "", "acceptable", None),
    (P + "curl_setopt_array($ch, [CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_0]);\n", "TLS", "1.0", "",
     "broken", "HIGH"),
    (P + "hash_hmac('sha1', $d, $k);\n", "HMAC", "SHA-1", "", "deprecated", "MEDIUM"),
    (P + "\\Firebase\\JWT\\JWT::decode($t, $k, ['none']);\n", "JWT-none", "", "", "broken", "HIGH"),
])
def test_spec_acceptance_classification(source, family, parameter, mode, classical, severity):
    found = det.detect_source(source, "src/app.php")
    assert [(d["family"], d["parameter"], d["mode"]) for d in found] == [(family, parameter, mode)]
    finding = scanner._cbom_from_detection(found[0])
    assert finding is not None
    assert (finding["classical_status"], finding["severity"]) == (classical, severity)
    assert finding["detector"] == "zagware:php"


def test_every_emitted_family_parameter_is_classified():
    """No (family, parameter) a rule can emit falls through to 'unknown'
    classification by accident (unknown parameters are fine: '?' rows)."""
    found = det.scan(str(PHP_APP), _never)
    for _, expected in POSITIVE:
        found.extend({"family": f, "parameter": p} for _, f, p, _ in expected)
    doc = json.loads(RULES_FILE.read_text())
    for table in doc["tables"].values():
        found.extend({"family": e["family"], "parameter": e.get("parameter", "")}
                     for e in table["entries"].values() if "family" in e)
    for rule in doc["rules"]:
        if rule.get("family"):
            found.append({"family": rule["family"], "parameter": rule.get("parameter", "")})
    for d in found:
        classical, _ = scanner._classify(d["family"], d["parameter"])
        assert classical != "unknown", (d["family"], d["parameter"])


NEGATIVE = {
    "inline HTML is not code": "<p>md5($x) and openssl_encrypt($d, 'des-ecb', $k)</p>\n<?php echo 1; ?>\nsha1($y)\n",
    "no open tag at all": "md5($x);\nhash('sha1', $x);\n",
    "comments": P + "// md5($x)\n# sha1($x)\n/* hash('md5', $x) */\necho 1; // ?> md5($x)\n",
    "strings are only values": P + "$s = 'md5($x)';\n$t = \"hash('sha1', $x)\";\n$h = <<<'EOT'\nmd5($x)\nEOT;\n",
    "interpolated algorithm names": P + "openssl_encrypt($d, \"aes-$bits-cbc\", $k);\n"
                                    "openssl_encrypt($d, \"aes-{$bits}-cbc\", $k);\nhash(\"sha${n}\", $x);\n"
                                    "openssl_encrypt($d, 'aes-' . $bits . '-cbc', $k);\n",
    "same-file function md5 in a namespace": P + "namespace App;\nfunction md5($s) { return $s; }\necho md5($x);\n",
    "method calls named like functions": P + "$o->md5($x);\nFoo::sha1($x);\n$o?->hash('md5', $x);\n"
                                         "class A { public function md5() {} }\n",
    "qualified and aliased names that are not global": P + "namespace App;\nuse function Lib\\md5;\nmd5($x);\n"
                                                         "Lib\\sha1($x);\nnamespace\\hash('md5', $x);\n",
    "class not imported": P + "JWT::encode($p, $k, 'none');\nnew Key($k, 'none');\nRSA::createKey(512);\n",
    "class imported from another vendor": P + "use Acme\\JWT;\nJWT::decode($t, $k, ['none']);\n",
    "keys outside an array": P + "$crypto_method = STREAM_CRYPTO_METHOD_SSLv3_CLIENT;\nfoo('digest_alg', 'md5');\n",
    "spread hides the argument": P + "hash(...$args);\nopenssl_encrypt(...$a);\n",
    "variable assigned twice": P + "$c = 'des-ecb';\nif ($x) { $c = 'aes-256-gcm'; }\nopenssl_encrypt($d, $c, $k);\n",
    "variable bound by foreach": P + "$c = 'des-ecb';\nforeach ($list as $c) {}\nopenssl_encrypt($d, $c, $k);\n",
    "variable is a parameter elsewhere": P + "$c = 'des-ecb';\nfunction f($c) { return openssl_encrypt($d, $c, $k); }\n",
    "variable variables disable following": P + "$c = 'des-ecb';\n$$name = 'x';\nopenssl_encrypt($d, $c, $k);\n",
    "constant declared twice": P + "const C = 'des-ecb';\ndefine('C', 'aes-256-gcm');\nopenssl_encrypt($d, C, $k);\n",
    "unrelated array keys": P + "$a = ['algo' => 'md5', 'hash' => 'sha1'];\n",
    "include without open tag": "<?xml version='1.0'?>\nmd5($x);\n",
    "Laravel cipher key outside config/app.php": P + "return ['cipher' => 'AES-256-CBC', 'key' => env('K')];\n",
}


@pytest.mark.parametrize("source", NEGATIVE.values(), ids=NEGATIVE.keys())
def test_negative(tmp_path, source):
    assert _scan_src(tmp_path, source) == set()


MD5 = {("ZCB-PHP-0001", "MD5", "", "")}
DES_ECB = {("ZCB-PHP-0008", "DES", "", "ecb")}
RESOLUTION = {
    "case-insensitive and fully qualified": (P + "namespace App;\n\\MD5($x);\n", "m.php", MD5),
    "global fallback inside a namespace": (P + "namespace App\\Http;\nmd5($x);\n", "m.php", MD5),
    "same-name function in another namespace of the file": (
        P + "namespace A { function md5($s) {} }\nnamespace B { md5($x); }\n", "m.php", MD5),
    "class method named md5 does not shadow": (P + "class A { function md5() { return md5($this->x); } }\n",
                                               "m.php", MD5),
    "use function alias of a global function": (P + "namespace App;\nuse function md5 as m;\nm($x);\n", "m.php", MD5),
    "group use and alias": (P + "use Firebase\\JWT\\{JWT as T, Key};\nT::encode($p, $k, 'HS384');\n", "m.php",
                            {("ZCB-PHP-0043", "HMAC", "SHA-384", "")}),
    "namespace-relative import": (P + "use phpseclib3\\Crypt;\nCrypt\\RSA::createKey(512);\n", "m.php",
                                  {("ZCB-PHP-0047", "RSA", "512", "")}),
    "code inside the library namespace": (P + "namespace phpseclib3\\Crypt;\nRSA::createKey(1024);\n", "m.php",
                                          {("ZCB-PHP-0047", "RSA", "1024", "")}),
    "variable assigned once": (P + "$cipher = \"des-ecb\";\nopenssl_encrypt($d, $cipher, $k);\n", "m.php", DES_ECB),
    "config array in a variable": (
        P + "$config = ['private_key_bits' => 512, 'private_key_type' => OPENSSL_KEYTYPE_RSA];\n"
            "$res = openssl_pkey_new($config);\n", "m.php", {("ZCB-PHP-0011", "RSA", "512", "")}),
    "global constant": (P + "const ALG = 'des-ecb';\nopenssl_encrypt($d, ALG, $k);\n", "m.php", DES_ECB),
    "define": (P + "define('ALG', 'des-ecb');\nopenssl_encrypt($d, \\ALG, $k);\n", "m.php", DES_ECB),
    "class constant via self and static": (
        P + "class A {\n  private const string ALG = 'des-ecb';\n"
            "  function f() { openssl_encrypt($d, self::ALG, $k); openssl_decrypt($d, static::ALG, $k); }\n}\n",
        "m.php", DES_ECB),
    "use const alias": (P + "use const OPENSSL_ALGO_MD5 as WEAK;\nopenssl_sign($d, $s, $k, WEAK);\n", "m.php",
                        {("ZCB-PHP-0012", "MD5", "", "")}),
    "short echo tag in a template": ("<p><?= md5($email) ?></p>\n", "v.phtml", MD5),
    "inc with an open tag": (P + "md5($x);\n", "lib.inc", MD5),
    "binary string literal": (P + "hash(b'md5', $x);\n", "m.php", {("ZCB-PHP-0003", "MD5", "", "")}),
    "attribute is code, # comment is not": (P + "#[Pure]\nfunction f() { return md5($x); }\n# md5($y)\n", "m.php",
                                            MD5),
    "Laravel config/app.php cipher": (P + "return [\n  'name' => 'app',\n  'cipher' => 'AES-256-CBC',\n"
                                          "  'key' => env('APP_KEY'),\n];\n", "config/app.php",
                                      {("ZCB-PHP-0055", "AES", "256", "cbc")}),
    "Laravel cipher inside a function is not config": (
        P + "function f() { return ['cipher' => 'AES-256-CBC', 'key' => 1]; }\n", "config/app.php", set()),
    "Laravel cipher without the key setting": (P + "return ['cipher' => 'AES-256-CBC'];\n", "config/app.php", set()),
    "WordPress apply_filters default": (
        P + "$algorithm = apply_filters('wp_hash_password_algorithm', PASSWORD_BCRYPT);\n"
            "password_hash($p, $algorithm);\n", "m.php", {("ZCB-PHP-0020", "bcrypt", "", "")}),
    "a file defining its own apply_filters is not WordPress": (
        P + "function apply_filters($h, $v) { return 'md5'; }\n"
            "$algorithm = apply_filters('h', PASSWORD_BCRYPT);\npassword_hash($p, $algorithm);\n", "m.php", set()),
    "salt from a same-file builder": (
        P + "class H {\n  function gensalt($in) {\n    $out = '$2a$';\n    $out .= '10$';\n"
            "    $out .= $this->encode($in);\n    return $out;\n  }\n"
            "  function h($p) { return crypt($p, $this->gensalt($r)); }\n}\n", "m.php",
        {("ZCB-PHP-0021", "bcrypt", "", "")}),
    # A table is only trusted when the variable is bound from it alone and the
    # table is never written: otherwise the HMAC keeps an unknown digest.
    "table rows of a variable bound twice": (
        P + "class J {\n  static $t = ['HS256' => ['hash_hmac', 'SHA256']];\n"
            "  function f($a) { [$f, $h] = self::$t[$a]; $h = $x;\n    return hash_hmac($h, $m, $k); }\n}\n",
        "m.php", {("ZCB-PHP-0004", "HMAC", "", "")}),
    "written table": (
        P + "class J {\n  static $t = ['HS256' => ['hash_hmac', 'SHA256']];\n"
            "  function f($a) { self::$t['X'] = ['hash_hmac', 'md5'];\n"
            "    [$f, $h] = self::$t[$a]; return hash_hmac($h, $m, $k); }\n}\n",
        "m.php", {("ZCB-PHP-0004", "HMAC", "", "")}),
}


@pytest.mark.parametrize("source,name,expected", RESOLUTION.values(), ids=RESOLUTION.keys())
def test_resolution_forms(tmp_path, source, name, expected):
    assert _scan_src(tmp_path, source, name) == expected


# Non-security hashing (docs/cbom/classification.md): an MD5 / SHA-1 digest
# whose value only reaches cache / ETag / checksum / dedupe sinks.
NON_SECURITY = {
    "argument of a sink-named function": (P + "wp_cache_get(md5($args), 'g');\n", True),
    "local name then a cache setter": (
        P + "function q($a) { $key = md5(serialize($a)); wp_cache_set($key, $v); }\n", True),
    "ETag header": (P + "header('ETag: ' . md5($body));\n", True),
    "subscript of a cache container": (P + "$cache[md5($x)] = 1;\n", True),
    "checksum property": (P + "$this->checksum = sha1_file($f);\n", True),
    "hash() into a dedupe key": (P + "$seen_dedupe[hash('md5', $x)] = true;\n", True),
    "return from a cache_key function": (P + "function cache_key($args) { return md5(serialize($args)); }\n",
                                         True),
    "credential veto": (P + "function cache_key($password) { return md5($password); }\n", False),
    "comparison": (P + "if (md5($a) === $b) { }\n", False),
    "token name": (P + "$token = md5(uniqid());\n", False),
}


@pytest.mark.parametrize("source,expected", NON_SECURITY.values(), ids=NON_SECURITY.keys())
def test_non_security_context(source, expected):
    found = det.detect_source(source, "m.php")
    assert len(found) == 1
    assert (found[0].get("context") == "non-security") is expected
    finding = scanner._cbom_from_detection(found[0])
    scanner._apply_cbom_policy([finding], {})
    assert finding["severity"] == ("INFO" if expected else "HIGH")


def test_non_security_context_never_marks_hmac_or_other_digests():
    source = P + "wp_cache_get(hash_hmac('md5', $x, $k));\nwp_cache_get(hash('sha256', $x));\n"
    assert all("context" not in d for d in det.detect_source(source, "m.php"))


@pytest.mark.parametrize("arg,parameter", [
    ("1024", "1024"), ("0x400", "1024"), ("2_048", "2048"), ("$n", ""), ("'2048'", ""), ("99999999", ""),
    ("-1", ""), ("1024 * 2", ""), ("\"{$n}\"", ""), ("02000", "1024"),
])
def test_key_size_literal_vs_non_literal(tmp_path, arg, parameter):
    source = P + f"openssl_pkey_new(['private_key_bits' => {arg}]);\n"
    assert _scan_src(tmp_path, source) == {("ZCB-PHP-0011", "RSA", parameter, "")}


def test_lexer_contract():
    toks = lex_php.tokenize("<b><?php $a = \"x{$y}\" . 'it\\'s' . \"t\\x41\" . `ls`; \\Foo\\Bar::baz(); ?>"
                            "<i>md5()</i><?= $z ?>")
    assert [(t.kind, t.value) for t in toks] == [
        ("ident", "$a"), ("punct", "="), ("template", "x{$y}"), ("punct", "."), ("string", "it's"),
        ("punct", "."), ("string", "tA"), ("punct", "."), ("template", "ls"), ("punct", ";"),
        ("ident", "\\Foo\\Bar"), ("punct", ":"), ("punct", ":"), ("ident", "baz"), ("punct", "("), ("punct", ")"),
        ("punct", ";"), ("punct", ";"), ("ident", "echo"), ("ident", "$z"), ("punct", ";")]
    assert lex_php.tokenize("no code here md5()") == []
    lines = lex_php.tokenize("<html>\n\n<?php\n/* a\nb */\n$x = <<<EOT\n  one\n  two\n  EOT;\nmd5();\n")
    assert [(t.value, t.line) for t in lines if t.kind in ("ident", "string")] == [
        ("$x", 6), ("one\ntwo", 6), ("md5", 10)]


def test_output_carries_no_source_text(tmp_path):
    _write(tmp_path, "m.php", (
        P + "use Firebase\\JWT\\JWT;\n"
        "openssl_encrypt($d, 'aes-256-gcm', 'TOPSECRETKEYBYTES0123456789abcdef');\n"
        "JWT::decode($t, 'TOPSECRETHMACKEY', ['TOPSECRETALG', 'HS512']);\n"
        "hash('TOPSECRETDIGEST', $x);\n"))
    found = det.scan(str(tmp_path), _never)
    assert {(d["family"], d["parameter"]) for d in found} == {("AES", "256"), ("HMAC", "SHA-512")}
    assert "TOPSECRET" not in json.dumps(found)


def test_fixture_php_app_full_set():
    stats: dict = {}
    found = det.scan(str(PHP_APP), _never, stats)
    assert all(d["detector"] == "zagware:php" and set(d) == {
        "asset_type", "primitive", "family", "parameter", "mode", "oid", "file_path", "line", "rule_id",
        "evidence", "detector"} for d in found)
    assert [(d["file_path"], d["line"], d["rule_id"], d["asset_type"], d["primitive"], d["family"], d["parameter"],
             d["mode"]) for d in found] == [
        ("lib/legacy.inc", 3, "ZCB-PHP-0036", "protocol", "other", "SSL", "3", ""),
        ("lib/legacy.inc", 4, "ZCB-PHP-0008", "algorithm", "block-cipher", "3DES", "", "cbc"),
        ("lib/legacy.inc", 5, "ZCB-PHP-0022", "algorithm", "block-cipher", "AES", "", "ecb"),
        ("lib/legacy.inc", 6, "ZCB-PHP-0021", "algorithm", "hash", "MD5", "", ""),
        ("src/Crypto.php", 16, "ZCB-PHP-0001", "algorithm", "hash", "MD5", "", ""),
        ("src/Crypto.php", 21, "ZCB-PHP-0008", "algorithm", "block-cipher", "AES", "128", "ecb"),
        ("src/Crypto.php", 26, "ZCB-PHP-0011", "algorithm", "pke", "RSA", "1024", ""),
        ("src/Crypto.php", 27, "ZCB-PHP-0011", "algorithm", "signature", "ECDSA", "P-256", ""),
        ("src/Crypto.php", 28, "ZCB-PHP-0012", "algorithm", "hash", "SHA-1", "", ""),
        ("src/Crypto.php", 29, "ZCB-PHP-0047", "algorithm", "pke", "RSA", "1024", ""),
        ("src/Crypto.php", 29, "ZCB-PHP-0050", "algorithm", "block-cipher", "3DES", "", "cbc"),
        ("src/Crypto.php", 34, "ZCB-PHP-0020", "algorithm", "kdf", "Argon2", "", ""),
        ("src/Crypto.php", 40, "ZCB-PHP-0043", "algorithm", "mac", "HMAC", "SHA-256", ""),
        ("src/Crypto.php", 41, "ZCB-PHP-0045", "algorithm", "signature", "RSA", "", "pkcs1v15"),
        ("src/Crypto.php", 42, "ZCB-PHP-0004", "algorithm", "mac", "HMAC", "SHA-256", ""),
        ("src/Crypto.php", 42, "ZCB-PHP-0019", "algorithm", "drbg", "CSPRNG", "", ""),
        ("src/Crypto.php", 48, "ZCB-PHP-0041", "protocol", "other", "TLS", "1.0", ""),
        ("src/Shadow.php", 6, "ZCB-PHP-0003", "algorithm", "hash", "SHA-3", "256", ""),
        ("src/Shadow.php", 10, "ZCB-PHP-0002", "algorithm", "hash", "SHA-1", "", ""),
        ("templates/view.phtml", 4, "ZCB-PHP-0001", "algorithm", "hash", "MD5", "", ""),
        ("templates/view.phtml", 6, "ZCB-PHP-0033", "algorithm", "hash", "BLAKE2", "256", ""),
    ]
    assert {d["evidence"] for d in found if (d["file_path"], d["line"]) in (
        ("src/Crypto.php", 29), ("src/Crypto.php", 41), ("src/Crypto.php", 48), ("lib/legacy.inc", 3))} == {
        "phpseclib3\\Crypt\\RSA::createKey", "new phpseclib3\\Crypt\\TripleDES", "new Firebase\\JWT\\Key",
        "CURLOPT_SSLVERSION", "ssl.crypto_method"}
    # lib/snippet.inc has no <?php, so it is never tokenized.
    assert stats == {"files_seen": 5, "files_parsed": 4, "files_skipped": 0, "files_prefiltered": 1}


def test_file_selection(tmp_path):
    md5 = P + "md5($x);\n"
    for name in ("a.php", "b.PHP", "c.phtml", "d.inc", "e.php5", "f.txt", "g.html", "h.tpl"):
        _write(tmp_path, name, md5)
    _write(tmp_path, "i.inc", "<?= md5($x) ?>\n")
    found = det.scan(str(tmp_path), _never)
    assert [d["file_path"] for d in found] == ["a.php", "b.PHP", "c.phtml", "d.inc"]


def test_prefilter_skips_files_without_crypto(tmp_path):
    _write(tmp_path, "a.php", P + "echo strlen($x);\n")
    _write(tmp_path, "b.php", P + "sha1($x);\n")
    stats: dict = {}
    found = det.scan(str(tmp_path), _never, stats)
    assert [(d["file_path"], d["family"]) for d in found] == [("b.php", "SHA-1")]
    assert stats == {"files_seen": 2, "files_parsed": 1, "files_skipped": 0, "files_prefiltered": 1}


@pytest.mark.parametrize("source", [
    P + "md5('x",
    P + "md5(",
    P + "md5(]",
    P + "use ;\nuse function;\nuse Foo\\{;\nnamespace;\nnamespace {\nclass {\nfunction (",
    P + "$x = ;\n$ = 1;\n$$ = 2;\nconst = 3;\ndefine(;\n[$a, = ;\nlist( = 1;\n",
    P + "openssl_pkey_new(['private_key_bits' => , 'private_key_type' => ]",
    P + "}}}])) md5($x) ((([[{{",
    P + "$a = $b;\n$b = $a;\nconst A = B;\nconst B = A;\nmd5($x);\nhash($a, A);\n",
    P + "$x = <<<EOT\nunterminated heredoc md5($x)",
    P + "/* unterminated comment md5($x)",
    "\x00\ufffd<?php \"unterminated {$x md5($y)",
    P + "__halt_compiler(); md5($x);",
    P + "crypt($p, '' . $x);\nhash('md5' | 'sha1', $x);\nhash('md5' || 'sha1', $x);\n",
])
def test_malformed_input_never_raises(source):
    found = det.detect_source(source, "m.php")
    assert all(d["family"] in ("MD5", "SHA-1") for d in found)


def test_deep_nesting_is_linear():
    depth = 20000
    source = P + "md5(" * depth + "$x" + ")" * depth + ";\n" + "[" * depth + "]" * depth
    found = det.detect_source(source, "m.php")
    assert {(d["family"], d["line"]) for d in found} == {("MD5", 2)}


def test_excluded_paths_and_git_are_pruned(tmp_path):
    md5 = P + "md5($x);\n"
    for rel in ("src/app.php", "src/skip.php", "vendor/lib/x.php", ".git/hooks/h.php", "docs/notes.txt"):
        _write(tmp_path, rel, md5)
    asked: list[str] = []

    def is_excluded(rel: str) -> bool:
        asked.append(rel)
        return rel == "vendor" or rel == "src/skip.php"

    found = det.scan(str(tmp_path), is_excluded)
    assert [d["file_path"] for d in found] == ["src/app.php"]
    assert "vendor" in asked and "src/skip.php" in asked
    assert not any(a.startswith((".git", "vendor/")) for a in asked)


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks unsupported")
def test_symlinks_escaping_root_are_not_read(tmp_path, monkeypatch):
    outside = tmp_path / "outside"
    _write(outside, "secret.php", P + "md5($x);\n")
    repo = tmp_path / "repo"
    _write(repo, "ok.php", P + "sha1($x);\n")
    os.symlink(outside / "secret.php", repo / "link.php")
    os.symlink(outside, repo / "linkdir")
    read: list[str] = []
    import zagware_cbom.common as common
    real_read = common.read_regular
    monkeypatch.setattr(common, "read_regular", lambda p: read.append(p) or real_read(p))
    found = det.scan(str(repo), _never)
    assert [(d["file_path"], d["family"]) for d in found] == [("ok.php", "SHA-1")]
    assert read == [str(repo / "ok.php")]


def test_oversized_files_are_skipped(tmp_path):
    _write(tmp_path, "big.php", P + "md5($x);\n" + "//" * det.MAX_FILE_BYTES)
    stats: dict = {}
    assert det.scan(str(tmp_path), _never, stats) == []
    assert stats["files_skipped"] == 1


def test_output_is_deterministic_and_sorted(tmp_path):
    for name in ("b.php", "a.php", "c/z.phtml"):
        _write(tmp_path, name, P + "\\Firebase\\JWT\\JWT::decode($t, $k, ['none', 'HS256']);\nmd5($x);\n")
    first = det.scan(str(tmp_path), _never)
    assert first == det.scan(str(tmp_path), _never)
    keys = [(d["file_path"], d["line"], d["rule_id"]) for d in first]
    assert keys == sorted(keys)
    assert [d["file_path"] for d in first[::3]] == ["a.php", "b.php", "c/z.phtml"]


def _load_rules_from(tmp_path: Path, monkeypatch, doc: dict) -> None:
    path = tmp_path / "php.json"
    path.write_text(json.dumps(doc))
    monkeypatch.setattr(det, "_RULES_PATH", path)
    det._Rules()


@pytest.mark.parametrize("mutate,message", [
    (lambda d: d["rules"].append(copy.deepcopy(d["rules"][0])), "duplicate rule id"),
    (lambda d: d["rules"][0].update(id="ZCB-PY-0001"), "ZCB-PHP-NNNN"),
    (lambda d: d["rules"][0].update(family="Rot13"), "family not in vocabulary"),
    (lambda d: d["rules"][0].update(primitive="magic"), "primitive not recognised"),
    (lambda d: d["rules"][0].update(asset_type="certificate"), "bad asset_type"),
    (lambda d: d["rules"][0].update(symbols=["MD5"]), "malformed symbol"),
    (lambda d: d["rules"][2]["args"][0].update(table="nope"), "unknown table"),
    (lambda d: d["rules"][2]["args"][0].update(when_family=["Rot13"]), "when_family"),
    (lambda d: d["rules"][2]["args"][0].update(default="nope"), "does not resolve"),
    (lambda d: d["tables"]["hash"]["strings"].update({"SHA-1": "sha1"}), "not normalised"),
    (lambda d: d["tables"]["hash"]["entries"]["md5"].update(family="Rot13"), "family not in vocabulary"),
    (lambda d: d["tables"]["openssl_cipher"]["patterns"][0].update(regex="aes(128)"), "groups"),
    (lambda d: d["tables"]["crypt_salt"]["prefixes"][0].update(entry="nope"), "unknown entry"),
])
def test_rules_file_validation(tmp_path, monkeypatch, mutate, message):
    doc = json.loads(RULES_FILE.read_text())
    mutate(doc)
    with pytest.raises(ValueError, match=message):
        _load_rules_from(tmp_path, monkeypatch, doc)
