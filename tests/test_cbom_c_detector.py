"""Phase 4 C/C++/Objective-C CBOM detector (docs/specs/cbom.md §7 Phase 4).
Rules are data (src/zagware_cbom/rules/c.json); every rule id has a positive
case here and the coverage guard below fails when a rule is added without one."""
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
from zagware_cbom import c_detector as det
from zagware_cbom.lex_c import lex

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_FILE = REPO_ROOT / "src" / "zagware_cbom" / "rules" / "c.json"
C_APP = Path(__file__).resolve().parent / "fixtures" / "cbom" / "c-app"

OSSL = "#include <openssl/evp.h>\n#include <openssl/ssl.h>\n"
SODIUM = "#include <sodium.h>\n"
MBED = '#include "mbedtls/md.h"\n'
CNG = "#include <windows.h>\n#include <bcrypt.h>\n"
CC = "#import <CommonCrypto/CommonCrypto.h>\n"

Key = tuple[str, str, str, str]


def _never(_path: str) -> bool:
    return False


def _write(root: Path, rel: str, source: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(source))
    return path


def _keys(found: list[dict]) -> set[Key]:
    return {(d["rule_id"], d["family"], d["parameter"], d["mode"]) for d in found}


def _scan_src(tmp_path: Path, source: str, name: str = "a.c") -> set[Key]:
    _write(tmp_path, name, source)
    return _keys(det.scan(str(tmp_path), _never))


def _fn(header: str, body: str) -> str:
    return header + "void f(void) {\n" + body + "\n}\n"


# (header, body, expected {(rule_id, family, parameter, mode)}); the source
# must produce exactly the expected set.
POSITIVE: list[tuple[str, str, set[Key]]] = [
    (OSSL, "EVP_md5();\nEVP_sha3_512();\nEVP_blake2b512();\nEVP_sha512_256();\n"
           "static const EVP_MD *(*t[])(void) = { EVP_sha1 };\nEVP_md_null();",
     {("ZCB-CC-0001", "MD5", "", ""), ("ZCB-CC-0001", "SHA-3", "512", ""), ("ZCB-CC-0001", "BLAKE2", "512", ""),
      ("ZCB-CC-0001", "SHA-2", "256", ""), ("ZCB-CC-0001", "SHA-1", "", "")}),
    (OSSL, "EVP_aes_128_ecb();\nEVP_rc4();\nEVP_bf_cbc();\nEVP_chacha20_poly1305();\nEVP_des_ede3();\n"
           "EVP_aes_192_cfb8();\nEVP_cast5_ofb();\nEVP_camellia_128_cbc();",
     {("ZCB-CC-0002", "AES", "128", "ecb"), ("ZCB-CC-0002", "RC4", "", ""), ("ZCB-CC-0002", "Blowfish", "", "cbc"),
      ("ZCB-CC-0002", "ChaCha20-Poly1305", "256", ""), ("ZCB-CC-0002", "3DES", "", "ecb"),
      ("ZCB-CC-0002", "AES", "192", "cfb"), ("ZCB-CC-0002", "CAST5", "", "ofb")}),
    (OSSL, 'EVP_get_digestbyname("SHA2-384");\nEVP_MD_fetch(NULL, "SHA3-256", NULL);\nEVP_get_digestbyname(name);',
     {("ZCB-CC-0003", "SHA-2", "384", ""), ("ZCB-CC-0003", "SHA-3", "256", "")}),
    (OSSL, 'EVP_get_cipherbyname("des-ede3-cbc");\nEVP_CIPHER_fetch(NULL, "AES-128-CBC", NULL);\n'
           'EVP_get_cipherbyname("camellia-128-cbc");',
     {("ZCB-CC-0004", "3DES", "", "cbc"), ("ZCB-CC-0004", "AES", "128", "cbc")}),
    (OSSL, "MD5(d, n, o);\nSHA1_Init(&c);\nSHA256(d, n, o);\nRIPEMD160_Update(&c, d, n);",
     {("ZCB-CC-0005", "MD5", "", ""), ("ZCB-CC-0005", "SHA-1", "", ""), ("ZCB-CC-0005", "SHA-2", "256", ""),
      ("ZCB-CC-0005", "RIPEMD-160", "", "")}),
    (OSSL, "DES_ecb_encrypt(i, o, &ks, DES_ENCRYPT);\nRC4_set_key(&k, 16, d);\nBF_cbc_encrypt(i, o, n, &k, iv, 1);\n"
           "AES_ecb_encrypt(i, o, &k, AES_ENCRYPT);\nDES_ede3_cbc_encrypt(i, o, n, &a, &b, &c, &iv, 1);",
     {("ZCB-CC-0006", "DES", "", "ecb"), ("ZCB-CC-0006", "RC4", "", ""), ("ZCB-CC-0006", "Blowfish", "", "cbc"),
      ("ZCB-CC-0006", "AES", "", "ecb"), ("ZCB-CC-0006", "3DES", "", "cbc")}),
    (OSSL, "AES_set_encrypt_key(k, 128, &ks);\nAES_set_decrypt_key(k, bits, &ks);\nAES_set_encrypt_key(k, 100, &ks);",
     {("ZCB-CC-0007", "AES", "128", ""), ("ZCB-CC-0007", "AES", "", "")}),
    (OSSL, "RSA_generate_key(512, RSA_F4, NULL, NULL);\nEVP_RSA_gen(2048);\n"
           "EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 0x800);\nEVP_PKEY_CTX_set_rsa_keygen_bits(ctx, n);",
     {("ZCB-CC-0008", "RSA", "512", ""), ("ZCB-CC-0008", "RSA", "2048", ""), ("ZCB-CC-0008", "RSA", "", "")}),
    (OSSL, 'EC_KEY_new_by_curve_name(NID_secp256k1);\nEVP_EC_gen("prime256v1");\nEC_GROUP_new_by_curve_name(nid);',
     {("ZCB-CC-0009", "ECDSA", "secp256k1", ""), ("ZCB-CC-0009", "ECDSA", "P-256", ""),
      ("ZCB-CC-0009", "ECDSA", "", "")}),
    (OSSL, 'EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)1024);\nEVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-521");\n'
           'EVP_PKEY_Q_keygen(NULL, NULL, "X25519");\nEVP_PKEY_Q_keygen(NULL, NULL, type, 2048);',
     {("ZCB-CC-0010", "RSA", "1024", ""), ("ZCB-CC-0010", "ECDSA", "P-521", ""), ("ZCB-CC-0010", "X25519", "", "")}),
    (OSSL, 'EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);\nEVP_SIGNATURE_fetch(NULL, "ML-DSA-65", NULL);\n'
           'EVP_KEM_fetch(NULL, "X25519MLKEM768", NULL);\nEVP_KDF_fetch(NULL, "HKDF", NULL);\n'
           'EVP_PKEY_CTX_new_from_name(NULL, "SLH-DSA-SHA2-128s", NULL);',
     {("ZCB-CC-0011", "ML-KEM", "768", ""), ("ZCB-CC-0011", "ML-DSA", "65", ""),
      ("ZCB-CC-0011", "Hybrid-KEM", "X25519MLKEM768", ""), ("ZCB-CC-0011", "HKDF", "", ""),
      ("ZCB-CC-0011", "SLH-DSA", "", "")}),
    (OSSL, "EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);\nEVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, k, 32);\n"
           "EVP_PKEY_assign(pkey, EVP_PKEY_RSA, rsa);",
     {("ZCB-CC-0012", "EdDSA", "Ed25519", ""), ("ZCB-CC-0012", "X25519", "", ""), ("ZCB-CC-0012", "RSA", "", "")}),
    (OSSL, "DH_generate_parameters_ex(dh, 1024, DH_GENERATOR_2, NULL);", {("ZCB-CC-0013", "DH", "1024", "")}),
    (OSSL, "DH *dh = DH_get_1024_160();", {("ZCB-CC-0014", "DH", "1024", "")}),
    (OSSL, "DH *dh = DH_get_2048_256();", {("ZCB-CC-0015", "DH", "2048", "")}),
    (OSSL, "DSA_generate_parameters_ex(dsa, 1024, NULL, 0, NULL, NULL, NULL);", {("ZCB-CC-0016", "DSA", "1024", "")}),
    (OSSL, "PKCS5_PBKDF2_HMAC(p, pl, s, sl, 1000, EVP_md5(), 32, o);\nPKCS5_PBKDF2_HMAC(p, pl, s, sl, 1000, md, 32, o);",
     {("ZCB-CC-0017", "PBKDF2", "MD5", ""), ("ZCB-CC-0017", "PBKDF2", "", "")}),
    (OSSL, "PKCS5_PBKDF2_HMAC_SHA1(p, pl, s, sl, 1000, 32, o);", {("ZCB-CC-0018", "PBKDF2", "SHA-1", "")}),
    (OSSL, 'HMAC(EVP_sha1(), k, kl, d, n, o, &ol);\nHMAC_Init_ex(c, k, kl, EVP_MD_fetch(NULL, "SHA2-512", NULL), NULL);',
     {("ZCB-CC-0019", "HMAC", "SHA-1", ""), ("ZCB-CC-0019", "HMAC", "SHA-512", "")}),
    (OSSL, "EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256());", {("ZCB-CC-0020", "HKDF", "SHA-256", "")}),
    (OSSL, "EVP_PBE_scrypt(p, pl, s, sl, N, r, q, 0, k, kl);", {("ZCB-CC-0021", "scrypt", "", "")}),
    (OSSL, "RAND_bytes(b, 32);\nRAND_priv_bytes(b, 32);", {("ZCB-CC-0022", "CSPRNG", "", "")}),
    (OSSL, "SSL_CTX_new(SSLv3_method());\nSSL_CTX_new(TLSv1_1_client_method());\nSSL_CTX_new(DTLSv1_method());\n"
           "SSL_CTX_new(TLS_method());",
     {("ZCB-CC-0023", "SSL", "3", ""), ("ZCB-CC-0023", "TLS", "1.1", ""), ("ZCB-CC-0023", "DTLS", "1.0", "")}),
    (OSSL, "SSL_set_max_proto_version(s, TLS1_2_VERSION);\nSSL_CTX_set_min_proto_version(ctx, 0x0301);\n"
           "SSL_CTX_set_min_proto_version(ctx, 0);",
     {("ZCB-CC-0024", "TLS", "1.2", ""), ("ZCB-CC-0024", "TLS", "1.0", "")}),
    (OSSL, 'SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768/x25519:*secp384r1:?ffdhe2048:-P-256:DEFAULT:MLKEM1024");\n'
           'SSL_set1_curves_list(s, "P-256");',
     {("ZCB-CC-0025", "Hybrid-KEM", "X25519MLKEM768", ""), ("ZCB-CC-0025", "X25519", "", ""),
      ("ZCB-CC-0025", "ECDH", "P-384", ""), ("ZCB-CC-0025", "DH", "2048", ""), ("ZCB-CC-0025", "ML-KEM", "1024", ""),
      ("ZCB-CC-0025", "ECDH", "P-256", "")}),
    (OSSL, 'SSL_CTX_set_cipher_list(ctx, "HIGH:!aNULL:DES-CBC3-SHA:ECDHE-RSA-RC4-SHA:!RC4");\n'
           'SSL_set_cipher_list(s, "EXP-RC2-CBC-MD5 DES-CBC-SHA,+3DES:NULL:eNULL:EXPORT");',
     {("ZCB-CC-0026", "3DES", "", "cbc"), ("ZCB-CC-0026", "RC4", "", ""), ("ZCB-CC-0026", "RC2", "", "cbc"),
      ("ZCB-CC-0026", "DES", "", "cbc")}),
    (SODIUM, "crypto_secretbox_easy(c, m, n, nonce, k);\ncrypto_secretbox_open_detached(m, c, mac, n, nonce, k);",
     {("ZCB-CC-0027", "XSalsa20-Poly1305", "256", "")}),
    (SODIUM, "crypto_box_keypair(pk, sk);\ncrypto_kx_client_session_keys(rx, tx, pk, sk, spk);\n"
             "crypto_scalarmult_base(q, n);", {("ZCB-CC-0028", "X25519", "", "")}),
    (SODIUM, "crypto_sign_detached(sig, NULL, m, n, sk);", {("ZCB-CC-0029", "EdDSA", "Ed25519", "")}),
    (SODIUM, "crypto_aead_xchacha20poly1305_ietf_encrypt(c, &cl, m, n, ad, al, NULL, nonce, k);\n"
             "crypto_aead_aes256gcm_decrypt(m, &ml, NULL, c, cl, ad, al, nonce, k);",
     {("ZCB-CC-0030", "ChaCha20-Poly1305", "256", ""), ("ZCB-CC-0030", "AES", "256", "gcm")}),
    (SODIUM, "crypto_pwhash(k, kl, pw, pl, s, ops, mem, crypto_pwhash_ALG_DEFAULT);\n"
             "crypto_pwhash_scryptsalsa208sha256_str(o, pw, pl, ops, mem);",
     {("ZCB-CC-0031", "Argon2", "", ""), ("ZCB-CC-0031", "scrypt", "", "")}),
    (SODIUM, "crypto_generichash(h, sizeof h, m, n, NULL, 0);\ncrypto_hash_sha256(h, m, n);\ncrypto_hash(h, m, n);",
     {("ZCB-CC-0032", "BLAKE2", "", ""), ("ZCB-CC-0032", "SHA-2", "256", ""), ("ZCB-CC-0032", "SHA-2", "512", "")}),
    (SODIUM, "crypto_auth(mac, m, n, k);\ncrypto_auth_hmacsha256_init(&st, k, kl);",
     {("ZCB-CC-0033", "HMAC", "SHA-512/256", ""), ("ZCB-CC-0033", "HMAC", "SHA-256", "")}),
    (SODIUM, "crypto_kdf_hkdf_sha256_extract(prk, s, sl, ikm, il);", {("ZCB-CC-0034", "HKDF", "SHA-256", "")}),
    (SODIUM, "crypto_stream_xor(c, m, n, nonce, k);\ncrypto_stream_chacha20_ietf_xor(c, m, n, nonce, k);",
     {("ZCB-CC-0035", "Salsa20", "", ""), ("ZCB-CC-0035", "ChaCha20", "256", "")}),
    (SODIUM, "randombytes_buf(b, 32);", {("ZCB-CC-0036", "CSPRNG", "", "")}),
    (MBED, "mbedtls_sha1_ret(i, n, o);\nmbedtls_md5_init(&c);",
     {("ZCB-CC-0037", "SHA-1", "", ""), ("ZCB-CC-0037", "MD5", "", "")}),
    (MBED, "mbedtls_sha256(i, n, o, 1);\nmbedtls_sha256_starts(&c, 0);\nmbedtls_sha256_starts_ret(&c, is224);",
     {("ZCB-CC-0038", "SHA-2", "224", ""), ("ZCB-CC-0038", "SHA-2", "256", ""), ("ZCB-CC-0038", "SHA-2", "", "")}),
    (MBED, "mbedtls_sha512(i, n, o, 1);", {("ZCB-CC-0039", "SHA-2", "384", "")}),
    (MBED, 'mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);\nmbedtls_md_info_from_string("SHA256");',
     {("ZCB-CC-0040", "SHA-1", "", ""), ("ZCB-CC-0040", "SHA-2", "256", "")}),
    (MBED, "mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_MD5), k, kl, i, n, o);",
     {("ZCB-CC-0041", "HMAC", "MD5", "")}),
    (MBED, "mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), s, sl, ikm, il, inf, nl, o, ol);",
     {("ZCB-CC-0042", "HKDF", "SHA-256", "")}),
    (MBED, "mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA1, p, pl, s, sl, 1000, 32, o);\n"
           "mbedtls_pkcs5_pbkdf2_hmac(&ctx, p, pl, s, sl, 1000, 32, o);",
     {("ZCB-CC-0043", "PBKDF2", "SHA-1", ""), ("ZCB-CC-0043", "PBKDF2", "", "")}),
    (MBED, 'mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB);\n'
           'mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_DES_EDE3_CBC);\nmbedtls_cipher_info_from_string("ARC4-128");',
     {("ZCB-CC-0044", "AES", "128", "ecb"), ("ZCB-CC-0044", "3DES", "", "cbc"), ("ZCB-CC-0044", "RC4", "", "")}),
    (MBED, "mbedtls_des_crypt_ecb(&c, i, o);\nmbedtls_aes_crypt_cbc(&a, 1, n, iv, i, o);\nmbedtls_arc4_crypt(&r, n, i, o);",
     {("ZCB-CC-0045", "DES", "", "ecb"), ("ZCB-CC-0045", "AES", "", "cbc"), ("ZCB-CC-0045", "RC4", "", "")}),
    (MBED, "mbedtls_aes_setkey_enc(&a, k, 256);", {("ZCB-CC-0046", "AES", "256", "")}),
    (MBED, "mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, k, 128);", {("ZCB-CC-0047", "AES", "128", "gcm")}),
    (MBED, "mbedtls_ccm_setkey(&g, MBEDTLS_CIPHER_ID_AES, k, 256);", {("ZCB-CC-0048", "AES", "256", "ccm")}),
    (MBED, "mbedtls_rsa_gen_key(&rsa, rng, &p, 2048, 65537);", {("ZCB-CC-0049", "RSA", "2048", "")}),
    (MBED, "mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, &k, rng, &p);\n"
           "mbedtls_ecp_group_load(&g, MBEDTLS_ECP_DP_CURVE25519);",
     {("ZCB-CC-0050", "ECDSA", "P-256", ""), ("ZCB-CC-0050", "X25519", "", "")}),
    (MBED, "mbedtls_ecdh_setup(&c, MBEDTLS_ECP_DP_SECP384R1);", {("ZCB-CC-0051", "ECDH", "P-384", "")}),
    (MBED, "mbedtls_pk_info_from_type(MBEDTLS_PK_RSA);", {("ZCB-CC-0052", "RSA", "", "")}),
    (MBED, "mbedtls_ssl_conf_min_tls_version(c, MBEDTLS_SSL_VERSION_TLS1_3);", {("ZCB-CC-0053", "TLS", "1.3", "")}),
    (MBED, "mbedtls_ssl_conf_min_version(c, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_1);",
     {("ZCB-CC-0054", "TLS", "1.0", "")}),
    (MBED, "mbedtls_ctr_drbg_seed(&d, mbedtls_entropy_func, &e, NULL, 0);", {("ZCB-CC-0055", "CSPRNG", "", "")}),
    (CNG, 'BCryptOpenAlgorithmProvider(&h, BCRYPT_MD5_ALGORITHM, NULL, 0);\n'
          'BCryptOpenAlgorithmProvider(&h, L"3DES", NULL, 0);\n'
          'BCryptOpenAlgorithmProvider(&h, BCRYPT_ECDH_P256_ALGORITHM, NULL, 0);\n'
          'BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);',
     {("ZCB-CC-0056", "MD5", "", ""), ("ZCB-CC-0056", "3DES", "", ""), ("ZCB-CC-0056", "ECDH", "P-256", ""),
      ("ZCB-CC-0056", "HMAC", "SHA-256", "")}),
    (CNG, "BCryptGenRandom(NULL, b, 32, BCRYPT_USE_SYSTEM_PREFERRED_RNG);", {("ZCB-CC-0057", "CSPRNG", "", "")}),
    ("#include <windows.h>\n", "CryptCreateHash(p, CALG_SHA1, 0, 0, &h);\nCryptGenKey(p, CALG_AES_256, f, &k);\n"
                               "CryptGenKey(p, CALG_RSA_KEYX, RSA1024BIT_KEY, &k);",
     {("ZCB-CC-0058", "SHA-1", "", ""), ("ZCB-CC-0058", "AES", "256", "cbc"), ("ZCB-CC-0058", "RSA", "", "")}),
    ("#include <wincrypt.h>\n", "CryptGenRandom(p, 32, b);", {("ZCB-CC-0059", "CSPRNG", "", "")}),
    (CC, "CC_SHA1(d, n, o);\nCC_SHA256_Init(&c);", {("ZCB-CC-0060", "SHA-1", "", ""), ("ZCB-CC-0060", "SHA-2", "256", "")}),
    (CC, "CCCrypt(kCCEncrypt, kCCAlgorithmDES, kCCOptionPKCS7Padding, k, 8, iv, i, n, o, on, &m);\n"
         "CCCrypt(op, kCCAlgorithm3DES, opts, k, 24, iv, i, n, o, on, &m);\n"
         "CCCrypt(kCCEncrypt, kCCAlgorithmRC4, 0, k, 16, NULL, i, n, o, on, &m);",
     {("ZCB-CC-0061", "DES", "", "cbc"), ("ZCB-CC-0061", "3DES", "", ""), ("ZCB-CC-0061", "RC4", "", "")}),
    (CC, "CCCryptorCreateWithMode(kCCEncrypt, kCCModeCTR, kCCAlgorithmAES, ccNoPadding, iv, k, 32, NULL, 0, 0, 0, &r);",
     {("ZCB-CC-0062", "AES", "", "ctr")}),
    (CC, "CCKeyDerivationPBKDF(kCCPBKDF2, pw, pl, s, sl, kCCPRFHmacAlgSHA1, 10000, dk, 32);",
     {("ZCB-CC-0063", "PBKDF2", "SHA-1", "")}),
    (CC, "CCHmac(kCCHmacAlgMD5, k, kl, d, dl, o);", {("ZCB-CC-0064", "HMAC", "MD5", "")}),
    ("#import <Security/Security.h>\n", "SecRandomCopyBytes(kSecRandomDefault, 32, b);",
     {("ZCB-CC-0065", "CSPRNG", "", "")}),
    (OSSL, "ECDH_compute_key(out, n, peer, key, NULL);", {("ZCB-CC-0066", "ECDH", "", "")}),
    (OSSL, "EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);\nEVP_PKEY_derive(ctx, out, &n);",
     {("ZCB-CC-0009", "ECDH", "P-256", ""), ("ZCB-CC-0067", "ECDH", "P-256", "")}),
]


@pytest.mark.parametrize("header,body,expected", POSITIVE, ids=[sorted(e)[0][0] for _, _, e in POSITIVE])
def test_rule_positive(tmp_path, header, body, expected):
    assert _scan_src(tmp_path, _fn(header, body)) == expected


def test_every_rule_has_a_positive_case():
    rule_ids = {r["id"] for r in json.loads(RULES_FILE.read_text())["rules"]}
    covered = {rid for _, _, expected in POSITIVE for rid, *_ in expected}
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
    (OSSL + "void f(void) { EVP_DigestInit(c, EVP_md5()); }\n", "MD5", "", "", "broken", "HIGH"),
    (OSSL + "void f(void) { EVP_EncryptInit(c, EVP_des_ede3_cbc(), k, iv); }\n", "3DES", "", "cbc", "broken", "HIGH"),
    (OSSL + "void f(void) { RSA_generate_key_ex(rsa, 1024, e, NULL); }\n", "RSA", "1024", "", "broken", "HIGH"),
    (OSSL + "void f(void) { SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION); }\n", "TLS", "1.0", "", "broken", "HIGH"),
    (OSSL + "void f(void) { EVP_EncryptInit(c, EVP_aes_256_gcm(), k, iv); }\n", "AES", "256", "gcm", "acceptable", None),
    (SODIUM + "void f(void) { crypto_secretbox_easy(c, m, n, nonce, k); }\n", "XSalsa20-Poly1305", "256", "",
     "acceptable", None),
])
def test_spec_acceptance_classification(source, family, parameter, mode, classical, severity):
    found = det.detect_source(source, "src/app.c")
    assert [(d["family"], d["parameter"], d["mode"]) for d in found] == [(family, parameter, mode)]
    finding = scanner._cbom_from_detection(found[0])
    assert finding is not None
    assert (finding["classical_status"], finding["severity"]) == (classical, severity)
    assert finding["detector"] == "zagware:c"


def _table_families() -> list[tuple[str, str]]:
    """Every (family, parameter) a table entry or rule can produce."""
    doc = json.loads(RULES_FILE.read_text())
    out: list[tuple[str, str]] = []
    for table in doc["tables"].values():
        for entry in table["entries"].values():
            if "family" in entry:
                out.append((entry["family"], entry.get("parameter", "")))
            elif "parameter" in entry:  # curves: the rule sets ECDSA or ECDH
                out += [("ECDSA", entry["parameter"]), ("ECDH", entry["parameter"])]
            if "display" in entry:  # digest names as HMAC / PBKDF2 / HKDF parameters
                out += [(f, entry["display"]) for f in ("HMAC", "PBKDF2", "HKDF")]
        for pattern in table.get("patterns", ()):
            if "family" in pattern["base"]:
                out.append((pattern["base"]["family"], ""))
    for rule in doc["rules"]:
        if "family" in rule:
            out.append((rule["family"], rule.get("parameter", "")))
        for pattern in rule.get("patterns", ()):
            out.append((pattern["fields"]["family"], pattern["fields"].get("parameter", "")))
    return out


def test_every_emitted_family_parameter_is_classified():
    """No (family, parameter) a rule can emit falls through to 'unknown'
    classification by accident (unknown parameters are fine: '?' rows)."""
    pairs = [(d["family"], d["parameter"]) for d in det.scan(str(C_APP), _never)]
    pairs += [(f, p) for _, _, expected in POSITIVE for _, f, p, _ in expected]
    pairs += _table_families()
    for family, parameter in pairs:
        classical, _ = scanner._classify(family, parameter)
        assert classical != "unknown", (family, parameter)


NEGATIVE = {
    "comments": OSSL + "// EVP_md5();\n/* RSA_generate_key_ex(rsa, 512, e, NULL); */\n"
                       "// continued \\\nEVP_sha1();\n",
    "project function with a crypto-like name": OSSL + "int my_md5(void);\nvoid f(void) { my_md5(); Md5(); md5(x); }\n",
    "member, namespace and message calls": OSSL + "void f(void) { obj.MD5(x); p->SHA1(x); ns::MD5(x); "
                                                  "std::vector<int>::SHA256(x); [self MD5:x]; }\n",
    "declarations": OSSL + "const EVP_MD *EVP_md5(void);\nunsigned char *MD5(const unsigned char *d, size_t n, "
                           "unsigned char *md);\nint RAND_bytes(unsigned char *buf, int num);\n"
                           "static inline const EVP_CIPHER *EVP_rc4(void) { return 0; }\n",
    "no library header": "void f(void) { EVP_md5(); MD5(b, n, o); crypto_secretbox_easy(c, m, n, nn, k); }\n",
    "header names that only look like a library": '#include "myopenssl.h"\n#include <sodium_compat.h>\n'
                                                   '#include <libmbedtls.h>\n'
                                                   "void f(void) { EVP_md5(); crypto_box_keypair(p, s); "
                                                   "mbedtls_md5_init(&c); }\n",
    "strings and raw strings": OSSL + 'void f(void) { const char *a = "EVP_md5()";\n'
                                      'const char *b = R"x(EVP_sha1(); MD5(d, n, o); "quoted")x";\n'
                                      'const char *c = u8"RC4_set_key(k, 16, d)"; char d = \'"\'; }\n',
    "non-literal algorithm names": OSSL + "void f(void) { EVP_get_digestbyname(name); "
                                          "EVP_PKEY_CTX_new_from_name(NULL, alg, NULL); "
                                          "SSL_CTX_set_min_proto_version(ctx, v); "
                                          "SSL_CTX_set_cipher_list(ctx, list); EVP_PKEY_CTX_new_id(id, NULL); }\n",
    "reassigned constant": OSSL + 'const char *a = "md5";\nvoid f(void) { a = pick(); EVP_get_digestbyname(a); }\n',
    "names outside the vocabulary": OSSL + 'void f(void) { EVP_get_digestbyname("sm3"); EVP_camellia_128_cbc(); '
                                           'EVP_md_null(); EVP_sm4_cbc(); EVP_MD_CTX_new(); '
                                           'SSL_CTX_set_cipher_list(ctx, "HIGH:!aNULL:!MD5:!RC4:!3DES"); }\n',
    "not a CSPRNG and not pinned": OSSL + "void f(void) { RAND_pseudo_bytes(b, 8); SSL_CTX_new(TLS_method()); "
                                          "SSL_CTX_new(SSLv23_method()); }\n",
    "uppercase sodium constants are not calls": SODIUM + "unsigned char k[crypto_secretbox_KEYBYTES];\n",
}


@pytest.mark.parametrize("source", NEGATIVE.values(), ids=NEGATIVE.keys())
def test_negative(tmp_path, source):
    assert _scan_src(tmp_path, source) == set()


def test_ec_key_used_for_key_agreement_is_ecdh(tmp_path):
    """An EC key is ECDH when a key-agreement call is in its function; a
    file that also signs keeps its other EC keys as ECDSA."""
    source = (OSSL + "void tmp(SSL_CTX *ctx) {\n EC_KEY *e = EC_KEY_new_by_curve_name(NID_secp384r1);\n"
              " SSL_CTX_set_tmp_ecdh(ctx, e);\n}\n"
              "void cert(EVP_PKEY_CTX *c, X509 *x, EVP_PKEY *p) {\n"
              " EVP_PKEY_CTX_set_ec_paramgen_curve_nid(c, NID_X9_62_prime256v1);\n X509_sign(x, p, NULL);\n}\n")
    found = det.detect_source(source, "a.c")
    assert {(d["line"], d["family"], d["primitive"], d["parameter"]) for d in found} == {
        (4, "ECDH", "key-agree", "P-384"), (8, "ECDSA", "signature", "P-256")}


@pytest.mark.parametrize("body,expected", [
    # No key agreement anywhere: an EC key stays ECDSA.
    ("EC_KEY_new_by_curve_name(NID_secp384r1);", {("ZCB-CC-0009", "ECDSA", "P-384", "")}),
    # Agreement in another function of a file that signs: the key stays ECDSA.
    ("EC_KEY_new_by_curve_name(NID_secp384r1);\n}\nvoid g(void) {\nECDH_compute_key(o, n, p, k, 0);\n"
     "EVP_DigestSignInit(m, NULL, NULL, NULL, k);",
     {("ZCB-CC-0009", "ECDSA", "P-384", ""), ("ZCB-CC-0066", "ECDH", "", "")}),
    # No key-agreement family in the file, or two of them: EVP_PKEY_derive is not reported.
    ("EVP_PKEY_derive(ctx, out, &n);", set()),
    ('EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);\nEVP_PKEY_CTX_new_from_name(NULL, "DH", NULL);\n'
     "EVP_PKEY_derive(ctx, out, &n);",
     {("ZCB-CC-0012", "X25519", "", ""), ("ZCB-CC-0011", "DH", "", "")}),
    ("EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);\nEVP_PKEY_derive(ctx, out, &n);",
     {("ZCB-CC-0012", "X25519", "", ""), ("ZCB-CC-0067", "X25519", "", "")}),
])
def test_key_agreement_scope(tmp_path, body, expected):
    assert _scan_src(tmp_path, _fn(OSSL, body)) == expected


def test_if_zero_blocks_are_read_as_code(tmp_path):
    """The preprocessor is not run: both branches of #if/#else, and #if 0 blocks, count."""
    source = OSSL + "void f(void) {\n#if 0\n  EVP_md5();\n#else\n  EVP_sha1();\n#endif\n}\n"
    assert _scan_src(tmp_path, source) == {("ZCB-CC-0001", "MD5", "", ""), ("ZCB-CC-0001", "SHA-1", "", "")}


@pytest.mark.parametrize("arg,parameter", [
    ("1024", "1024"), ("1'024", "1024"), ("0x400", "1024"), ("0x400UL", "1024"), ("02000", "1024"),
    ("0b10000000000", "1024"), ("1024u", "1024"), ("(1024)", "1024"), ("(int)1024", "1024"), ("BITS", "1024"),
    ("CBITS", "1024"), ("ALIAS", "1024"), ("bits", ""), ("1024.0", ""), ("-1", ""), ("99999999", ""), ("1024 * 2", ""),
    ('"1024"', ""), ("MUTATED", ""), ("TWICE", ""),
])
def test_key_size_literal_vs_non_literal(tmp_path, arg, parameter):
    source = (OSSL + "#define BITS 1024\n#define ALIAS (BITS)\n#define TWICE 1024\n#define TWICE 2048\n"
              "static const int CBITS = 1024;\nint MUTATED = 1024;\n"
              f"void f(void) {{ MUTATED += 1; RSA_generate_key_ex(rsa, {arg}, e, NULL); }}\n")
    assert _scan_src(tmp_path, source) == {("ZCB-CC-0008", "RSA", parameter, "")}


def test_string_literals_decode_and_concatenate(tmp_path):
    source = (OSSL + '#define GROUPS "X25519MLKEM768:" \\\n    "ffdhe3072"\n'
              'static const char ALG[] = "\\x6d\\x64\\x35";\n'
              "void f(void) {\n  SSL_CTX_set1_groups_list(ctx, GROUPS);\n  EVP_get_digestbyname(ALG);\n"
              '  EVP_get_digestbyname(L"SHA" "1");\n  EVP_MD_fetch(NULL, R"(SHA-256)", NULL);\n}\n')
    assert _scan_src(tmp_path, source) == {
        ("ZCB-CC-0025", "Hybrid-KEM", "X25519MLKEM768", ""), ("ZCB-CC-0025", "DH", "3072", ""),
        ("ZCB-CC-0003", "MD5", "", ""), ("ZCB-CC-0003", "SHA-1", "", ""), ("ZCB-CC-0003", "SHA-2", "256", "")}


def test_lexer_includes_defines_and_lines():
    src = ("/* a\n b */ #  include <openssl/evp.h>\n# import \"x/y.h\" // c\n#include_next <z.h>\n"
           "#define FN(a) EVP_md5()\n#define K \\\n  2048\n#include MACRO_HEADER\n"
           'const char *r = R"d(\n)d";\nint x = 1\'0;\nchar c = \'a\';\nEVP_sha1();\n')
    lexed = lex(src)
    assert lexed.includes == [("openssl/evp.h", 2), ("x/y.h", 3), ("z.h", 4)]
    assert [(name, [t.value for t in body], line) for name, body, line in lexed.defines] == [("K", ["2048"], 6)]
    values = [(t.kind, t.value, t.line) for t in lexed.tokens]
    assert ("ident", "EVP_md5", 5) in values and ("ident", "FN", 5) not in values
    assert ("string", "\n", 9) in values and ("number", "10", 11) in values and ("char", "a", 12) in values
    assert values[-4:] == [("ident", "EVP_sha1", 13), ("punct", "(", 13), ("punct", ")", 13), ("punct", ";", 13)]
    assert not any(t.kind == "template" for t in lexed.tokens)


def test_detection_line_numbers_survive_multiline_tokens():
    source = (OSSL + "/* one\n two */\nconst char *s = \"a\\\nb\";\nconst char *r = R\"(x\ny)\";\n"
              "// c \\\n continued\nvoid f(void) { EVP_md5(); }\n")
    assert [d["line"] for d in det.detect_source(source, "a.c")] == [11]


def test_output_carries_no_source_text(tmp_path):
    _write(tmp_path, "a.c", OSSL + 'void f(void) {\n  EVP_get_digestbyname("TOPSECRET");\n'
                                   '  SSL_CTX_set_cipher_list(ctx, "TOPSECRET-SUITE:RC4-SHA");\n'
                                   '  HMAC(EVP_sha256(), "TOPSECRETKEY", 12, d, n, o, &ol);\n'
                                   '  EVP_KEM_fetch(NULL, "TOPSECRETALG", NULL);\n}\n')
    found = det.scan(str(tmp_path), _never)
    assert {(d["family"], d["parameter"]) for d in found} == {("RC4", ""), ("HMAC", "SHA-256")}
    assert "TOPSECRET" not in json.dumps(found)


def test_fixture_c_app_full_set():
    stats: dict = {}
    found = det.scan(str(C_APP), _never, stats)
    assert all(d["detector"] == "zagware:c" and set(d) == {
        "asset_type", "primitive", "family", "parameter", "mode", "oid", "file_path", "line", "rule_id",
        "evidence", "detector"} for d in found)
    assert [(d["file_path"], d["line"], d["rule_id"], d["asset_type"], d["primitive"], d["family"], d["parameter"],
             d["mode"]) for d in found] == [
        ("src/box.c", 5, "ZCB-CC-0036", "algorithm", "drbg", "CSPRNG", "", ""),
        ("src/box.c", 6, "ZCB-CC-0027", "algorithm", "ae", "XSalsa20-Poly1305", "256", ""),
        ("src/box.c", 10, "ZCB-CC-0029", "algorithm", "signature", "EdDSA", "Ed25519", ""),
        ("src/box.c", 11, "ZCB-CC-0031", "algorithm", "kdf", "Argon2", "", ""),
        ("src/hash.m", 7, "ZCB-CC-0060", "algorithm", "hash", "MD5", "", ""),
        ("src/hash.m", 8, "ZCB-CC-0061", "algorithm", "block-cipher", "AES", "", "ecb"),
        ("src/legacy.c", 7, "ZCB-CC-0001", "algorithm", "hash", "MD5", "", ""),
        ("src/legacy.c", 12, "ZCB-CC-0002", "algorithm", "block-cipher", "3DES", "", "cbc"),
        ("src/legacy.c", 13, "ZCB-CC-0008", "algorithm", "pke", "RSA", "1024", ""),
        ("src/legacy.c", 14, "ZCB-CC-0024", "protocol", "other", "TLS", "1.0", ""),
        ("src/modern.cpp", 11, "ZCB-CC-0002", "algorithm", "ae", "AES", "256", "gcm"),
        ("src/modern.cpp", 12, "ZCB-CC-0011", "algorithm", "kem", "ML-KEM", "768", ""),
        ("src/modern.cpp", 13, "ZCB-CC-0025", "algorithm", "kem", "Hybrid-KEM", "X25519MLKEM768", ""),
        ("src/modern.cpp", 13, "ZCB-CC-0025", "algorithm", "key-agree", "X25519", "", ""),
        ("src/modern.cpp", 14, "ZCB-CC-0024", "protocol", "other", "TLS", "1.3", ""),
        ("src/modern.cpp", 15, "ZCB-CC-0017", "algorithm", "kdf", "PBKDF2", "SHA-256", ""),
        ("src/tls_mbed.c", 6, "ZCB-CC-0037", "algorithm", "hash", "MD5", "", ""),
        ("src/tls_mbed.c", 7, "ZCB-CC-0049", "algorithm", "pke", "RSA", "1024", ""),
        ("src/tls_mbed.c", 8, "ZCB-CC-0053", "protocol", "other", "TLS", "1.2", ""),
        ("src/win.c", 6, "ZCB-CC-0056", "algorithm", "mac", "HMAC", "SHA-1", ""),
        ("src/win.c", 7, "ZCB-CC-0058", "algorithm", "stream-cipher", "RC4", "", ""),
    ]
    assert {d["evidence"] for d in found if d["file_path"] == "src/legacy.c"} == {
        "EVP_md5", "EVP_des_ede3_cbc", "RSA_generate_key_ex", "SSL_CTX_set_min_proto_version"}
    # include/app/crypto_util.h only declares; src/no_include.c reaches no crypto
    # header; docs/notes.txt is not C.
    assert stats == {"files_seen": 8, "files_parsed": 7, "files_skipped": 0, "files_prefiltered": 1}


def test_classification_of_fixture_findings():
    found = {(d["file_path"], d["line"], d["family"]): scanner._cbom_from_detection(d)
             for d in det.scan(str(C_APP), _never)}
    assert found[("src/legacy.c", 7, "MD5")]["severity"] == "HIGH"
    assert found[("src/modern.cpp", 12, "ML-KEM")]["quantum_status"] == "resistant"
    assert found[("src/win.c", 6, "HMAC")]["severity"] == "MEDIUM"


@pytest.mark.parametrize("files,expected", [
    ({"inc/wrap.h": "#include <openssl/evp.h>\n", "src/a.c": '#include "../inc/wrap.h"\nvoid f(void) { EVP_md5(); }\n'},
     [("src/a.c", "MD5")]),
    ({"lib/include/proj/wrap.hpp": "#include <sodium.h>\n",
      "src/a.cc": "#include <proj/wrap.hpp>\nvoid f() { randombytes_buf(b, 8); }\n"}, [("src/a.cc", "CSPRNG")]),
    ({"a.h": '#include "b.h"\n', "b.h": '#include "a.h"\n#include <openssl/ssl.h>\n',
      "main.c": '#include "a.h"\nvoid f(void) { SSL_CTX_new(TLSv1_method()); }\n'}, [("main.c", "TLS")]),
    ({**{f"p{i}/config.h": "#include <openssl/evp.h>\n" for i in range(9)},
      "main.c": '#include "config.h"\nvoid f(void) { EVP_md5(); }\n'}, []),
    ({"wrap.h": "#include <openssl/evp.h>\n", "main.c": "void f(void) { EVP_md5(); }\n"}, []),
])
def test_libraries_reached_through_tree_headers(tmp_path, files, expected):
    for rel, source in files.items():
        _write(tmp_path, rel, source)
    assert [(d["file_path"], d["family"]) for d in det.scan(str(tmp_path), _never)] == expected


def test_file_selection(tmp_path):
    md5 = OSSL + "void f(void) { EVP_md5(); }\n"
    names = ("a.c", "b.H", "c.cc", "d.cpp", "e.cxx", "f.c++", "g.hh", "h.hpp", "i.hxx", "j.inl", "k.m", "l.mm",
             "m.cs", "n.txt", "o.py", "p.java")
    for name in names:
        _write(tmp_path, name, md5)
    found = det.scan(str(tmp_path), _never)
    assert [d["file_path"] for d in found] == list(names[:12])


def test_prefilter_skips_files_without_crypto(tmp_path):
    _write(tmp_path, "a.c", "#include <stdio.h>\nint main(void) { puts(\"md5\"); }\n")
    _write(tmp_path, "b.c", OSSL + "void f(void) { EVP_sha1(); }\n")
    _write(tmp_path, "c.c", "void f(void) { EVP_sha1(); }\n")
    stats: dict = {}
    found = det.scan(str(tmp_path), _never, stats)
    assert [(d["file_path"], d["family"]) for d in found] == [("b.c", "SHA-1")]
    assert stats == {"files_seen": 3, "files_parsed": 1, "files_skipped": 0, "files_prefiltered": 2}


@pytest.mark.parametrize("source", [
    'EVP_md5("',
    "EVP_md5(",
    "EVP_md5(]",
    "RSA_generate_key_ex(rsa, , e",
    "}}}])) EVP_md5() ((([[{{",
    '#include <openssl/evp.h\n#include "unterminated\n#define\n#define (x)\n# \n#',
    'R"abcdefghijklmnopqrstuvwxyz(x)abcdefghijklmnopqrstuvwxyz" R"(unterminated',
    "/* unterminated comment EVP_md5()",
    "'\\x110000' \"\\U0010FFFF\\UFFFFFFFF\\x123456789\\777\" '\\",
    "\x00\ufffd\\",
    "SSL_CTX_set_cipher_list(ctx, \"" + "RC4:" * 10000 + "\");",
    "PKCS5_PBKDF2_HMAC(p, 1, s, 1, 1, PKCS5_PBKDF2_HMAC(p, 1, s, 1, 1, EVP_md5(), 1, o), 1, o);",
    "a = b; b = a; RSA_generate_key_ex(r, a, e, NULL); #define X X\nRSA_generate_key_ex(r, X, e, NULL);",
])
def test_malformed_input_never_raises(source):
    found = det.detect_source(source, "m.c", ["openssl"])
    assert all(d["family"] in ("MD5", "RSA", "PBKDF2") for d in found)


def test_deep_nesting_is_linear():
    depth = 20000
    source = OSSL + "HMAC(" * depth + "EVP_md5()" + ")" * depth + "\n" + "[" * depth + "]" * depth
    start = time.perf_counter()
    found = det.detect_source(source, "m.c")
    assert time.perf_counter() - start < 10
    assert {(d["family"], d["parameter"]) for d in found} == {("HMAC", ""), ("HMAC", "MD5")}


def test_excluded_paths_and_git_are_pruned(tmp_path):
    md5 = OSSL + "void f(void) { EVP_md5(); }\n"
    for rel in ("src/app.c", "src/skip.c", "third_party/openssl/x.c", ".git/hooks/h.c", "docs/notes.txt"):
        _write(tmp_path, rel, md5)
    asked: list[str] = []

    def is_excluded(rel: str) -> bool:
        asked.append(rel)
        return rel == "third_party" or rel == "src/skip.c"

    found = det.scan(str(tmp_path), is_excluded)
    assert [d["file_path"] for d in found] == ["src/app.c"]
    assert "third_party" in asked and "src/skip.c" in asked
    assert not any(a.startswith((".git", "third_party/")) for a in asked)


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks unsupported")
def test_symlinks_escaping_root_are_not_read(tmp_path, monkeypatch):
    outside = tmp_path / "outside"
    _write(outside, "secret.c", OSSL + "void f(void) { EVP_md5(); }\n")
    repo = tmp_path / "repo"
    _write(repo, "ok.c", OSSL + "void f(void) { EVP_sha1(); }\n")
    os.symlink(outside / "secret.c", repo / "link.c")
    os.symlink(outside, repo / "linkdir")
    read: list[str] = []
    import zagware_cbom.common as common
    real_read = common.read_regular
    monkeypatch.setattr(common, "read_regular", lambda p: read.append(p) or real_read(p))
    found = det.scan(str(repo), _never)
    assert [(d["file_path"], d["family"]) for d in found] == [("ok.c", "SHA-1")]
    assert read == [str(repo / "ok.c")]


def test_oversized_files_are_skipped(tmp_path):
    _write(tmp_path, "big.c", OSSL + "void f(void) { EVP_md5(); }\n" + "//" * det.MAX_FILE_BYTES)
    stats: dict = {}
    assert det.scan(str(tmp_path), _never, stats) == []
    assert stats["files_skipped"] == 1


def test_output_is_deterministic_and_sorted(tmp_path):
    for name in ("b.c", "a.cpp", "c/z.h"):
        _write(tmp_path, name, OSSL + "void f(void) {\n  EVP_md5();\n  SSL_CTX_set1_groups_list(c, \"P-384:X25519\");\n}\n")
    first = det.scan(str(tmp_path), _never)
    assert first == det.scan(str(tmp_path), _never)
    keys = [(d["file_path"], d["line"], d["rule_id"]) for d in first]
    assert keys == sorted(keys)
    assert [d["file_path"] for d in first[::3]] == ["a.cpp", "b.c", "c/z.h"]


def _load_rules_from(tmp_path: Path, monkeypatch, doc: dict) -> None:
    path = tmp_path / "c.json"
    path.write_text(json.dumps(doc))
    monkeypatch.setattr(det, "_RULES_PATH", path)
    det._Rules()


def _rule(doc: dict, rid: str) -> dict:
    return next(r for r in doc["rules"] if r["id"] == rid)


@pytest.mark.parametrize("mutate,message", [
    (lambda d: d["rules"].append(copy.deepcopy(d["rules"][0])), "duplicate rule id"),
    (lambda d: d["rules"][0].update(id="ZCB-JS-0001"), "ZCB-CC-NNNN"),
    (lambda d: _rule(d, "ZCB-CC-0021").update(family="Rot13"), "family not in vocabulary"),
    (lambda d: _rule(d, "ZCB-CC-0021").update(primitive="magic"), "primitive not recognised"),
    (lambda d: _rule(d, "ZCB-CC-0021").update(asset_type="secret"), "asset_type not recognised"),
    (lambda d: _rule(d, "ZCB-CC-0021").update(libraries=["gnutls"]), "known libraries"),
    (lambda d: _rule(d, "ZCB-CC-0022").update(symbols=["EVP_PBE_scrypt"]), "matched by"),
    (lambda d: _rule(d, "ZCB-CC-0003")["args"][0].update(tables=["nope"]), "unknown table"),
    (lambda d: _rule(d, "ZCB-CC-0005")["symbols"].append("MD6"), "resolve through table"),
    (lambda d: _rule(d, "ZCB-CC-0027")["patterns"][0].update(regex="crypto_secretbox_.*"), "finite"),
    (lambda d: _rule(d, "ZCB-CC-0010")["args"][1].update(when_family=["Rot13"]), "when_family"),
    (lambda d: d["tables"]["digest"]["strings"].update({"SHA-1": "sha1"}), "not normalised"),
    (lambda d: d["tables"]["digest"]["entries"]["md5"].update(family="MD6"), "family not in vocabulary"),
    (lambda d: d["tables"]["cipher"]["patterns"][0].update(regex="aes(128)"), "groups"),
    (lambda d: d["tables"]["openssl_digest_fn"].update(entries_from="zzz"), "earlier table"),
])
def test_rules_file_validation(tmp_path, monkeypatch, mutate, message):
    doc = json.loads(RULES_FILE.read_text())
    mutate(doc)
    with pytest.raises(ValueError, match=message):
        _load_rules_from(tmp_path, monkeypatch, doc)
