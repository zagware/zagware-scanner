"""Phase 3 JavaScript/TypeScript CBOM detector (docs/specs/cbom.md §7 Phase 3):
rules are data (src/zagware_cbom/rules/js.json); every rule id has a positive
case here and the coverage guard below fails when a rule is added without one."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import textwrap
from pathlib import Path

import pytest

import scanner
from zagware_cbom import js_detector as det

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_FILE = REPO_ROOT / "src" / "zagware_cbom" / "rules" / "js.json"
JS_APP = Path(__file__).resolve().parent / "fixtures" / "cbom" / "js-app"

REQ = "const crypto = require('crypto');\n"
FORGE = "const forge = require('node-forge');\n"
CJS = "import CryptoJS from 'crypto-js';\n"


def _never(_path: str) -> bool:
    return False


def _write(root: Path, rel: str, source: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(source))
    return path


def _scan_src(tmp_path: Path, source: str, name: str = "m.js") -> set[tuple[str, str, str, str]]:
    _write(tmp_path, name, source)
    return {(d["rule_id"], d["family"], d["parameter"], d["mode"]) for d in det.scan(str(tmp_path), _never)}


# (source, expected {(rule_id, family, parameter, mode)}); the source must
# produce exactly the expected set.
POSITIVE: list[tuple[str, set[tuple[str, str, str, str]]]] = [
    (REQ + "crypto.createHash('md5');\ncrypto.createHash('SHA512-256');\ncrypto.hash('sha3-384', d);\n"
     "crypto.createHash(alg);\ncrypto.createHash('attacker-text');\n",
     {("ZCB-JS-0001", "MD5", "", ""), ("ZCB-JS-0001", "SHA-2", "256", ""), ("ZCB-JS-0001", "SHA-3", "384", "")}),
    ("const { createHmac } = require('node:crypto');\ncreateHmac('sha1', k);\ncreateHmac(alg, k);\n",
     {("ZCB-JS-0002", "HMAC", "SHA-1", ""), ("ZCB-JS-0002", "HMAC", "", "")}),
    (REQ + "crypto.createCipheriv('aes-128-ecb', k, iv);\ncrypto.createDecipheriv('aes256', k, iv);\n"
     "crypto.createCipher('des-ede3', p);\ncrypto.createCipheriv('id-aes128-GCM', k, iv);\n"
     "crypto.createCipheriv('bf-cbc', k, iv);\ncrypto.createCipheriv('chacha20-poly1305', k, iv);\n"
     "crypto.createCipheriv('rc4', k, null);\ncrypto.createCipheriv('des3', k, iv);\n"
     "crypto.createCipheriv('DES-ECB', k, null);\ncrypto.createCipheriv('camellia-128-cbc', k, iv);\n",
     {("ZCB-JS-0003", "AES", "128", "ecb"), ("ZCB-JS-0003", "AES", "256", "cbc"), ("ZCB-JS-0003", "3DES", "", "ecb"),
      ("ZCB-JS-0003", "AES", "128", "gcm"), ("ZCB-JS-0003", "Blowfish", "", "cbc"),
      ("ZCB-JS-0003", "ChaCha20-Poly1305", "256", ""), ("ZCB-JS-0003", "RC4", "", ""),
      ("ZCB-JS-0003", "3DES", "", "cbc"), ("ZCB-JS-0003", "DES", "", "ecb")}),
    (REQ + "crypto.generateKeyPair('rsa-pss', { modulusLength: 3072 }, cb);\n"
     "crypto.generateKeyPairSync('dsa', { modulusLength: 1024, divisorLength: 160 });\n"
     "crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });\ncrypto.generateKeyPairSync('ed25519');\n"
     "crypto.generateKeyPairSync('x448');\ncrypto.generateKeyPairSync('dh', { group: 'modp2' });\n"
     "crypto.generateKeyPairSync('dh', { primeLength: 2048 });\ncrypto.generateKeyPairSync('rsa', opts);\n",
     {("ZCB-JS-0004", "RSA", "3072", ""), ("ZCB-JS-0004", "DSA", "1024", ""), ("ZCB-JS-0004", "ECDSA", "secp256k1", ""),
      ("ZCB-JS-0004", "EdDSA", "Ed25519", ""), ("ZCB-JS-0004", "X448", "", ""), ("ZCB-JS-0004", "DH", "1024", ""),
      ("ZCB-JS-0004", "DH", "2048", ""), ("ZCB-JS-0004", "RSA", "", "")}),
    (REQ + "crypto.generateKeyPairSync('rsa-pss', { modulusLength: 2048, hashAlgorithm: 'sha1' });\n",
     {("ZCB-JS-0004", "RSA", "2048", ""), ("ZCB-JS-0005", "SHA-1", "", "")}),
    (REQ + "crypto.generateKeySync('aes', { length: 128 });\ncrypto.generateKey('hmac', { length: 512 }, cb);\n",
     {("ZCB-JS-0006", "AES", "128", ""), ("ZCB-JS-0006", "HMAC", "", "")}),
    (REQ + "crypto.createSign('RSA-SHA1');\ncrypto.createVerify('sha256');\ncrypto.sign('sha384', d, k);\n"
     "crypto.sign(null, d, k);\ncrypto.createSign('ecdsa-with-SHA256');\n",
     {("ZCB-JS-0007", "SHA-1", "", ""), ("ZCB-JS-0008", "RSA", "", ""), ("ZCB-JS-0007", "SHA-2", "256", ""),
      ("ZCB-JS-0007", "SHA-2", "384", ""), ("ZCB-JS-0008", "ECDSA", "", "")}),
    (REQ + "crypto.pbkdf2Sync(p, s, 1000, 32, 'md5');\ncrypto.pbkdf2(p, s, 1, 32, 'sha512', cb);\n",
     {("ZCB-JS-0009", "PBKDF2", "MD5", ""), ("ZCB-JS-0009", "PBKDF2", "SHA-512", "")}),
    (REQ + "crypto.scryptSync(p, s, 64);\n", {("ZCB-JS-0010", "scrypt", "", "")}),
    (REQ + "crypto.hkdfSync('sha256', ikm, salt, info, 32);\n", {("ZCB-JS-0011", "HKDF", "SHA-256", "")}),
    ("import { randomBytes, randomUUID } from 'crypto';\nrandomBytes(16);\nrandomUUID();\n"
     "self.crypto.getRandomValues(buf);\n", {("ZCB-JS-0012", "CSPRNG", "", "")}),
    (REQ + "crypto.createECDH('prime256v1');\n", {("ZCB-JS-0013", "ECDH", "P-256", "")}),
    (REQ + "crypto.createDiffieHellman(1024);\ncrypto.createDiffieHellman(primeHex, 'hex');\n",
     {("ZCB-JS-0014", "DH", "1024", ""), ("ZCB-JS-0014", "DH", "", "")}),
    (REQ + "crypto.getDiffieHellman('modp14');\ncrypto.createDiffieHellmanGroup('modp1');\n",
     {("ZCB-JS-0015", "DH", "2048", ""), ("ZCB-JS-0015", "DH", "768", "")}),
    ("const tls = require('tls');\ntls.createSecureContext({ minVersion: 'TLSv1.1', maxVersion: 'TLSv1.2' });\n",
     {("ZCB-JS-0016", "TLS", "1.1", ""), ("ZCB-JS-0016", "TLS", "1.2", "")}),
    ("const https = require('https');\nhttps.request({ secureProtocol: 'TLSv1_method' });\n"
     "new https.Agent({ 'secureProtocol': 'SSLv3_method' });\nhttps.request({ secureProtocol: 'TLS_method' });\n",
     {("ZCB-JS-0017", "TLS", "1.0", ""), ("ZCB-JS-0017", "SSL", "3", "")}),
    ("import tls from 'node:tls';\ntls.DEFAULT_MIN_VERSION = 'TLSv1';\ntls.DEFAULT_MAX_VERSION = 'TLSv1.3'\nfoo()\n",
     {("ZCB-JS-0018", "TLS", "1.0", ""), ("ZCB-JS-0018", "TLS", "1.3", "")}),
    ("const { subtle } = globalThis.crypto;\nsubtle.digest('SHA-384', d);\nsubtle.digest({ name: 'SHA-1' }, d);\n",
     {("ZCB-JS-0019", "SHA-2", "384", ""), ("ZCB-JS-0019", "SHA-1", "", "")}),
    ("const s = crypto.subtle;\n"
     "s.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign']);\n"
     "s.sign({ name: 'ECDSA', hash: 'SHA-512' }, k, d);\n"
     "s.generateKey('Ed25519', true, ['sign']);\n"
     "s.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, 256);\n"
     "s.encrypt({ name: 'AES-CBC', iv }, k, d);\n"
     "s.wrapKey('raw', k, wk, 'AES-KW');\n"
     "s.unwrapKey('raw', w, k, { name: 'AES-KW' }, { name: 'AES-CTR', length: 128 }, true, ['encrypt']);\n"
     "s.importKey('spki', d, { name: 'RSASSA-PKCS1-v1_5', hash: { name: 'SHA-1' } }, true, ['verify']);\n",
     {("ZCB-JS-0020", "ECDSA", "P-384", ""), ("ZCB-JS-0020", "ECDSA", "", ""), ("ZCB-JS-0021", "SHA-2", "512", ""),
      ("ZCB-JS-0020", "EdDSA", "Ed25519", ""), ("ZCB-JS-0020", "HKDF", "SHA-256", ""), ("ZCB-JS-0020", "AES", "", "cbc"),
      ("ZCB-JS-0020", "AES", "", "kw"), ("ZCB-JS-0020", "AES", "128", "ctr"), ("ZCB-JS-0020", "RSA", "", "pkcs1v15"),
      ("ZCB-JS-0021", "SHA-1", "", "")}),
    ("import jwt from 'jsonwebtoken';\njwt.sign(p, k, { algorithm: 'RS256' });\njwt.sign(p, k, { expiresIn: '1h' });\n"
     "jwt.sign(p, k, opts);\n",
     {("ZCB-JS-0022", "RSA", "", ""), ("ZCB-JS-0022", "HMAC", "SHA-256", "")}),
    ("const { verify } = require('jsonwebtoken');\nverify(t, k, { algorithms: ['HS512', 'ES512'] });\n",
     {("ZCB-JS-0023", "HMAC", "SHA-512", ""), ("ZCB-JS-0023", "ECDSA", "P-521", "")}),
    ("import * as jose from 'jose';\nawait new jose.CompactSign(d).setProtectedHeader({ alg: 'EdDSA' }).sign(k);\n"
     "const b = new jose.SignJWT(p).setSubject('x');\nb.setProtectedHeader({ alg: 'PS256' });\n",
     {("ZCB-JS-0024", "EdDSA", "", ""), ("ZCB-JS-0024", "RSA", "", "")}),
    ("import { compactVerify } from 'jose';\ncompactVerify(j, k, { algorithms: ['none'] });\n",
     {("ZCB-JS-0025", "JWT-none", "", "")}),
    ("import { generateKeyPair, generateSecret } from 'jose';\ngenerateKeyPair('RS256');\n"
     "generateKeyPair('PS384', { modulusLength: 4096 });\ngenerateKeyPair('EdDSA', { crv: 'Ed448' });\n"
     "generateSecret('HS384');\n",
     {("ZCB-JS-0026", "RSA", "2048", ""), ("ZCB-JS-0026", "RSA", "4096", ""), ("ZCB-JS-0026", "EdDSA", "Ed448", ""),
      ("ZCB-JS-0026", "HMAC", "SHA-384", "")}),
    (FORGE + "forge.md.md5.create();\nforge.sha256.create();\nforge.md.sha384.create();\n",
     {("ZCB-JS-0027", "MD5", "", ""), ("ZCB-JS-0027", "SHA-2", "256", ""), ("ZCB-JS-0027", "SHA-2", "384", "")}),
    (FORGE + "const h = forge.hmac.create();\nh.start('md5', k);\nforge.hmac.create().start(forge.md.sha256.create(), k);\n",
     {("ZCB-JS-0028", "HMAC", "MD5", ""), ("ZCB-JS-0028", "HMAC", "SHA-256", "")}),
    (FORGE + "forge.cipher.createCipher('AES-ECB', k);\nforge.cipher.createDecipher('DES-CBC', k);\n"
     "forge.cipher.createCipher('AES-GCM', k);\n",
     {("ZCB-JS-0029", "AES", "", "ecb"), ("ZCB-JS-0029", "DES", "", "cbc"), ("ZCB-JS-0029", "AES", "", "gcm")}),
    ("const { pki } = require('node-forge');\npki.rsa.generateKeyPair({ bits: 1024, e: 0x10001 });\n"
     "pki.rsa.generateKeyPair(4096);\npki.rsa.generateKeyPair({ bits: n });\n",
     {("ZCB-JS-0030", "RSA", "1024", ""), ("ZCB-JS-0030", "RSA", "4096", ""), ("ZCB-JS-0030", "RSA", "", "")}),
    (FORGE + "forge.pki.ed25519.generateKeyPair();\n", {("ZCB-JS-0031", "EdDSA", "Ed25519", "")}),
    (FORGE + "forge.random.getBytesSync(16);\n", {("ZCB-JS-0032", "CSPRNG", "", "")}),
    (FORGE + "forge.pkcs5.pbkdf2(p, s, 1000, 16);\nforge.pkcs5.pbkdf2(p, s, 1000, 16, forge.md.sha256.create());\n"
     "forge.pkcs5.pbkdf2(p, s, 1000, 16, 'sha512');\n",
     {("ZCB-JS-0033", "PBKDF2", "SHA-1", ""), ("ZCB-JS-0033", "PBKDF2", "SHA-256", ""),
      ("ZCB-JS-0033", "PBKDF2", "SHA-512", "")}),
    ("const CryptoJS = require('crypto-js');\nCryptoJS.SHA1(m);\nCryptoJS.SHA3(m, { outputLength: 256 });\n"
     "CryptoJS.RIPEMD160(m);\nCryptoJS.algo.SHA512.create();\n",
     {("ZCB-JS-0034", "SHA-1", "", ""), ("ZCB-JS-0034", "Keccak", "256", ""), ("ZCB-JS-0034", "RIPEMD-160", "", ""),
      ("ZCB-JS-0034", "SHA-2", "512", "")}),
    ("import HmacSHA256 from 'crypto-js/hmac-sha256';\n" + CJS + "HmacSHA256(m, k);\nCryptoJS.HmacMD5(m, k);\n",
     {("ZCB-JS-0035", "HMAC", "SHA-256", ""), ("ZCB-JS-0035", "HMAC", "MD5", "")}),
    (CJS + "import ECB from 'crypto-js/mode-ecb';\nCryptoJS.TripleDES.encrypt(m, k);\n"
     "CryptoJS.DES.decrypt(c, k, { mode: CryptoJS.mode.ECB });\nCryptoJS.RC4.encrypt(m, k);\n"
     "CryptoJS.AES.encrypt(m, k, { mode: CryptoJS.mode.CTR });\nCryptoJS.Blowfish.encrypt(m, k, { mode: ECB });\n",
     {("ZCB-JS-0036", "3DES", "", "cbc"), ("ZCB-JS-0036", "DES", "", "ecb"), ("ZCB-JS-0036", "RC4", "", ""),
      ("ZCB-JS-0036", "AES", "", "ctr"), ("ZCB-JS-0036", "Blowfish", "", "ecb")}),
    (CJS + "CryptoJS.PBKDF2(p, s, { keySize: 8 });\nCryptoJS.PBKDF2(p, s, { hasher: CryptoJS.algo.SHA1 });\n",
     {("ZCB-JS-0037", "PBKDF2", "", ""), ("ZCB-JS-0037", "PBKDF2", "SHA-1", "")}),
    ("import bcrypt from 'bcrypt';\nbcrypt.genSaltSync(10);\nconst b = require('bcryptjs');\nb.compare(p, h);\n",
     {("ZCB-JS-0038", "bcrypt", "", "")}),
    # Pre-standard Keccak (Ethereum) versus FIPS 202 SHA-3, across the common packages.
    ("const { keccak256, sha3_256 } = require('js-sha3');\n"
     "import { keccak_512 } from '@noble/hashes/sha3';\n"
     "import { keccak256 as k2 } from 'ethereum-cryptography/keccak';\n"
     "import { ethers } from 'ethers';\n"
     "keccak256(m);\nsha3_256(m);\nkeccak_512(m);\nk2(m);\nethers.keccak256(m);\n",
     {("ZCB-JS-0039", "Keccak", "256", ""), ("ZCB-JS-0039", "SHA-3", "256", ""),
      ("ZCB-JS-0039", "Keccak", "512", "")}),
    # jose src/lib/jws_algorithms.ts: algorithm tables built in functions, sent to subtle.sign in another file
    ("function rsa(bits, saltLength) {\n  const name = saltLength ? 'RSA-PSS' : 'RSASSA-PKCS1-v1_5'\n"
     "  return { name, hash: `SHA-${bits}` }\n}\n"
     "function ecdsa(crv) { return { name: 'ECDSA', namedCurve: crv, hash: 'SHA-384' } }\n"
     "const HS = { name: 'HMAC', hash: 'SHA-512' }\n"
     "const KW = { name: 'AES-KW', length: 256 }\n",
     {("ZCB-JS-0040", "RSA", "", "pss"), ("ZCB-JS-0040", "RSA", "", "pkcs1v15"), ("ZCB-JS-0040", "ECDSA", "", ""),
      ("ZCB-JS-0041", "SHA-2", "384", ""), ("ZCB-JS-0040", "HMAC", "SHA-512", ""), ("ZCB-JS-0040", "AES", "256", "kw")}),
    ("async function ecdhes(pub, priv) {\n"
     "  await crypto.subtle.deriveBits({ name: pub.algorithm.name, public: pub }, priv, 256)\n"
     "  await crypto.subtle.deriveKey({ name: 'X25519', public: pub }, priv, { name: 'AES-GCM', length: 256 }, false, [])\n"
     "}\n",
     {("ZCB-JS-0042", "ECDH", "", ""), ("ZCB-JS-0042", "X25519", "", ""), ("ZCB-JS-0020", "X25519", "", ""),
      ("ZCB-JS-0020", "AES", "256", "gcm")}),
    ("const { createPrivateKey, createPublicKey, createSecretKey } = require('crypto');\n"
     "createPrivateKey({ key: pem, format: 'pem', type: 'pkcs1' });\ncreatePublicKey({ key: der, format: 'der', type: 'sec1' });\n"
     "createPrivateKey(pem);\ncreatePublicKey({ key: der, format: 'der', type: 'spki' });\ncreateSecretKey(buf);\n",
     {("ZCB-JS-0043", "RSA", "", ""), ("ZCB-JS-0043", "ECDSA", "", "")}),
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
    (REQ + "crypto.createHash('md5');\n", "MD5", "", "", "broken", "HIGH"),
    (REQ + "crypto.createCipheriv('aes-128-ecb', k, iv);\n", "AES", "128", "ecb", "broken", "HIGH"),
    (REQ + "crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });\n", "RSA", "1024", "", "broken", "HIGH"),
    ("const tls = require('tls');\ntls.connect({ minVersion: 'TLSv1' });\n", "TLS", "1.0", "", "broken", "HIGH"),
    ("import jwt from 'jsonwebtoken';\njwt.verify(t, k, { algorithms: ['none'] });\n", "JWT-none", "", "",
     "broken", "HIGH"),
    (CJS + "CryptoJS.HmacSHA1(m, k);\n", "HMAC", "SHA-1", "", "deprecated", "MEDIUM"),
])
def test_spec_acceptance_classification(source, family, parameter, mode, classical, severity):
    found = det.detect_source(source, "src/app.js", "js")
    assert [(d["family"], d["parameter"], d["mode"]) for d in found] == [(family, parameter, mode)]
    finding = scanner._cbom_from_detection(found[0])
    assert finding is not None
    assert (finding["classical_status"], finding["severity"]) == (classical, severity)
    assert finding["detector"] == "zagware:js"


def test_spec_acceptance_webcrypto_rsa_oaep():
    source = ("const { subtle } = require('node:crypto').webcrypto;\n"
              "subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, hash: 'SHA-256' }, true, ['encrypt']);\n")
    found = det.detect_source(source, "src/app.js", "js")
    assert [(d["rule_id"], d["family"], d["parameter"], d["evidence"]) for d in found] == [
        ("ZCB-JS-0020", "RSA", "2048", "subtle.generateKey"), ("ZCB-JS-0021", "SHA-2", "256", "subtle.generateKey")]
    rsa, sha = (scanner._cbom_from_detection(d) for d in found)
    assert (rsa["classical_status"], rsa["quantum_status"], rsa["severity"]) == ("acceptable", "vulnerable", "LOW")
    assert (sha["classical_status"], sha["quantum_status"], sha["severity"]) == ("acceptable", "weakened", "INFO")


def test_every_emitted_family_parameter_is_classified():
    """No (family, parameter) a rule can emit falls through to 'unknown'
    classification by accident (unknown parameters are fine: '?' rows)."""
    found = det.scan(str(JS_APP), _never)
    for _, expected in POSITIVE:
        found.extend({"family": f, "parameter": p} for _, f, p, _ in expected)
    for d in found:
        classical, _ = scanner._classify(d["family"], d["parameter"])
        assert classical != "unknown", (d["family"], d["parameter"])


NEGATIVE = {
    "comments": REQ + "// crypto.createHash('md5')\n/* crypto.createCipheriv('aes-128-ecb', k, iv) */\n",
    "regex literal": REQ + "const r = /crypto.createHash('md5')/g;\nconst q = x.split(/createHash\\('sha1'\\)/);\n",
    "template literals": REQ + "const t = `crypto.createHash('md5')`;\ncrypto.createHash(`${alg}`);\n"
                       "crypto.createCipheriv(`aes-${bits}-ecb`, k, iv);\n",
    "unbound receiver": "foo.createHash('md5');\nobj.crypto.createHash('md5');\nthis.crypto.subtle.digest('SHA-1');\n",
    "receiver bound to another module": "const foo = require('./foo');\nfoo.createHash('md5');\n"
                                        "import jwt from 'jwt-simple';\njwt.sign(p, k);\n",
    "local shadows the crypto global": "const crypto = makeCrypto();\ncrypto.createHash('md5');\n",
    "minVersion that is not a TLS version": "const tls = require('tls');\n"
                                            "tls.connect({ minVersion: '1.2.3', maxVersion: 'TLS_method' });\n",
    "TLS-looking options outside a TLS file": "const opts = { minVersion: 'TLSv1', secureProtocol: 'SSLv3_method' };\n",
    "unrelated subtle property": "const theme = getTheme();\ntheme.subtle.digest('SHA-1');\n"
                                 "styles.subtle.encrypt({ name: 'AES-CBC' });\nsubtle.digest('SHA-1');\n",
    "attribute merely containing a rule symbol": REQ + "crypto.createHashes('md5');\ncrypto.createHash.call(x, 'md5');\n",
    "spread hides the argument": REQ + "crypto.createHash(...args);\ncrypto.generateKeyPairSync(...a);\n",
    "objects named like an algorithm but not algorithm objects": (
        "const a = { name: 'HMAC' };\nconst b = { name: 'ECDSA', title: 'x' };\nconst c = { name: 'Alice', length: 3 };\n"
        "const d = { name: algName, hash: 'SHA-256' };\nconst e = { name: `ML-DSA-${n}`, hash: 'SHA-256' };\n"),
    "deriveBits without a public key member": "crypto.subtle.deriveBits({ name: alg, salt, info }, k, 256);\n",
    "a let assigned twice in different scopes is not a table": (
        "function f() { let a = { name: 'AES-GCM' } }\nfunction g(k) { let a; crypto.subtle.encrypt(a, k, d) }\n"),
}


@pytest.mark.parametrize("source", NEGATIVE.values(), ids=NEGATIVE.keys())
def test_negative(tmp_path, source):
    assert _scan_src(tmp_path, source) == set()


MD5 = {("ZCB-JS-0001", "MD5", "", "")}
BINDINGS = {
    "require": (REQ + "crypto.createHash('md5');\n", "m.js", MD5),
    "destructuring with rename": (
        "const { createHash: h, webcrypto } = require('node:crypto');\nh('md5');\n"
        "webcrypto.subtle.digest('SHA-256', d);\n", "m.js", MD5 | {("ZCB-JS-0019", "SHA-2", "256", "")}),
    "direct require call": ("require('crypto').createHash('md5');\n", "m.cjs", MD5),
    "import default": ("import crypto from 'crypto';\ncrypto.createHash('md5');\n", "m.mjs", MD5),
    "import namespace": ("import * as c from 'node:crypto';\nc.createHash('md5');\n", "m.mjs", MD5),
    "import named as": ("import { createHash as ch } from 'crypto';\nch('md5');\n", "m.mjs", MD5),
    "import default and named": (
        "import jwt, { verify } from 'jsonwebtoken';\nverify(t, k, { algorithms: ['none'] });\n"
        "jwt.sign(p, k, { algorithm: 'HS384' });\n", "m.mjs",
        {("ZCB-JS-0023", "JWT-none", "", ""), ("ZCB-JS-0022", "HMAC", "SHA-384", "")}),
    "TS import = require": ("import c = require('crypto');\nc.createHash('md5');\n", "m.ts", MD5),
    "TS type-only import binds nothing": (
        "import type { Hash } from 'crypto';\nimport { type KeyObject, createHash } from 'crypto';\n"
        "createHash('md5');\n", "m.ts", MD5),
    "dynamic import": ("const c = await import('node:crypto');\nc.createHash('md5');\n", "m.mjs", MD5),
    "alias of window.crypto.subtle": ("const s = window.crypto.subtle;\ns.digest('MD5', d);\n", "m.js",
                                      {("ZCB-JS-0019", "MD5", "", "")}),
    "const literal argument": ("const ALG = 'aes-256-ecb';\nconst c = require('crypto');\nc.createCipheriv(ALG, k, iv);\n",
                               "m.js", {("ZCB-JS-0003", "AES", "256", "ecb")}),
    "const algorithm object": ("const params = { name: 'AES-GCM', length: 128 } as const;\n"
                               "crypto.subtle.generateKey(params, true, ['encrypt']);\n", "m.ts",
                               {("ZCB-JS-0020", "AES", "128", "gcm")}),
    "TS annotated declaration": ("const c: typeof import('crypto') = require('crypto');\nc.createHash('md5' as string);\n",
                                 "m.ts", MD5),
    "TS generic call": ("import { jwtVerify } from 'jose';\njwtVerify<Payload>(t, k, { algorithms: ['RS256'] });\n",
                        "m.ts", {("ZCB-JS-0025", "RSA", "", "")}),
    "optional chaining and brackets": ("globalThis.crypto?.subtle['digest']('SHA-1', d);\n", "m.js",
                                       {("ZCB-JS-0019", "SHA-1", "", "")}),
    "crypto-js subpath default import": ("import AES from 'crypto-js/aes';\nAES.encrypt(m, k);\n", "m.tsx",
                                         {("ZCB-JS-0036", "AES", "", "cbc")}),
    # same-file algorithm tables reaching a call (reported at the call)
    "switch filling a let": (
        "let algorithm\nswitch (alg) {\n  case 'A128KW': algorithm = { name: 'AES-KW', length: 128 }; break\n"
        "  case 'HS256': algorithm = { name: 'HMAC', hash: 'SHA-256' }; break\n}\n"
        "crypto.subtle.generateKey(algorithm, false, usages);\n", "m.ts",
        {("ZCB-JS-0020", "AES", "128", "kw"), ("ZCB-JS-0020", "HMAC", "SHA-256", "")}),
    "function returning algorithm objects": (
        "function subtleAlg(alg) {\n  switch (alg) {\n    case 'RS256': return { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }\n"
        "    case 'EdDSA': return { name: 'Ed25519' }\n  }\n}\n"
        "const verify = (alg, k, s, d) => crypto.subtle.verify(subtleAlg(alg), k, s, d)\n", "m.ts",
        {("ZCB-JS-0020", "RSA", "", "pkcs1v15"), ("ZCB-JS-0021", "SHA-2", "256", ""),
         ("ZCB-JS-0020", "EdDSA", "Ed25519", "")}),
    "object table indexed by the alg": (
        "const ALGS = {\n  ES256: { name: 'ECDSA', hash: 'SHA-256' },\n  PS512: { name: 'RSA-PSS', saltLength: 64 },\n}\n"
        "crypto.subtle.sign(ALGS[alg], k, d);\ncrypto.subtle.sign(ALGS.ES256, k, d);\n", "m.js",
        {("ZCB-JS-0020", "ECDSA", "", ""), ("ZCB-JS-0021", "SHA-2", "256", ""), ("ZCB-JS-0020", "RSA", "", "pss")}),
    "ternary and arrow-function table": (
        "const hashFor = (bits) => bits === 1 ? 'sha1' : 'sha256'\nconst c = require('crypto');\n"
        "c.createHash(hashFor(n));\nc.createHash(fast ? 'md5' : 'sha512');\n", "m.js",
        {("ZCB-JS-0001", "SHA-1", "", ""), ("ZCB-JS-0001", "SHA-2", "256", ""), ("ZCB-JS-0001", "MD5", "", ""),
         ("ZCB-JS-0001", "SHA-2", "512", "")}),
}


@pytest.mark.parametrize("source,name,expected", BINDINGS.values(), ids=BINDINGS.keys())
def test_binding_forms(tmp_path, source, name, expected):
    assert _scan_src(tmp_path, source, name) == expected


@pytest.mark.parametrize("arg,parameter", [
    ("1024", "1024"), ("0x400", "1024"), ("2_048", "2048"), ("n", ""), ("'2048'", ""), ("99999999", ""), ("-1", ""),
    ("1024 * 2", ""), ("`${n}`", ""),
])
def test_key_size_literal_vs_non_literal(tmp_path, arg, parameter):
    source = REQ + f"crypto.generateKeyPairSync('rsa', {{ modulusLength: {arg} }});\n"
    assert _scan_src(tmp_path, source) == {("ZCB-JS-0004", "RSA", parameter, "")}


def test_output_carries_no_source_text(tmp_path):
    _write(tmp_path, "m.js", (
        REQ + "import jwt from 'jsonwebtoken';\n"
        "crypto.createCipheriv('aes-256-gcm', Buffer.from('TOPSECRETKEYBYTES0123456789abcdef'), iv);\n"
        "jwt.verify(t, 'TOPSECRETHMACKEY', { algorithms: ['TOPSECRETALG', 'HS512'] });\n"
        "crypto.createHash('TOPSECRETDIGEST');\n"))
    found = det.scan(str(tmp_path), _never)
    assert {(d["family"], d["parameter"]) for d in found} == {("AES", "256"), ("HMAC", "SHA-512")}
    assert "TOPSECRET" not in json.dumps(found)


def test_fixture_js_app_full_set():
    stats: dict = {}
    found = det.scan(str(JS_APP), _never, stats)
    assert all(d["detector"] == "zagware:js" and set(d) == {
        "asset_type", "primitive", "family", "parameter", "mode", "oid", "file_path", "line", "rule_id",
        "evidence", "detector"} for d in found)
    assert [(d["file_path"], d["line"], d["rule_id"], d["asset_type"], d["primitive"], d["family"], d["parameter"],
             d["mode"]) for d in found] == [
        ("src/server.js", 9, "ZCB-JS-0001", "algorithm", "hash", "MD5", "", ""),
        ("src/server.js", 13, "ZCB-JS-0003", "algorithm", "block-cipher", "AES", "128", "ecb"),
        ("src/server.js", 17, "ZCB-JS-0004", "algorithm", "pke", "RSA", "1024", ""),
        ("src/server.js", 19, "ZCB-JS-0016", "protocol", "other", "TLS", "1.0", ""),
        ("src/server.js", 19, "ZCB-JS-0016", "protocol", "other", "TLS", "1.3", ""),
        ("src/server.js", 22, "ZCB-JS-0022", "algorithm", "mac", "HMAC", "SHA-256", ""),
        ("src/server.js", 26, "ZCB-JS-0023", "algorithm", "other", "JWT-none", "", ""),
        ("src/server.js", 26, "ZCB-JS-0023", "algorithm", "signature", "RSA", "", ""),
        ("src/server.js", 30, "ZCB-JS-0038", "algorithm", "kdf", "bcrypt", "", ""),
        ("src/token.ts", 14, "ZCB-JS-0002", "algorithm", "mac", "HMAC", "SHA-256", ""),
        ("src/token.ts", 17, "ZCB-JS-0004", "algorithm", "signature", "ECDSA", "P-256", ""),
        ("src/token.ts", 20, "ZCB-JS-0012", "algorithm", "drbg", "CSPRNG", "", ""),
        ("src/token.ts", 21, "ZCB-JS-0003", "algorithm", "block-cipher", "3DES", "", "cbc"),
        ("src/token.ts", 26, "ZCB-JS-0024", "algorithm", "signature", "ECDSA", "P-256", ""),
        ("src/token.ts", 30, "ZCB-JS-0025", "algorithm", "mac", "HMAC", "SHA-256", ""),
        ("src/token.ts", 35, "ZCB-JS-0027", "algorithm", "hash", "SHA-1", "", ""),
        ("src/token.ts", 36, "ZCB-JS-0029", "algorithm", "block-cipher", "3DES", "", "cbc"),
        ("src/web.mjs", 6, "ZCB-JS-0020", "algorithm", "pke", "RSA", "2048", ""),
        ("src/web.mjs", 6, "ZCB-JS-0021", "algorithm", "hash", "SHA-2", "256", ""),
        ("src/web.mjs", 9, "ZCB-JS-0020", "algorithm", "ae", "AES", "256", "gcm"),
        ("src/web.mjs", 10, "ZCB-JS-0020", "algorithm", "mac", "HMAC", "SHA-1", ""),
        ("src/web.mjs", 11, "ZCB-JS-0019", "algorithm", "hash", "SHA-1", "", ""),
        ("src/web.mjs", 12, "ZCB-JS-0012", "algorithm", "drbg", "CSPRNG", "", ""),
        ("src/web.mjs", 17, "ZCB-JS-0036", "algorithm", "block-cipher", "AES", "", "ecb"),
        ("src/web.mjs", 18, "ZCB-JS-0035", "algorithm", "mac", "HMAC", "SHA-1", ""),
        ("src/web.mjs", 19, "ZCB-JS-0034", "algorithm", "hash", "SHA-2", "256", ""),
    ]
    assert {d["evidence"] for d in found if (d["file_path"], d["line"]) in (
        ("src/server.js", 9), ("src/server.js", 19), ("src/token.ts", 26), ("src/web.mjs", 9))} == {
        "crypto.createHash", "tls.minVersion", "tls.maxVersion", "jose.SignJWT().setProtectedHeader",
        "subtle.generateKey"}
    # types.d.ts and dist/bundle.min.js are generated and never read.
    assert stats["files_seen"] == 3 and stats["files_parsed"] == 3


def test_file_selection_skips_declarations_and_minified(tmp_path):
    md5 = REQ + "crypto.createHash('md5');\n"
    for name in ("a.d.ts", "b.min.js", "c.min.mjs", "d.cjs", "e.tsx", "f.mts", "g.jsx", "h.cts", "i.txt", "j.d.mts"):
        _write(tmp_path, name, md5)
    found = det.scan(str(tmp_path), _never)
    assert [d["file_path"] for d in found] == ["d.cjs", "e.tsx", "f.mts", "g.jsx", "h.cts"]


def test_prefilter_skips_files_without_crypto(tmp_path):
    _write(tmp_path, "a.js", "const x = require('lodash');\nx.createHash('md5');\n")
    _write(tmp_path, "b.js", REQ + "crypto.createHash('sha1');\n")
    stats: dict = {}
    found = det.scan(str(tmp_path), _never, stats)
    assert [(d["file_path"], d["family"]) for d in found] == [("b.js", "SHA-1")]
    assert stats == {"files_seen": 2, "files_parsed": 1, "files_skipped": 0, "files_prefiltered": 1}


@pytest.mark.parametrize("source", [
    "crypto.createHash('md5",
    "crypto.createHash(",
    "crypto.createHash(]",
    "const { a: } = require('crypto');\nimport { from 'crypto';\nimport * as from;\nimport",
    "const x = ;\nlet = require(\nvar { = 1\n",
    "crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: , hash: { name: } }",
    "}}}])) crypto.createHash('md5') ((([[{{",
    "const crypto = crypto.webcrypto;\nconst a = b;\nconst b = a;\na.createHash('md5');\n",
    "f<<<>>>(crypto.createHash<T<(x)>>('md5'));\n",
    "\x00\ufffd`unterminated ${ crypto.createHash('md5')",
])
def test_malformed_input_never_raises(source):
    found = det.detect_source(source, "m.js", "js")
    assert all(d["family"] == "MD5" for d in found)


def test_a_crypto_parameter_is_taken_for_the_webcrypto_object():
    """Bindings are file-wide, and a parameter named `crypto` is nearly always a
    WebCrypto object passed in, so it does not shadow the global (only a
    var/let/const declaration or an import does)."""
    found = det.detect_source("function g(crypto) { return crypto.subtle.digest('SHA-1', b) }\n", "p.js", "js")
    assert [d["family"] for d in found] == ["SHA-1"]


@pytest.mark.parametrize("unit", [
    REQ + "tls.connect({ minVersion: (",             # an unclosed value in an options object
    REQ + "crypto.createHash(",                       # unclosed calls
    REQ + "const x = (a as T",                        # an unclosed cast
])
def test_unbalanced_brackets_scale_linearly(unit):
    """Every value-end and cast lookup used to walk to the end of the file, so
    N unclosed brackets cost O(N²)."""
    import time
    timings = []
    for n in (4000, 16000):
        start = time.perf_counter()
        det.detect_source(unit * n, "u.js", "js")
        timings.append(time.perf_counter() - start)
    assert timings[1] < 5
    assert timings[1] < 12 * max(timings[0], 0.01)  # 4x the input: ~4x the time, never ~16x


def test_deep_nesting_is_linear():
    depth = 20000
    source = REQ + "crypto.createHash(" * depth + "'md5'" + ")" * depth + "\n" + "[" * depth + "]" * depth
    found = det.detect_source(source, "m.js", "js")
    assert [(d["family"], d["line"]) for d in found] == [("MD5", 2)]


def test_excluded_paths_and_git_are_pruned(tmp_path):
    md5 = REQ + "crypto.createHash('md5');\n"
    for rel in ("src/app.js", "src/skip.js", "node_modules/lib/x.js", ".git/hooks/h.js", "docs/notes.txt"):
        _write(tmp_path, rel, md5)
    asked: list[str] = []

    def is_excluded(rel: str) -> bool:
        asked.append(rel)
        return rel == "node_modules" or rel == "src/skip.js"

    found = det.scan(str(tmp_path), is_excluded)
    assert [d["file_path"] for d in found] == ["src/app.js"]
    assert "node_modules" in asked and "src/skip.js" in asked
    assert not any(a.startswith((".git", "node_modules/")) for a in asked)


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks unsupported")
def test_symlinks_escaping_root_are_not_read(tmp_path, monkeypatch):
    outside = tmp_path / "outside"
    _write(outside, "secret.js", REQ + "crypto.createHash('md5');\n")
    repo = tmp_path / "repo"
    _write(repo, "ok.js", REQ + "crypto.createHash('sha1');\n")
    os.symlink(outside / "secret.js", repo / "link.js")
    os.symlink(outside, repo / "linkdir")
    read: list[str] = []
    import zagware_cbom.common as common
    real_read = common.read_regular
    monkeypatch.setattr(common, "read_regular", lambda p: read.append(p) or real_read(p))
    found = det.scan(str(repo), _never)
    assert [(d["file_path"], d["family"]) for d in found] == [("ok.js", "SHA-1")]
    assert read == [str(repo / "ok.js")]


def test_oversized_files_are_skipped(tmp_path):
    _write(tmp_path, "big.js", REQ + "crypto.createHash('md5');\n" + "//" * det.MAX_FILE_BYTES)
    stats: dict = {}
    assert det.scan(str(tmp_path), _never, stats) == []
    assert stats["files_skipped"] == 1


def test_output_is_deterministic_and_sorted(tmp_path):
    for name in ("b.js", "a.ts", "c/z.mjs"):
        _write(tmp_path, name, "import jwt from 'jsonwebtoken';\nimport { createHash } from 'crypto';\n"
                               "jwt.verify(t, k, { algorithms: ['none', 'HS256'] });\ncreateHash('md5');\n")
    first = det.scan(str(tmp_path), _never)
    assert first == det.scan(str(tmp_path), _never)
    keys = [(d["file_path"], d["line"], d["rule_id"]) for d in first]
    assert keys == sorted(keys)
    assert [d["file_path"] for d in first[::3]] == ["a.ts", "b.js", "c/z.mjs"]


def _load_rules_from(tmp_path: Path, monkeypatch, doc: dict) -> None:
    path = tmp_path / "js.json"
    path.write_text(json.dumps(doc))
    monkeypatch.setattr(det, "_RULES_PATH", path)
    det._Rules()


@pytest.mark.parametrize("mutate,message", [
    (lambda d: d["rules"].append(copy.deepcopy(d["rules"][0])), "duplicate rule id"),
    (lambda d: d["rules"][0].update(family="Rot13"), "family not in vocabulary"),
    (lambda d: d["rules"][0].update(symbols=["crypto.subtle.digest"]), "can never match"),
    (lambda d: d["rules"][0].update(symbols=["nodecrypto.createHash"]), "no module, global or alias root"),
    (lambda d: d["rules"][0]["args"][0].update(table="nope"), "unknown table"),
    (lambda d: d["rules"][0]["args"][0].update(when_family=["Rot13"]), "when_family"),
    (lambda d: d["tables"]["hash"]["strings"].update({"SHA-1": "sha1"}), "not normalised"),
    (lambda d: d["tables"]["openssl_cipher"]["patterns"][0].update(regex="aes(128)"), "groups"),
    (lambda d: next(r for r in d["rules"] if r["id"] == "ZCB-JS-0042")["args"][0].update(fields=["family"]),
     "required argument"),
    (lambda d: next(r for r in d["rules"] if r["id"] == "ZCB-JS-0040")["object"].update(with_any=[]),
     "object rule"),
    (lambda d: next(r for r in d["rules"] if r["id"] == "ZCB-JS-0002").update(context=True), "context"),
    (lambda d: d["rules"][0].update(context="yes"), "context"),
])
def test_rules_file_validation(tmp_path, monkeypatch, mutate, message):
    doc = json.loads(RULES_FILE.read_text())
    mutate(doc)
    with pytest.raises(ValueError, match=message):
        _load_rules_from(tmp_path, monkeypatch, doc)


# Non-security hashing (docs/cbom/classification.md): an MD5 / SHA-1 digest
# whose value only reaches cache / ETag / checksum / dedupe sinks.
NODE = "const crypto = require('crypto');\n"
NON_SECURITY = {
    "ETag header": (NODE + "res.setHeader('ETag', crypto.createHash('md5').update(body).digest('hex'));\n", True),
    "cache-key name": (NODE + "const cacheKey = crypto.createHash('sha1').update(q).digest('hex');\n", True),
    "named import into a cache setter": (
        "import { createHash } from 'crypto';\ncache.set(createHash('md5').update(k).digest('hex'), v);\n", True),
    "one-shot crypto.hash": (NODE + "const etag = crypto.hash('sha1', body);\n", True),
    "token name": (NODE + "const token = crypto.createHash('md5').update(a).digest('hex');\n", False),
    "comparison": (NODE + "if (crypto.createHash('md5').update(a).digest('hex') === b) {}\n", False),
    "credential veto": (NODE + "function cacheKey(password) {\n"
                               "  return crypto.createHash('md5').update(password).digest('hex');\n}\n", False),
}


@pytest.mark.parametrize("source,expected", NON_SECURITY.values(), ids=NON_SECURITY.keys())
def test_non_security_context(source, expected):
    found = det.detect_source(source, "a.js")
    assert len(found) == 1
    assert (found[0].get("context") == "non-security") is expected
    finding = scanner._cbom_from_detection(found[0])
    scanner._apply_cbom_policy([finding], {})
    assert finding["severity"] == ("INFO" if expected else "HIGH")


def test_non_security_context_is_only_for_md5_and_sha1_digests():
    source = NODE + ("res.setHeader('ETag', crypto.createHash('sha256').update(b).digest('hex'));\n"
                     "cache.set(crypto.createHmac('md5', k).update(b).digest('hex'), v);\n")
    assert all("context" not in d for d in det.detect_source(source, "a.js"))
