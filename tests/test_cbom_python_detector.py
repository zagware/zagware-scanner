"""Phase 2 Python CBOM detector (docs/specs/cbom.md §7 Phase 2): rules are data
(src/zagware_cbom/rules/python.json); every rule id has a positive case here
and the coverage guard below fails when a rule is added without one."""
from __future__ import annotations

import json
import os
import textwrap
import time
from pathlib import Path

import pytest

from zagware_cbom import python_detector as det

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_FILE = REPO_ROOT / "src" / "zagware_cbom" / "rules" / "python.json"
PY_APP = Path(__file__).resolve().parent / "fixtures" / "cbom" / "python-app"

CRY = "from cryptography.hazmat.primitives"
ASYM = "from cryptography.hazmat.primitives.asymmetric"


def _never(_path: str) -> bool:
    return False


def _write(root: Path, rel: str, source: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(source))
    return path


def _scan_src(tmp_path: Path, source: str) -> set[tuple[str, str, str, str]]:
    _write(tmp_path, "m.py", source)
    return {(d["rule_id"], d["family"], d["parameter"], d["mode"]) for d in det.scan(str(tmp_path), _never)}


# (source, expected {(rule_id, family, parameter, mode)}); the source must
# produce exactly the expected set.
POSITIVE: list[tuple[str, set[tuple[str, str, str, str]]]] = [
    ("import hashlib\nhashlib.md5(b'')\nhashlib.sha3_512(b)\nhashlib.blake2s()\n",
     {("ZCB-PY-0001", "MD5", "", ""), ("ZCB-PY-0001", "SHA-3", "512", ""), ("ZCB-PY-0001", "BLAKE2", "256", "")}),
    ("import hashlib\nhashlib.new('SHA-256')\nhashlib.new(name='md5')\nhashlib.new(n)\nhashlib.new('attacker-text')\n",
     {("ZCB-PY-0002", "SHA-2", "256", ""), ("ZCB-PY-0002", "MD5", "", "")}),
    ("import hashlib\nhashlib.pbkdf2_hmac('sha1', b'p', b's', 1000)\n", {("ZCB-PY-0003", "PBKDF2", "SHA-1", "")}),
    ("import hashlib\nhashlib.scrypt(b'p', salt=b's', n=2, r=8, p=1)\n", {("ZCB-PY-0004", "scrypt", "", "")}),
    ("import hashlib\nhashlib.file_digest(f, 'sha512')\nhashlib.file_digest(f, hashlib.sha1)\n",
     {("ZCB-PY-0005", "SHA-2", "512", ""), ("ZCB-PY-0005", "SHA-1", "", "")}),
    ("import hmac, hashlib\nhmac.new(k, m, hashlib.sha1)\nhmac.new(k, digestmod='sha256')\nhmac.HMAC(k, m, digestmod=d)\n",
     {("ZCB-PY-0006", "HMAC", "SHA-1", ""), ("ZCB-PY-0006", "HMAC", "SHA-256", ""), ("ZCB-PY-0006", "HMAC", "", "")}),
    ("import hmac\nhmac.digest(k, m, 'md5')\n", {("ZCB-PY-0007", "HMAC", "MD5", "")}),
    ("import ssl\nssl.PROTOCOL_SSLv3\nctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)\nssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n",
     {("ZCB-PY-0008", "SSL", "3", ""), ("ZCB-PY-0008", "TLS", "1.1", "")}),
    ("import ssl\nctx.minimum_version = ssl.TLSVersion.TLSv1_2\n", {("ZCB-PY-0009", "TLS", "1.2", "")}),
    ("import secrets\nsecrets.token_bytes(32)\nsecrets.compare_digest(a, b)\n", {("ZCB-PY-0010", "CSPRNG", "", "")}),
    (f"{ASYM} import rsa\nrsa.generate_private_key(65537, 3072)\nrsa.generate_private_key(public_exponent=65537, key_size=n)\n",
     {("ZCB-PY-0011", "RSA", "3072", ""), ("ZCB-PY-0011", "RSA", "", "")}),
    (f"{ASYM} import ec\nec.generate_private_key(ec.SECP384R1())\nec.generate_private_key(curve=ec.SECP256K1())\n",
     {("ZCB-PY-0012", "ECDSA", "P-384", ""), ("ZCB-PY-0012", "ECDSA", "secp256k1", "")}),
    (f"{ASYM} import ec\nec.derive_private_key(1, ec.SECP521R1())\n", {("ZCB-PY-0013", "ECDSA", "P-521", "")}),
    (f"{ASYM} import ec\nk.exchange(ec.ECDH(), peer)\n", {("ZCB-PY-0014", "ECDH", "", "")}),
    (f"{ASYM} import ec\nk.sign(d, ec.ECDSA(algo))\n", {("ZCB-PY-0015", "ECDSA", "", "")}),
    (f"{ASYM}.ed25519 import Ed25519PublicKey\nEd25519PublicKey.from_public_bytes(b)\n",
     {("ZCB-PY-0016", "EdDSA", "Ed25519", "")}),
    (f"{ASYM} import ed448\ned448.Ed448PrivateKey.generate()\n", {("ZCB-PY-0017", "EdDSA", "Ed448", "")}),
    (f"{ASYM} import x25519\nx25519.X25519PrivateKey.generate()\n", {("ZCB-PY-0018", "X25519", "", "")}),
    (f"{ASYM}.x448 import X448PrivateKey\nX448PrivateKey.from_private_bytes(b)\n", {("ZCB-PY-0019", "X448", "", "")}),
    (f"{ASYM} import dsa\ndsa.generate_private_key(key_size=1024)\ndsa.generate_parameters(2048)\n",
     {("ZCB-PY-0020", "DSA", "1024", ""), ("ZCB-PY-0020", "DSA", "2048", "")}),
    (f"{ASYM} import dh\ndh.generate_parameters(generator=2, key_size=512)\n", {("ZCB-PY-0021", "DH", "512", "")}),
    (f"{CRY}.ciphers import Cipher, algorithms, modes\nCipher(algorithms.AES(k), modes.ECB())\n"
     "from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES\nCipher(TripleDES(k), mode=modes.CBC(iv))\n",
     {("ZCB-PY-0022", "AES", "", "ecb"), ("ZCB-PY-0022", "3DES", "", "cbc")}),
    # Cipher reads its algorithm through the once-assigned `algo` too
    (f"{CRY}.ciphers import Cipher, algorithms\nalgo = algorithms.ARC4(k)\nCipher(algo, None)\nalgorithms.AES256(k)\n",
     {("ZCB-PY-0023", "RC4", "", ""), ("ZCB-PY-0023", "AES", "256", ""), ("ZCB-PY-0022", "RC4", "", "")}),
    (f"{CRY}.ciphers.aead import ChaCha20Poly1305, AESCCM\nChaCha20Poly1305(k)\nAESCCM(k)\n",
     {("ZCB-PY-0024", "ChaCha20-Poly1305", "256", ""), ("ZCB-PY-0024", "AES", "", "ccm")}),
    (f"{CRY}.ciphers.aead import AESSIV\nAESSIV.generate_key(bit_length=512)\nAESSIV.generate_key(n)\n",
     {("ZCB-PY-0025", "AES", "512", "siv"), ("ZCB-PY-0025", "AES", "", "siv")}),
    (f"{CRY} import hashes\nhashes.MD5()\nhashes.SHA3_256()\nhashes.Hash(hashes.SHA1())\n"
     "class A:\n    SHA384: ClassVar[type[hashes.HashAlgorithm]] = hashes.SHA384\n",
     {("ZCB-PY-0026", "MD5", "", ""), ("ZCB-PY-0026", "SHA-3", "256", ""), ("ZCB-PY-0026", "SHA-1", "", ""),
      ("ZCB-PY-0026", "SHA-2", "384", "")}),
    (f"{CRY} import hashes, hmac\nhmac.HMAC(k, hashes.SHA512())\n", {("ZCB-PY-0027", "HMAC", "SHA-512", "")}),
    (f"{CRY}.kdf.pbkdf2 import PBKDF2HMAC\n{CRY} import hashes\n"
     "PBKDF2HMAC(algorithm=hashes.SHA1(), length=32, salt=s, iterations=1)\n", {("ZCB-PY-0028", "PBKDF2", "SHA-1", "")}),
    (f"{CRY}.kdf.hkdf import HKDF, HKDFExpand\n{CRY} import hashes\n"
     "HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b'')\nHKDFExpand(hashes.SHA384(), 32, b'')\n",
     {("ZCB-PY-0029", "HKDF", "SHA-256", ""), ("ZCB-PY-0029", "HKDF", "SHA-384", "")}),
    (f"{CRY}.kdf.scrypt import Scrypt\nScrypt(salt=s, length=32, n=2**14, r=8, p=1)\n", {("ZCB-PY-0030", "scrypt", "", "")}),
    (f"{CRY}.kdf.argon2 import Argon2id\nArgon2id(salt=s, length=32, iterations=1, lanes=4, memory_cost=65536)\n",
     {("ZCB-PY-0031", "Argon2", "", "")}),
    ("from cryptography.fernet import Fernet\nFernet(k)\n", {("ZCB-PY-0032", "AES", "128", "cbc")}),
    ("from Cryptodome.Cipher import AES\nAES.new(k, AES.MODE_ECB)\nAES.new(k, mode=AES.MODE_GCM, nonce=n)\nAES.new(k, m)\n",
     {("ZCB-PY-0033", "AES", "", "ecb"), ("ZCB-PY-0033", "AES", "", "gcm"), ("ZCB-PY-0033", "AES", "", "")}),
    ("from Crypto.Cipher import ARC4, ChaCha20_Poly1305, Salsa20\nARC4.new(k)\nChaCha20_Poly1305.new(key=k)\nSalsa20.new(key=k)\n",
     {("ZCB-PY-0034", "RC4", "", ""), ("ZCB-PY-0034", "ChaCha20-Poly1305", "256", ""), ("ZCB-PY-0034", "Salsa20", "", "")}),
    ("from Crypto.Cipher import DES\nmode = DES.MODE_ECB\nDES.new(k, mode)\n",
     {("ZCB-PY-0035", "DES", "", "ecb"), ("ZCB-PY-0033", "DES", "", "ecb")}),
    ("from Crypto.Hash import SHA256, MD5\nSHA256.new(b'')\nMD5.new()\n",
     {("ZCB-PY-0036", "SHA-2", "256", ""), ("ZCB-PY-0036", "MD5", "", "")}),
    ("from Crypto.Hash import HMAC, SHA256\nHMAC.new(k, digestmod=SHA256)\nHMAC.new(k, b'msg')\n",
     {("ZCB-PY-0037", "HMAC", "SHA-256", ""), ("ZCB-PY-0037", "HMAC", "MD5", "")}),
    ("from Crypto.PublicKey import RSA\nRSA.generate(1024)\n", {("ZCB-PY-0038", "RSA", "1024", "")}),
    ("from Crypto.PublicKey import RSA\nRSA.import_key(data)\nRSA.construct((n, 65537))\n", {("ZCB-PY-0039", "RSA", "", "")}),
    ("from Crypto.PublicKey import DSA\nDSA.generate(bits=2048)\n", {("ZCB-PY-0040", "DSA", "2048", "")}),
    ("from Crypto.PublicKey import ECC\nECC.generate(curve='P-256')\nECC.generate(curve='Ed25519')\nECC.generate(curve='secp192r1')\n",
     {("ZCB-PY-0041", "ECDSA", "P-256", ""), ("ZCB-PY-0041", "EdDSA", "Ed25519", ""), ("ZCB-PY-0041", "ECDSA", "P-192", "")}),
    ("from Crypto.Protocol.KDF import PBKDF2\nfrom Crypto.Hash import SHA512\n"
     "PBKDF2(p, s, 32, count=1000, hmac_hash_module=SHA512)\nPBKDF2(p, s)\n",
     {("ZCB-PY-0042", "PBKDF2", "SHA-512", ""), ("ZCB-PY-0042", "PBKDF2", "SHA-1", "")}),
    ("from Crypto.Protocol.KDF import scrypt\nscrypt(p, s, 32, N=2**14, r=8, p=1)\n", {("ZCB-PY-0043", "scrypt", "", "")}),
    ("from Crypto.Protocol.KDF import HKDF\nfrom Crypto.Hash import SHA256\nHKDF(m, 32, s, SHA256)\n",
     {("ZCB-PY-0044", "HKDF", "SHA-256", "")}),
    ("from Crypto.Protocol import KDF\nKDF.bcrypt(p, 12)\n", {("ZCB-PY-0045", "bcrypt", "", "")}),
    ("from Crypto.Random import get_random_bytes\nget_random_bytes(16)\n", {("ZCB-PY-0046", "CSPRNG", "", "")}),
    ("import nacl.secret\nnacl.secret.SecretBox(k)\n", {("ZCB-PY-0047", "XSalsa20-Poly1305", "256", "")}),
    ("from nacl.secret import Aead\nAead(k)\n", {("ZCB-PY-0048", "ChaCha20-Poly1305", "256", "")}),
    ("from nacl.public import PrivateKey, Box\nsk = PrivateKey.generate()\nBox(sk, pk)\n", {("ZCB-PY-0049", "X25519", "", "")}),
    ("from nacl.signing import SigningKey\nSigningKey.generate()\n", {("ZCB-PY-0050", "EdDSA", "Ed25519", "")}),
    ("import nacl.pwhash\nnacl.pwhash.str(p)\nnacl.pwhash.argon2i.kdf(32, p, s)\n", {("ZCB-PY-0051", "Argon2", "", "")}),
    ("from nacl import pwhash\npwhash.scryptsalsa208sha256.str(p)\n", {("ZCB-PY-0052", "scrypt", "", "")}),
    ("import nacl.hash\nnacl.hash.sha256(m)\n", {("ZCB-PY-0053", "SHA-2", "256", "")}),
    ("import nacl.utils\nnacl.utils.random(24)\n", {("ZCB-PY-0054", "CSPRNG", "", "")}),
    ("import jwt\njwt.encode(p, k)\njwt.encode(p, k, algorithm='RS256')\njwt.encode(p, k, 'none')\n",
     {("ZCB-PY-0055", "HMAC", "SHA-256", ""), ("ZCB-PY-0055", "RSA", "", ""), ("ZCB-PY-0055", "JWT-none", "", "")}),
    ("import jwt\njwt.decode(t, k, algorithms=['HS256', 'none', alg])\n",
     {("ZCB-PY-0056", "HMAC", "SHA-256", ""), ("ZCB-PY-0056", "JWT-none", "", "")}),
    ("from jose import jwt\njwt.encode(c, k, algorithm='ES512')\n", {("ZCB-PY-0057", "ECDSA", "P-521", "")}),
    ("from jose import jwt\njwt.decode(t, k, algorithms='ES256K')\n", {("ZCB-PY-0058", "ECDSA", "secp256k1", "")}),
    ("import paramiko\nparamiko.RSAKey.generate(1024)\n", {("ZCB-PY-0059", "RSA", "1024", "")}),
    ("from paramiko import RSAKey\nRSAKey.from_private_key_file(p)\n", {("ZCB-PY-0060", "RSA", "", "")}),
    ("from paramiko.dsskey import DSSKey\nDSSKey.generate()\nDSSKey.generate(bits=2048)\n",
     {("ZCB-PY-0061", "DSA", "1024", ""), ("ZCB-PY-0061", "DSA", "2048", "")}),
    ("import paramiko\nparamiko.DSSKey(filename=p)\n", {("ZCB-PY-0062", "DSA", "", "")}),
    (f"import paramiko\n{ASYM} import ec\nparamiko.ECDSAKey.generate()\n"
     "paramiko.ECDSAKey.generate(curve=ec.SECP384R1())\nparamiko.ECDSAKey.generate(bits=521)\n",
     {("ZCB-PY-0063", "ECDSA", "P-256", ""), ("ZCB-PY-0063", "ECDSA", "P-384", ""), ("ZCB-PY-0063", "ECDSA", "P-521", "")}),
    ("import paramiko\nparamiko.ECDSAKey.from_private_key(f)\n", {("ZCB-PY-0064", "ECDSA", "", "")}),
    ("import paramiko\nparamiko.Ed25519Key(filename=p)\n", {("ZCB-PY-0065", "EdDSA", "Ed25519", "")}),
    ("from OpenSSL import crypto\nkey = crypto.PKey()\nkey.generate_key(crypto.TYPE_RSA, 1024)\n"
     "crypto.PKey().generate_key(crypto.TYPE_DSA, 2048)\n",
     {("ZCB-PY-0066", "RSA", "1024", ""), ("ZCB-PY-0066", "DSA", "2048", "")}),
    ("from OpenSSL import crypto\ncrypto.sign(k, d, 'sha1')\n", {("ZCB-PY-0067", "SHA-1", "", "")}),
    ("from OpenSSL import crypto\ncrypto.verify(c, s, d, 'sha256')\n", {("ZCB-PY-0068", "SHA-2", "256", "")}),
    ("from OpenSSL import crypto\ncert = crypto.X509()\ncert.sign(k, 'md5')\n", {("ZCB-PY-0069", "MD5", "", "")}),
    ("from OpenSSL import SSL\nSSL.Context(SSL.TLSv1_METHOD)\n", {("ZCB-PY-0070", "TLS", "1.0", "")}),
    ("from OpenSSL import SSL\nctx.set_min_proto_version(SSL.TLS1_3_VERSION)\n", {("ZCB-PY-0071", "TLS", "1.3", "")}),
    ("import bcrypt\nbcrypt.hashpw(p, bcrypt.gensalt())\n", {("ZCB-PY-0072", "bcrypt", "", "")}),
    ("import rsa\nrsa.newkeys(512)\n", {("ZCB-PY-0073", "RSA", "512", "")}),
    ("from Crypto.Hash import keccak\nkeccak.new(digest_bits=256)\nkeccak.new(data=b'', digest_bits=512)\n",
     {("ZCB-PY-0074", "Keccak", "256", ""), ("ZCB-PY-0074", "Keccak", "512", "")}),
    (f"{ASYM} import mlkem\nk = mlkem.MLKEM768PrivateKey.generate()\nmlkem.MLKEM768PublicKey.from_public_bytes(b)\n",
     {("ZCB-PY-0075", "ML-KEM", "768", "")}),
    (f"{ASYM}.mlkem import MLKEM1024PrivateKey\nMLKEM1024PrivateKey.from_seed_bytes(s)\n",
     {("ZCB-PY-0076", "ML-KEM", "1024", "")}),
    (f"{ASYM} import padding\nk.sign(m, padding.PSS(mgf=padding.MGF1(h), salt_length=padding.PSS.MAX_LENGTH), h)\n",
     {("ZCB-PY-0077", "RSA", "", "pss")}),
    (f"{ASYM} import padding\nk.encrypt(m, padding.OAEP(mgf=padding.MGF1(h), algorithm=h, label=None))\n",
     {("ZCB-PY-0078", "RSA", "", "")}),
    (f"{ASYM} import padding\nk.sign(m, padding.PKCS1v15(), h)\nk.verify(s, m, padding=padding.PKCS1v15(), algorithm=h)\n"
     "k.decrypt(c, padding.PKCS1v15())\n",
     {("ZCB-PY-0079", "RSA", "", "pkcs1v15"), ("ZCB-PY-0079", "RSA", "", "")}),
    (f"{ASYM}.ec import SECP256K1\n{ASYM} import ec\nECAlgorithm(SHA256, SECP256K1)\nCurve(curve=ec.SECP384R1)\n",
     {("ZCB-PY-0080", "ECDSA", "secp256k1", ""), ("ZCB-PY-0080", "ECDSA", "P-384", "")}),
    (f"{CRY}.ciphers import algorithms, modes\n"
     "from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES\n"
     "INFO = {'aes128-ctr': {'class': algorithms.AES, 'mode': modes.CTR, 'key-size': 16},\n"
     "        '3des-cbc': {'class': TripleDES, 'mode': modes.CBC}, 'bf': {'cipher': algorithms.Blowfish}}\n",
     {("ZCB-PY-0081", "AES", "", "ctr"), ("ZCB-PY-0081", "3DES", "", "cbc"), ("ZCB-PY-0081", "Blowfish", "", "")}),
    (f"{CRY}.ciphers import aead\nINFO = {{'aes256-gcm': {{'class': aead.AESGCM, 'key-size': 32}}}}\n",
     {("ZCB-PY-0082", "AES", "", "gcm")}),
]

POSITIVE_EXTRA: list[tuple[str, set[tuple[str, str, str, str]]]] = [
    ("import nacl.pwhash\nnacl.pwhash.scrypt.kdf(32, p, s)\nnacl.pwhash.scrypt.str(p)\n"
     "nacl.pwhash.scrypt.verify(h, p)\n", {("ZCB-PY-0052", "scrypt", "", "")}),
    ("from nacl.pwhash import argon2id, argon2i\nargon2id.verify(h, p)\nargon2i.verify(h, p)\n",
     {("ZCB-PY-0051", "Argon2", "", "")}),
    (f"{ASYM} import ec\nec.generate_private_key(ec.SECT163K1())\nec.generate_private_key(ec.SECT571R1())\n"
     "ec.generate_private_key(ec.SECT283K1())\n",
     {("ZCB-PY-0012", "ECDSA", "sect163k1", ""), ("ZCB-PY-0012", "ECDSA", "sect571r1", ""),
      ("ZCB-PY-0012", "ECDSA", "sect283k1", "")}),
    # an uncalled constructor is reported only where a rule understands it
    ("from hashlib import sha1\nimport hmac\nhmac.new(k, m, sha1)\n", {("ZCB-PY-0006", "HMAC", "SHA-1", "")}),
    # a hash object that does hash data is still reported
    ("from hashlib import sha1\nh = sha1()\nh.update(b)\nn = h.digest_size\n", {("ZCB-PY-0001", "SHA-1", "", "")}),
    ("from hashlib import sha1\nsha1(b).digest_size\n", {("ZCB-PY-0001", "SHA-1", "", "")}),
]


@pytest.mark.parametrize("source,expected", POSITIVE_EXTRA)
def test_rule_positive_extra(tmp_path, source, expected):
    assert _scan_src(tmp_path, source) == expected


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
    assert all(r["note"].strip() for r in rules)


NEGATIVE = {
    "local function named like an API": "def md5(x):\n    return x\nmd5(b'')\n",
    "parameter shadows the module": "import hashlib\ndef f(hashlib):\n    return hashlib.md5(b'')\n",
    "local assignment shadows the module": "import hashlib\ndef f():\n    hashlib = make()\n    return hashlib.md5()\n",
    "string and comment": "import hashlib\n# hashlib.md5(b'')\nx = 'hashlib.md5(b\"\")'\n",
    "method on an unrelated object": (
        "import hashlib\nclass H:\n    def md5(self):\n        return 1\nH().md5()\nobj.md5()\nself.hashlib.md5()\n"),
    "unrelated module with the same attribute": (
        "import mylib\nfrom mylib import rsa\nmylib.md5(b'')\nrsa.generate_private_key(65537, 1024)\n"),
    "relative import": "from . import hashlib\nfrom .crypto import rsa\nhashlib.md5()\nrsa.newkeys(512)\n",
    "class body is invisible to methods": "class C:\n    import hashlib\n    def m(self):\n        return hashlib.md5()\n",
    "annotation only": f"{ASYM} import rsa\ndef f() -> rsa.RSAPrivateKey:\n    pass\n",
    "attribute that merely contains a rule symbol": "import hashlib\nhashlib.md5.__name__\nhashlib.sha1x()\n",
    # paramiko: a fresh object only read for its sizes hashes nothing
    "hash object used only for metadata": (
        "import os, hashlib\nfrom hashlib import sha1\nx = os.urandom(sha1().digest_size)\n"
        "bs = hashlib.md5().block_size\nn = hashlib.new('sha1').name\n"
        "def f():\n    h = sha1()\n    return h.digest_size + h.block_size\n"),
    # a reference that only checks a type or compares is no use of the algorithm
    "type checks, comparisons and annotations": (
        f"{CRY} import hashes\n{ASYM} import ec\n"
        "isinstance(c, ec.SECP256R1)\nissubclass(a, (hashes.SHA1, hashes.MD5))\nif a is hashes.SHA1:\n    pass\n"
        "def f(h: hashes.SHA256) -> hashes.SHA512:\n    pass\nx: hashes.MD5\nhashes.SHA256.digest_size\n"),
    "PKCS1v15 not passed to a key operation": (
        f"{ASYM} import padding\npad = padding.PKCS1v15()\nk.sign(m, pad, h)\nwrap(padding.PKCS1v15())\n"),
    "curve class outside an argument": f"{ASYM} import ec\nCURVES = [ec.SECP256R1]\nc = ec.SECP384R1\n",
    "cipher class outside a dict value": (
        f"{CRY}.ciphers import algorithms\nCIPHERS = [algorithms.AES]\nregister(algorithms.TripleDES)\n"),
}


CONSTANTS = {
    "module constant": (
        f"{ASYM} import rsa\nKEY_SIZE = 1024\nrsa.generate_private_key(65537, KEY_SIZE)\n",
        {("ZCB-PY-0011", "RSA", "1024", "")}),
    "constant through a constant": (
        "import hashlib\nNAME = 'sha256'\nALG = NAME\nhashlib.new(ALG)\n", {("ZCB-PY-0002", "SHA-2", "256", "")}),
    "annotated class constant read through its class": (
        f"{CRY} import hashes, hmac\nclass A:\n    H: type = hashes.SHA384\n"
        "    def mac(self, k):\n        return hmac.HMAC(k, A.H())\n"
        "hmac.HMAC(k, A.H)\n",
        {("ZCB-PY-0026", "SHA-2", "384", ""), ("ZCB-PY-0027", "HMAC", "SHA-384", "")}),
    "local constant": (
        f"{ASYM} import ec\ndef f():\n    curve = ec.SECP384R1()\n    return ec.generate_private_key(curve)\n",
        {("ZCB-PY-0012", "ECDSA", "P-384", "")}),
    "rebound name is not a constant": (
        f"{ASYM} import rsa\nsize = 1024\nif strong:\n    size = 4096\nrsa.generate_private_key(65537, size)\n",
        {("ZCB-PY-0011", "RSA", "", "")}),
    "self attribute is never followed (a subclass may override it)": (
        f"{ASYM} import rsa\nclass K:\n    SIZE = 1024\n    def g(self):\n"
        "        return rsa.generate_private_key(65537, self.SIZE)\n",
        {("ZCB-PY-0011", "RSA", "", "")}),
    "parameter is not a constant": (
        "import hashlib\nALG = 'md5'\ndef f(ALG):\n    return hashlib.new(ALG)\n", set()),
}


@pytest.mark.parametrize("source,expected", CONSTANTS.values(), ids=CONSTANTS.keys())
def test_same_file_constants(tmp_path, source, expected):
    assert _scan_src(tmp_path, source) == expected


def test_padding_lines_and_modes(tmp_path):
    """pyjwt's RS256 / PS256: the padding call's line, PSS vs PKCS#1 v1.5 as the mode."""
    _write(tmp_path, "m.py", f"""\
        {ASYM} import padding
        def sign(key, msg, h):
            return key.sign(msg, padding.PKCS1v15(), h())
        def sign_pss(key, msg, h):
            return key.sign(
                msg,
                padding.PSS(mgf=padding.MGF1(h()), salt_length=h().digest_size),
                h(),
            )
        """)
    found = det.scan(str(tmp_path), _never)
    assert [(d["line"], d["family"], d["primitive"], d["mode"]) for d in found] == [
        (3, "RSA", "signature", "pkcs1v15"), (7, "RSA", "signature", "pss")]


@pytest.mark.parametrize("source", NEGATIVE.values(), ids=NEGATIVE.keys())
def test_negative(tmp_path, source):
    assert _scan_src(tmp_path, source) == set()


def test_constructor_references_are_uses_and_hmac_tables_are_hmacs(tmp_path):
    """A bare reference is a real use of the hash (pyjwt's `SHA256 =
    hashlib.sha256`, paramiko's `hash_algo = sha256`). In a table under a key
    naming HMAC (paramiko transport.py) it is the HMAC digest, reported as
    HMAC-<hash> (deprecated, MEDIUM) rather than a broken bare hash (HIGH)."""
    source = ("from hashlib import sha1, md5, sha256\nimport hashlib\n"
              "_mac_info = {'hmac-sha1': {'class': sha1, 'size': 20}, 'hmac-md5': {'class': md5},\n"
              "             'hmac-sha2-256': {'class': sha256}}\n"
              "class K:\n    hash_algo = hashlib.sha3_512\n"
              "register(hashlib.sha256)\ntable = {'digest': sha1}\n")
    assert _scan_src(tmp_path, source) == {
        ("ZCB-PY-0001", "HMAC", "SHA-1", ""), ("ZCB-PY-0001", "HMAC", "MD5", ""),
        ("ZCB-PY-0001", "HMAC", "SHA-256", ""), ("ZCB-PY-0001", "SHA-3", "512", ""),
        ("ZCB-PY-0001", "SHA-2", "256", ""), ("ZCB-PY-0001", "SHA-1", "", "")}


ALIASES = {
    "from hashlib import md5 as h": ("from hashlib import md5 as h\nh(b'')\n", {("ZCB-PY-0001", "MD5", "", "")}),
    "import hashlib as hl": ("import hashlib as hl\nhl.sha1()\n", {("ZCB-PY-0001", "SHA-1", "", "")}),
    "asymmetric import rsa as r": (
        f"{ASYM} import rsa as r\nr.generate_private_key(public_exponent=65537, key_size=1024)\n",
        {("ZCB-PY-0011", "RSA", "1024", "")}),
    "import a.b.c binds a": (
        "import cryptography.hazmat.primitives.hashes\ncryptography.hazmat.primitives.hashes.SHA1()\n",
        {("ZCB-PY-0026", "SHA-1", "", "")}),
    "star import": ("from hashlib import *\nmd5()\n", {("ZCB-PY-0001", "MD5", "", "")}),
    "try/except ImportError fallback": (
        "try:\n    from Cryptodome.Cipher import AES\nexcept ImportError:\n    AES = None\nAES.new(k, AES.MODE_CBC)\n",
        {("ZCB-PY-0033", "AES", "", "cbc")}),
    "global import in a function": (
        "def f():\n    global hashlib\n    import hashlib\ndef g():\n    return hashlib.md5()\n",
        {("ZCB-PY-0001", "MD5", "", "")}),
}


@pytest.mark.parametrize("source,expected", ALIASES.values(), ids=ALIASES.keys())
def test_alias_resolution(tmp_path, source, expected):
    assert _scan_src(tmp_path, source) == expected


def test_function_level_import_does_not_leak_to_other_functions(tmp_path):
    _write(tmp_path, "m.py", """\
        def f():
            import hashlib as x
            return x.md5()
        def g():
            return x.md5()
        """)
    found = det.scan(str(tmp_path), _never)
    assert [(d["line"], d["family"], d["evidence"]) for d in found] == [(3, "MD5", "hashlib.md5")]


@pytest.mark.parametrize("arg,parameter", [
    ("1024", "1024"), ("n", ""), ("True", ""), ("2**4096", ""), ("99999999", ""), ("-1", ""), ("'2048'", ""),
])
def test_key_size_literal_vs_non_literal(tmp_path, arg, parameter):
    source = f"{ASYM} import rsa\nrsa.generate_private_key(public_exponent=65537, key_size={arg})\n"
    assert _scan_src(tmp_path, source) == {("ZCB-PY-0011", "RSA", parameter, "")}


def test_starred_arguments_leave_the_parameter_unknown(tmp_path):
    source = f"{ASYM} import rsa\nrsa.generate_private_key(*args)\nrsa.generate_private_key(65537, **kw)\n"
    assert _scan_src(tmp_path, source) == {("ZCB-PY-0011", "RSA", "", "")}


def test_consumed_arguments_are_not_double_counted(tmp_path):
    source = (
        "import ssl, hmac, hashlib\nfrom Crypto.Cipher import AES\n"
        "ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n"
        "AES.new(k, AES.MODE_ECB)\n"
        "hmac.new(k, m, hashlib.md5)\n"
    )
    assert _scan_src(tmp_path, source) == {
        ("ZCB-PY-0008", "TLS", "1.0", ""), ("ZCB-PY-0033", "AES", "", "ecb"), ("ZCB-PY-0006", "HMAC", "MD5", ""),
    }


def test_output_carries_no_source_text(tmp_path):
    _write(tmp_path, "m.py", (
        f"{CRY}.ciphers.aead import AESGCM\nimport jwt\n"
        "AESGCM(b'TOPSECRETKEYBYTES0123456789abcdef')\n"
        "jwt.decode(t, 'TOPSECRETHMACKEY', algorithms=['TOPSECRETALG', 'HS512'])\n"))
    found = det.scan(str(tmp_path), _never)
    assert {(d["family"], d["parameter"]) for d in found} == {("AES", ""), ("HMAC", "SHA-512")}
    assert "TOPSECRET" not in json.dumps(found)


def test_fixture_python_app_full_set():
    found = det.scan(str(PY_APP), _never)
    assert all(d["file_path"] == "app.py" and d["detector"] == "zagware:python" for d in found)
    assert [(d["line"], d["rule_id"], d["asset_type"], d["primitive"], d["family"], d["parameter"], d["mode"])
            for d in found] == [
        (14, "ZCB-PY-0001", "algorithm", "hash", "MD5", "", ""),
        (15, "ZCB-PY-0001", "algorithm", "hash", "SHA-1", "", ""),
        (16, "ZCB-PY-0001", "algorithm", "hash", "SHA-2", "256", ""),
        (21, "ZCB-PY-0011", "algorithm", "pke", "RSA", "2048", ""),
        (22, "ZCB-PY-0026", "algorithm", "hash", "SHA-2", "256", ""),
        (22, "ZCB-PY-0079", "algorithm", "signature", "RSA", "", "pkcs1v15"),
        (26, "ZCB-PY-0011", "algorithm", "pke", "RSA", "1024", ""),
        (30, "ZCB-PY-0012", "algorithm", "signature", "ECDSA", "P-256", ""),
        (31, "ZCB-PY-0015", "algorithm", "signature", "ECDSA", "", ""),
        (31, "ZCB-PY-0026", "algorithm", "hash", "SHA-2", "256", ""),
        (35, "ZCB-PY-0016", "algorithm", "signature", "EdDSA", "Ed25519", ""),
        (39, "ZCB-PY-0025", "algorithm", "ae", "AES", "256", "gcm"),
        (40, "ZCB-PY-0024", "algorithm", "ae", "AES", "", "gcm"),
        (44, "ZCB-PY-0032", "algorithm", "block-cipher", "AES", "128", "cbc"),
        (48, "ZCB-PY-0033", "algorithm", "block-cipher", "3DES", "", "cbc"),
        (53, "ZCB-PY-0008", "protocol", "other", "TLS", "1.0", ""),
    ]
    assert {d["evidence"] for d in found if d["line"] in (14, 48, 53)} == {
        "hashlib.md5", "Crypto.Cipher.DES3.new", "ssl.PROTOCOL_TLSv1"}


def test_parse_errors_are_skipped_and_counted(tmp_path):
    _write(tmp_path, "bad.py", "import hashlib\ndef (:\n    hashlib.md5()\n")
    (tmp_path / "nul.py").write_bytes(b"import hashlib\x00\nhashlib.md5()\n")
    _write(tmp_path, "deep.py", "import hashlib\nx = " + "+".join(["1"] * 5000) + "\nhashlib.sha1()\n")
    _write(tmp_path, "good.py", "import hashlib\nhashlib.md5()\n")
    stats: dict = {}
    found = det.scan(str(tmp_path), _never, stats)
    assert [(d["file_path"], d["family"]) for d in found] == [("deep.py", "SHA-1"), ("good.py", "MD5")]
    assert stats["parse_errors"] == 2
    assert sorted(stats["not_inspected"]) == [("bad.py", "parse-error"), ("nul.py", "parse-error")]


@pytest.mark.parametrize("data", [
    b"import hashlib\n\xff\xfe\x00garbage hashlib.md5(",
    b"import hashlib\nx = hashlib.md5((((([[[{{{\n",
    b"import hashlib\ndef f(:\n  hashlib.sha1(b'\n",
    b"import hashlib\n" + b"(" * 100000 + b"hashlib.md5()",
])
def test_malformed_input_does_not_raise(tmp_path, data):
    (tmp_path / "m.py").write_bytes(data)
    stats: dict = {}
    assert det.scan(str(tmp_path), _never, stats) == []
    assert stats["not_inspected"] == [("m.py", "parse-error")]


def test_excluded_paths_and_git_are_pruned(tmp_path):
    md5 = "import hashlib\nhashlib.md5()\n"
    for rel in ("src/app.py", "src/skip.py", "vendor/lib/x.py", ".git/hooks/h.py", "docs/notes.txt"):
        _write(tmp_path, rel, md5)
    asked: list[str] = []

    def is_excluded(rel: str) -> bool:
        asked.append(rel)
        return rel == "vendor" or rel == "src/skip.py"

    found = det.scan(str(tmp_path), is_excluded)
    assert [d["file_path"] for d in found] == ["src/app.py"]
    assert "vendor" in asked and "src/skip.py" in asked
    assert not any(a.startswith((".git", "vendor/")) for a in asked)


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks unsupported")
def test_symlinks_escaping_root_are_not_read(tmp_path, monkeypatch):
    outside = tmp_path / "outside"
    _write(outside, "secret.py", "import hashlib\nhashlib.md5()\n")
    repo = tmp_path / "repo"
    _write(repo, "ok.py", "import hashlib\nhashlib.sha1()\n")
    os.symlink(outside / "secret.py", repo / "link.py")
    os.symlink(outside, repo / "linkdir")
    read: list[str] = []
    import zagware_cbom.common as common
    real_read = common.read_regular
    monkeypatch.setattr(common, "read_regular", lambda p: read.append(p) or real_read(p))
    found = det.scan(str(repo), _never)
    assert [(d["file_path"], d["family"]) for d in found] == [("ok.py", "SHA-1")]
    assert read == [str(repo / "ok.py")]


def test_oversized_files_are_skipped(tmp_path):
    _write(tmp_path, "big.py", "import hashlib\nhashlib.md5()\n" + "#" * det.MAX_FILE_BYTES)
    stats: dict = {}
    assert det.scan(str(tmp_path), _never, stats) == []
    assert stats["files_skipped"] == 1


def test_output_is_deterministic_and_sorted(tmp_path):
    for name in ("b.py", "a.py", "c/z.py"):
        _write(tmp_path, name, "import hashlib, jwt\njwt.decode(t, k, algorithms=['none', 'HS256'])\nhashlib.md5()\n")
    first = det.scan(str(tmp_path), _never)
    assert first == det.scan(str(tmp_path), _never)
    keys = [(d["file_path"], d["line"], d["rule_id"]) for d in first]
    assert keys == sorted(keys)
    assert [d["file_path"] for d in first[::3]] == ["a.py", "b.py", "c/z.py"]


# --------------------------------------------------------------------------
# Phase 4: "context": "non-security" for MD5/SHA-1 (heuristic)
# --------------------------------------------------------------------------

def _contexts(tmp_path: Path, source: str) -> dict[int, str | None]:
    """line -> context of the single detection on that line."""
    _write(tmp_path, "m.py", source)
    out: dict[int, str | None] = {}
    for d in det.scan(str(tmp_path), _never):
        assert d["line"] not in out, d
        out[d["line"]] = d.get("context")
    return out


NON_SECURITY = [
    "import hashlib\netag = hashlib.md5(body).hexdigest()\n",
    "import hashlib\nhashlib.sha1(x, usedforsecurity=False)\n",
    "import hashlib\nh = hashlib.new('md5', usedforsecurity=False)\ncheck(h)\n",
    "import hashlib\nself.etag = hashlib.sha1(b).hexdigest()\n",
    "import hashlib\nresponse.headers['ETag'] = hashlib.md5(b).hexdigest()\n",
    "import hashlib\nself._cache[key] = hashlib.md5(b).digest()\n",
    "import hashlib\nResponse(body, etag=hashlib.md5(body).hexdigest())\n",
    "import hashlib\ndef cache_key(req):\n    return hashlib.md5(req.url.encode()).hexdigest()\n",
    "import hashlib\nclass R:\n    def getETag(self):\n        return f'\"{hashlib.md5(self.body).hexdigest()}\"'\n",
    "import hashlib\nheaders = {'ETag': hashlib.md5(b).hexdigest()}\n",
    "import hashlib\nresp.headers.set('Cache-Key', hashlib.sha1(b).hexdigest())\n",
    "import hashlib\nfileChecksum: str = hashlib.md5(data).hexdigest()\n",
    # value through an intermediate name and a fed hasher
    "import hashlib\ndef f(chunks):\n    h = hashlib.md5()\n    for c in chunks:\n        h.update(c)\n"
    "    d = h.hexdigest()\n    seen_dedupe_keys[d] = True\n",
    "import hashlib\nfrom Crypto.Hash import MD5\nCHECKSUMS = MD5.new(b).hexdigest()\n",
    "import hashlib\nk = hashlib.md5(url).hexdigest()\nhit = page_cache.get(k)\npage_cache.set(k, body)\n",
    "import hashlib\nseen = dedupe[hashlib.sha1(b).digest()]\n",
    "import hashlib\ndef etag_for(body):\n    return hashlib.md5(body).hexdigest()\n",
    # usedforsecurity=False is an explicit declaration and wins over the credential veto
    "import hashlib\ndef hash_password(password):\n    return hashlib.md5(password, usedforsecurity=False).hexdigest()\n",
]


@pytest.mark.parametrize("source", NON_SECURITY)
def test_non_security_context(tmp_path, source):
    contexts = _contexts(tmp_path, source)
    assert contexts and set(contexts.values()) == {"non-security"}, contexts


SECURITY = [
    "import hashlib\nh = hashlib.md5(pw).hexdigest()\ncheck(h)\n",
    "import hashlib\nhashlib.md5(b)\n",
    "import hashlib\nx = hashlib.md5(b).hexdigest()\n",                     # unused, non-sink name
    "import hashlib\nhashlib.md5(b, usedforsecurity=True)\n",
    "import hashlib\netag = hashlib.md5(b, usedforsecurity=flag).hexdigest()\n",
    # mixed flows
    "import hashlib\netag = hashlib.md5(b).hexdigest()\nif etag == stored:\n    ok()\n",
    "import hashlib, hmac\nd = hashlib.md5(b).digest()\ncache[k] = d\nhmac.new(d, m, 'sha256')\n",
    "import hashlib\ndef f(b):\n    d = hashlib.sha1(b).hexdigest()\n    self.etag = d\n    return d\n",
    "import hashlib\ndef f(b):\n    etag = hashlib.md5(b).hexdigest()\n    etag = other\n    use(etag)\n",
    "import hashlib\ndef f(etag):\n    etag = hashlib.md5(b).hexdigest()\n",
    "import hashlib\ndef f():\n    global etag\n    etag = hashlib.md5(b).hexdigest()\n",
    # security-looking names veto the sink words
    "import hashlib\ncached_password = hashlib.md5(pw).hexdigest()\n",
    "import hashlib\nuser.password_checksum = hashlib.sha1(pw).hexdigest()\n",
    "import hashlib\ncache_token = hashlib.md5(s).hexdigest()\n",
    # non-matching sinks
    "import hashlib\nself.digest = hashlib.md5(b).hexdigest()\n",
    "import hashlib\nheaders['X-Signature'] = hashlib.md5(b).hexdigest()\n",
    "import hashlib\nResponse(sig=hashlib.md5(b).hexdigest())\n",
    "import hashlib\ndef verify(b):\n    return hashlib.md5(b).hexdigest()\n",
    "import hashlib\netag = lambda b: hashlib.md5(b).hexdigest()\n",
    "import hashlib\nheaders.set('ETag', hashlib.md5(b).hexdigest(), extra)\n",
    "import hashlib\nput_etag(hashlib.md5(b).hexdigest())\n",
    "import hashlib\netag = hashlib.md5(b).hexdigest()[:8]\n",
    "import hashlib\netag, other = hashlib.md5(b).hexdigest(), 1\n",
    "import hashlib\nhashlib.md5(b).update(etag)\n",
    "import hashlib\nif hashlib.sha1(b).digest() in dedupe:\n    pass\n",
    "import hashlib\nk = hashlib.md5(url).hexdigest()\npage_cache.get(k)\nstore.get(k)\n",
    # credential veto: input, fed hasher input, values flowing in, enclosing function
    "import hashlib\ndef cache_key(password):\n    return hashlib.md5(password.encode()).hexdigest()\n",
    "import hashlib\ndef cache_key(u):\n    return hashlib.md5(u.api_key.encode()).hexdigest()\n",
    "import hashlib\ndef cache_key(u):\n    raw = u.sessionId + 'x'\n    data = raw.encode()\n"
    "    return hashlib.md5(data).hexdigest()\n",
    "import hashlib\ndef f(user_pwd):\n    h = hashlib.md5()\n    h.update(user_pwd)\n    cache[k] = h.hexdigest()\n",
    "import hashlib\ndef hash_password(p):\n    etag = hashlib.md5(p).hexdigest()\n    cache[etag] = 1\n",
    "import hashlib\nclass A:\n    def signRequest(self, b):\n        self.etag = hashlib.sha1(b).hexdigest()\n",
]


@pytest.mark.parametrize("source", SECURITY)
def test_no_non_security_context(tmp_path, source):
    contexts = _contexts(tmp_path, source)
    assert contexts and set(contexts.values()) == {None}, contexts


@pytest.mark.parametrize("source", [
    "import hmac, hashlib\netag = hmac.new(k, m, hashlib.md5).hexdigest()\n",
    "import hmac\netag = hmac.digest(k, m, 'md5')\n",
    "import hashlib\netag = hashlib.sha256(b).hexdigest()\n",
    "import hashlib\nchecksum = hashlib.pbkdf2_hmac('sha1', p, s, 1)\n",
    "import hashlib\netag = hashlib.sha256(b, usedforsecurity=False).hexdigest()\n",
])
def test_context_only_for_md5_sha1_hash_primitive(tmp_path, source):
    _write(tmp_path, "m.py", source)
    found = det.scan(str(tmp_path), _never)
    assert found and all("context" not in d for d in found), found


def test_context_is_per_call_site(tmp_path):
    contexts = _contexts(tmp_path, "import hashlib\n"
                                   "etag = hashlib.md5(body).hexdigest()\n"
                                   "token = hashlib.md5(secret).hexdigest()\n")
    assert contexts == {2: "non-security", 3: None}


@pytest.mark.parametrize("name, expected", [
    ("etag", True), ("ETag", True), ("Etag", True), ("e_tag", True), ("cacheKey", True),
    ("CACHE_KEY", True), ("md5_checksum", True), ("CheckSum", True), ("dedupe_key", True),
    ("dedup", True), ("checksums", True), ("Cache-Control", True),
    ("cached", False), ("cachepassword", False), ("cache_password", False), ("digest", False),
    ("etagSignature", False), ("x" * 200 + "_etag", False), (None, False),
])
def test_sink_name_matching(name, expected):
    assert det._matches(name) is expected


def test_flow_analysis_is_bounded(tmp_path):
    # a long single-assignment chain stops at the depth limit (no context);
    # a short one reaches the sink.
    long_chain = "".join(f"v{i + 1} = v{i}\n" for i in range(20))
    contexts = _contexts(tmp_path, f"import hashlib\nv0 = hashlib.md5(b).hexdigest()\n{long_chain}etag = v20\n")
    assert contexts == {2: None}
    contexts = _contexts(tmp_path, "import hashlib\nv0 = hashlib.md5(b).hexdigest()\nv1 = v0\netag = v1\n")
    assert contexts == {2: "non-security"}


def test_flow_analysis_is_linear_in_name_uses(tmp_path):
    # each hop reads the previous name k times; unmemoised this was ~k**8
    # (k=5 took seconds, k=20 never finished).
    k = 20
    lines = ["import hashlib", 'x0 = hashlib.md5(b"").hexdigest()']
    lines += [f'x{i} = f"' + ("{x%d}" % (i - 1)) * k + '"' for i in range(1, 8)]
    lines += ["cache = {}", "cache[x7] = 1"]
    start = time.monotonic()
    contexts = _contexts(tmp_path, "\n".join(lines) + "\n")
    assert time.monotonic() - start < 5
    assert contexts == {2: "non-security"}
