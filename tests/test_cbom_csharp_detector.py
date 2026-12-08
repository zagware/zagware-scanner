"""Phase 4 C# CBOM detector (docs/specs/cbom.md §7 Phase 4). Rules are data
(src/zagware_cbom/rules/csharp.json); every rule id has a positive case here
and the coverage guard below fails when a rule is added without one."""
from __future__ import annotations

import copy
import json
import os
import textwrap
from pathlib import Path

import pytest

import scanner
from zagware_cbom import csharp_detector as det
from zagware_cbom.lex_csharp import tokenize

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_FILE = REPO_ROOT / "src" / "zagware_cbom" / "rules" / "csharp.json"
CSHARP_APP = Path(__file__).resolve().parent / "fixtures" / "cbom" / "csharp-app"

SSC = ("using System;\nusing System.Net;\nusing System.Security.Cryptography;\n"
       "using System.Security.Authentication;\n")
JWT = "using Microsoft.IdentityModel.Tokens;\n"
BC = ("using Org.BouncyCastle.Crypto.Digests;\nusing Org.BouncyCastle.Crypto.Engines;\n"
      "using Org.BouncyCastle.Crypto.Modes;\nusing Org.BouncyCastle.Crypto.Macs;\n"
      "using Org.BouncyCastle.Crypto.Generators;\nusing Org.BouncyCastle.Crypto.Signers;\n"
      "using Org.BouncyCastle.Crypto.Agreement;\nusing Org.BouncyCastle.Security;\n")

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


def _scan_src(tmp_path: Path, source: str, name: str = "A.cs") -> set[Key]:
    _write(tmp_path, name, source)
    return _keys(det.scan(str(tmp_path), _never))


def _cs(body: str, usings: str = SSC) -> str:
    return usings + "namespace App;\nclass A {\n  void F(byte[] data, byte[] key, string pwd, byte[] salt) {\n" + \
        body + "\n  }\n}\n"


# (source, expected {(rule_id, family, parameter, mode)}); the source must
# produce exactly the expected set.
POSITIVE: list[tuple[str, set[Key]]] = [
    (_cs("MD5.Create();\nSHA256.HashData(data);\nnew SHA1Managed();\nSHA3_384.Create();\n"
         "new SHA512CryptoServiceProvider();\nShake128.HashData(data, 32);"),
     {("ZCB-CS-0001", "MD5", "", ""), ("ZCB-CS-0001", "SHA-2", "256", ""), ("ZCB-CS-0001", "SHA-1", "", ""),
      ("ZCB-CS-0001", "SHA-3", "384", ""), ("ZCB-CS-0001", "SHA-2", "512", ""), ("ZCB-CS-0001", "SHA-3", "", "")}),
    (_cs("new HMACMD5(key);\nHMACSHA256.HashData(key, data);\nnew HMACSHA3_512(key);\nnew MACTripleDES(key);"),
     {("ZCB-CS-0002", "HMAC", "MD5", ""), ("ZCB-CS-0002", "HMAC", "SHA-256", ""),
      ("ZCB-CS-0002", "HMAC", "SHA3-512", ""), ("ZCB-CS-0002", "3DES", "", "")}),
    (_cs("var a = Aes.Create();\na.Mode = CipherMode.ECB;\nvar d = DES.Create();\n"
         "var t = new TripleDESCryptoServiceProvider { Mode = CipherMode.CFB };\n"
         "var r = new RijndaelManaged();\nr.KeySize = 192;\nr.Mode = CipherMode.OFB;\nvar rc = RC2.Create();"),
     {("ZCB-CS-0003", "AES", "", "ecb"), ("ZCB-CS-0003", "DES", "", "cbc"), ("ZCB-CS-0003", "3DES", "", "cfb"),
      ("ZCB-CS-0003", "AES", "192", "ofb"), ("ZCB-CS-0003", "RC2", "", "cbc")}),
    (_cs("new AesGcm(key, 16);\nnew AesCcm(key);\nnew ChaCha20Poly1305(key);"),
     {("ZCB-CS-0004", "AES", "", "gcm"), ("ZCB-CS-0004", "AES", "", "ccm"),
      ("ZCB-CS-0004", "ChaCha20-Poly1305", "256", "")}),
    (_cs("RSA.Create(1024);\nRSA.Create();\nnew RSACryptoServiceProvider();\nnew RSACng(4096);\n"
         "DSA.Create(2048);\nnew DSACryptoServiceProvider();\nvar k = RSA.Create();\nk.KeySize = 3072;"),
     {("ZCB-CS-0005", "RSA", "1024", ""), ("ZCB-CS-0005", "RSA", "", ""), ("ZCB-CS-0005", "RSA", "4096", ""),
      ("ZCB-CS-0005", "DSA", "2048", ""), ("ZCB-CS-0005", "DSA", "1024", ""), ("ZCB-CS-0005", "RSA", "3072", "")}),
    (_cs("ECDsa.Create(ECCurve.NamedCurves.nistP256);\nECDiffieHellman.Create(ECCurve.NamedCurves.brainpoolP384r1);\n"
         "new ECDsaCng(521);\nvar e = ECDsa.Create();\ne.GenerateKey(ECCurve.CreateFromFriendlyName(\"secp256k1\"));"),
     {("ZCB-CS-0006", "ECDSA", "P-256", ""), ("ZCB-CS-0006", "ECDH", "brainpoolP384r1", ""),
      ("ZCB-CS-0006", "ECDSA", "P-521", ""), ("ZCB-CS-0006", "ECDSA", "secp256k1", "")}),
    (_cs("new Rfc2898DeriveBytes(pwd, salt);\nnew Rfc2898DeriveBytes(pwd, salt, 600000, HashAlgorithmName.SHA512);\n"
         "Rfc2898DeriveBytes.Pbkdf2(pwd, salt, 600000, HashAlgorithmName.SHA256, 32);\n"
         "new Rfc2898DeriveBytes(pwd, salt, 1000, alg);"),
     {("ZCB-CS-0007", "PBKDF2", "SHA-1", ""), ("ZCB-CS-0007", "PBKDF2", "SHA-512", ""),
      ("ZCB-CS-0007", "PBKDF2", "SHA-256", ""), ("ZCB-CS-0007", "PBKDF2", "", "")}),
    (_cs("new PasswordDeriveBytes(pwd, salt);\nnew PasswordDeriveBytes(pwd, salt, \"MD5\", 100);"),
     {("ZCB-CS-0008", "SHA-1", "", ""), ("ZCB-CS-0008", "MD5", "", "")}),
    (_cs("HKDF.DeriveKey(HashAlgorithmName.SHA256, key, 32);\nHKDF.Extract(HashAlgorithmName.MD5, key);"),
     {("ZCB-CS-0009", "HKDF", "SHA-256", ""), ("ZCB-CS-0009", "HKDF", "MD5", "")}),
    (_cs("IncrementalHash.CreateHMAC(HashAlgorithmName.SHA1, key);\n"
         "CryptographicOperations.HmacData(HashAlgorithmName.SHA384, key, data);"),
     {("ZCB-CS-0010", "HMAC", "SHA-1", ""), ("ZCB-CS-0010", "HMAC", "SHA-384", "")}),
    (_cs("rsa.SignData(data, HashAlgorithmName.MD5, padding);\n"
         "var h = new HashAlgorithmName(\"SHA1\");\nvar o = HashAlgorithmName.FromOid(\"2.16.840.1.101.3.4.2.1\");"),
     {("ZCB-CS-0011", "MD5", "", ""), ("ZCB-CS-0011", "SHA-1", "", ""), ("ZCB-CS-0011", "SHA-2", "256", "")}),
    (_cs("var c = ECCurve.NamedCurves.nistP521;\nvar v = ECCurve.CreateFromValue(\"1.2.840.10045.3.1.7\");"),
     {("ZCB-CS-0012", "ECDSA", "P-521", ""), ("ZCB-CS-0012", "ECDSA", "P-256", "")}),
    (_cs("IncrementalHash.CreateHash(HashAlgorithmName.SHA1);\n"
         "CryptographicOperations.HashData(HashAlgorithmName.SHA3_256, data);\nIncrementalHash.CreateHash(name);"),
     {("ZCB-CS-0013", "SHA-1", "", ""), ("ZCB-CS-0013", "SHA-3", "256", "")}),
    (_cs("RandomNumberGenerator.GetBytes(32);\nusing var rng = RandomNumberGenerator.Create();\n"
         "new RNGCryptoServiceProvider();"),
     {("ZCB-CS-0014", "CSPRNG", "", "")}),
    (_cs("MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);\nMLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);\n"
         "SlhDsa.ImportSubjectPublicKeyInfo(data);"),
     {("ZCB-CS-0015", "ML-KEM", "1024", ""), ("ZCB-CS-0015", "ML-DSA", "65", ""), ("ZCB-CS-0015", "SLH-DSA", "", "")}),
    (_cs("var alg = MLKemAlgorithm.MLKem512;\nvar s = SlhDsaAlgorithm.SlhDsaSha2_128s;"),
     {("ZCB-CS-0016", "ML-KEM", "512", ""), ("ZCB-CS-0016", "SLH-DSA", "SHA2-128s", "")}),
    (_cs("stream.AuthenticateAsClient(host, null, SslProtocols.Ssl3 | SslProtocols.Tls13, false);\n"
         "handler.SslProtocols = SslProtocols.Tls11;\n"
         "ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls;\n"
         "ServicePointManager.SecurityProtocol = SecurityProtocolType.SystemDefault;"),
     {("ZCB-CS-0017", "SSL", "3", ""), ("ZCB-CS-0017", "TLS", "1.3", ""), ("ZCB-CS-0017", "TLS", "1.1", ""),
      ("ZCB-CS-0017", "TLS", "1.0", "")}),
    (_cs("new SigningCredentials(k, SecurityAlgorithms.None);\nnew SigningCredentials(k, SecurityAlgorithms.HmacSha256);\n"
         "var x = SecurityAlgorithms.RsaSha256Signature;", SSC + JWT),
     {("ZCB-CS-0018", "JWT-none", "", ""), ("ZCB-CS-0018", "HMAC", "SHA-256", ""), ("ZCB-CS-0018", "RSA", "", "")}),
    (_cs("new SigningCredentials(k, \"none\");\nnew SigningCredentials(k, \"HS512\");\nnew SigningCredentials(k, alg);",
         SSC + JWT),
     {("ZCB-CS-0019", "JWT-none", "", ""), ("ZCB-CS-0019", "HMAC", "SHA-512", "")}),
    (_cs("var p = new TokenValidationParameters { ValidAlgorithms = new[] { \"none\", \"ES256\" } };\n"
         "p.ValidAlgorithms = [\"RS256\"];\np.ValidAlgorithms = new List<string> { \"HS256\" };", SSC + JWT),
     {("ZCB-CS-0020", "JWT-none", "", ""), ("ZCB-CS-0020", "ECDSA", "P-256", ""), ("ZCB-CS-0020", "RSA", "", ""),
      ("ZCB-CS-0020", "HMAC", "SHA-256", "")}),
    (_cs("CryptoConfig.CreateFromName(\"SHA1\");\nHMAC.Create(\"HMACMD5\");\n"
         "var s = SymmetricAlgorithm.Create(\"TripleDES\");\ns.Mode = CipherMode.ECB;\n"
         "AsymmetricAlgorithm.Create(\"RSA\");\nCryptoConfig.MapNameToOID(\"MD5\");"),
     {("ZCB-CS-0021", "SHA-1", "", ""), ("ZCB-CS-0021", "HMAC", "MD5", ""), ("ZCB-CS-0021", "3DES", "", "ecb"),
      ("ZCB-CS-0021", "RSA", "", ""), ("ZCB-CS-0021", "MD5", "", "")}),
    (_cs("formatter.SetHashAlgorithm(\"SHA1\");\ncsp.SignData(data, \"MD5\");\n"
         "csp.VerifyHash(data, \"1.3.14.3.2.26\", sig);"),
     {("ZCB-CS-0022", "SHA-1", "", ""), ("ZCB-CS-0022", "MD5", "", "")}),
    (_cs("CipherUtilities.GetCipher(\"AES/ECB/PKCS7Padding\");\nCipherUtilities.GetCipher(\"DESede\");\n"
         "CipherUtilities.GetCipher(\"AES/GCM/NoPadding\");", BC),
     {("ZCB-CS-0023", "AES", "", "ecb"), ("ZCB-CS-0023", "3DES", "", "ecb"), ("ZCB-CS-0023", "AES", "", "gcm")}),
    (_cs("DigestUtilities.GetDigest(\"MD5\");\nMacUtilities.GetMac(\"HMAC-SHA1\");\n"
         "GeneratorUtilities.GetKeyPairGenerator(\"RSA\");\nGeneratorUtilities.GetKeyGenerator(\"DESede\");", BC),
     {("ZCB-CS-0024", "MD5", "", ""), ("ZCB-CS-0024", "HMAC", "SHA-1", ""), ("ZCB-CS-0024", "RSA", "", ""),
      ("ZCB-CS-0024", "3DES", "", "")}),
    (_cs("SignerUtilities.GetSigner(\"SHA1withRSA\");\nSignerUtilities.GetSigner(\"Ed25519\");", BC),
     {("ZCB-CS-0025", "RSA", "", ""), ("ZCB-CS-0026", "SHA-1", "", ""), ("ZCB-CS-0025", "EdDSA", "Ed25519", "")}),
    (_cs("new MD5Digest();\nnew Sha3Digest(512);\nnew RipeMD160Digest();", BC),
     {("ZCB-CS-0027", "MD5", "", ""), ("ZCB-CS-0027", "SHA-3", "512", ""), ("ZCB-CS-0027", "RIPEMD-160", "", "")}),
    (_cs("new CbcBlockCipher(new DesEngine());\nnew RC4Engine();\nnew GcmBlockCipher(AesUtilities.CreateEngine());\n"
         "new PaddedBufferedBlockCipher(new AesEngine());\nnew BlowfishEngine();", BC),
     {("ZCB-CS-0028", "DES", "", "cbc"), ("ZCB-CS-0028", "RC4", "", ""), ("ZCB-CS-0028", "AES", "", "gcm"),
      ("ZCB-CS-0028", "AES", "", "ecb"), ("ZCB-CS-0028", "Blowfish", "", "")}),
    (_cs("new RsaKeyPairGenerator();\nnew ECDsaSigner();\nnew Ed25519Signer();\nnew X25519Agreement();", BC),
     {("ZCB-CS-0029", "RSA", "", ""), ("ZCB-CS-0029", "ECDSA", "", ""), ("ZCB-CS-0029", "EdDSA", "Ed25519", ""),
      ("ZCB-CS-0029", "X25519", "", "")}),
    (_cs("new HMac(new Sha1Digest());\nnew Pkcs5S2ParametersGenerator();\nnew HkdfBytesGenerator(d);\n"
         "SCrypt.Generate(p, s, 16384, 8, 1, 32);", BC),
     {("ZCB-CS-0030", "HMAC", "SHA-1", ""), ("ZCB-CS-0030", "PBKDF2", "SHA-1", ""), ("ZCB-CS-0030", "HKDF", "", ""),
      ("ZCB-CS-0030", "scrypt", "", "")}),
    (_cs("rsa.SignData(data, name, RSASignaturePadding.Pss);\n"
         "rsa.VerifyHash(data, key, name, RSASignaturePadding.Pkcs1);"),
     {("ZCB-CS-0031", "RSA", "", "pss"), ("ZCB-CS-0031", "RSA", "", "pkcs1v15")}),
    (SSC + "using System.Security.Cryptography.X509Certificates;\nnamespace App;\nclass A {\n  ECDsa _ec;\n"
           "  byte[] F(byte[] d, RSA rsa, X509Certificate2 c, object o, RSASignaturePadding pad, HashAlgorithmName h) {\n"
           "    _ec.SignData(d, h);\n    rsa.VerifyData(d, d, h, pad);\n    c.GetDSAPrivateKey().SignData(d, h);\n"
           "    ((ECDsaCng)o).VerifyHash(d, d);\n    ((RSACryptoServiceProvider)o).SignData(d, h);\n"
           "    return null;\n  }\n}\n",
     {("ZCB-CS-0032", "ECDSA", "", ""), ("ZCB-CS-0032", "RSA", "", ""), ("ZCB-CS-0032", "DSA", "", ""),
      ("ZCB-CS-0032", "RSA", "", "pkcs1v15")}),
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
    assert len(ids) == len(set(ids)) and ids == sorted(ids)
    assert all(r["note"].strip() for r in rules)


def test_every_table_family_and_parameter_classifies():
    """Every (family, parameter) the rules can emit is understood by the
    scanner's classification table (no 'unknown' classical status)."""
    doc = json.loads(RULES_FILE.read_text())
    unknown = []
    for name, table in doc["tables"].items():
        for key, entry in table["entries"].items():
            if "family" in entry and scanner._classify(entry["family"], entry["parameter"])[0] == "unknown":
                unknown.append((name, key))
            if "display" in entry and entry["display"] and \
                    scanner._classify("HMAC", entry["display"])[0] == "unknown":
                unknown.append((name, key, "display"))
    for rule in doc["rules"]:
        if rule.get("family") and scanner._classify(rule["family"], "")[0] == "unknown":
            unknown.append(("rule", rule["id"]))
    assert unknown == []


def _bad_rules(tmp_path, monkeypatch, mutate) -> None:
    doc = json.loads(RULES_FILE.read_text())
    mutate(doc)
    path = tmp_path / "csharp.json"
    path.write_text(json.dumps(doc))
    monkeypatch.setattr(det, "_RULES_PATH", path)
    with pytest.raises(ValueError):
        det._Rules()


def _rule(doc: dict, rid: str) -> dict:
    return next(r for r in doc["rules"] if r["id"] == rid)


@pytest.mark.parametrize("mutate", [
    lambda d: d["rules"].append(copy.deepcopy(d["rules"][2])),
    lambda d: d["tables"]["hash"]["entries"]["md5"].update(family="MD6"),
    lambda d: d["tables"]["hash"]["entries"]["md5"].update(primitive="magic"),
    lambda d: d["rules"][2].update(asset_type="thing"),
    lambda d: d["rules"][2].update(kind="mystery"),
    lambda d: d["rules"][2].update(id="ZCB-CS-12"),
    lambda d: d["tables"]["hash"]["strings"].update(sha="nope"),
    lambda d: d["tables"]["hash"]["entries"].update(MD5={"family": "MD5", "primitive": "hash", "parameter": ""}),
    lambda d: _rule(d, "ZCB-CS-0007")["arg"].update(values="ZCB-CS-0001"),
    lambda d: _rule(d, "ZCB-CS-0007")["arg"].update(default="nope"),
    lambda d: _rule(d, "ZCB-CS-0009")["arg"].update(use="everything"),
    lambda d: _rule(d, "ZCB-CS-0001")["tables"].update(classes=["no_such_table"]),
    lambda d: _rule(d, "ZCB-CS-0002")["tables"].update(classes=["hash"]),
    lambda d: _rule(d, "ZCB-CS-0025").update(digest_rule="ZCB-CS-0001"),
    lambda d: _rule(d, "ZCB-CS-0032").update(padding_rule="ZCB-CS-0001"),
    lambda d: _rule(d, "ZCB-CS-0032")["getters"].update(GetAesKey="Aes"),
    lambda d: _rule(d, "ZCB-CS-0031").update(operations=["SignData"]),
], ids=["duplicate-id", "unknown-family", "unknown-primitive", "bad-asset-type", "unknown-kind", "malformed-id",
        "alias-to-missing-entry", "unnormalised-key", "values-not-a-member-rule", "default-not-in-table",
        "unknown-use", "unknown-table", "class-listed-twice", "digest-rule-wrong-kind", "padding-rule-wrong-kind",
        "getter-to-unknown-key", "operations-outside-keyop"])
def test_invalid_rules_fail_to_load(tmp_path, monkeypatch, mutate):
    _bad_rules(tmp_path, monkeypatch, mutate)


# ---- spec acceptance and classification -------------------------------------

def _classified(tmp_path: Path, source: str) -> dict[tuple[str, str, str], dict]:
    _write(tmp_path, "A.cs", source)
    out = {}
    for d in det.scan(str(tmp_path), _never):
        finding = scanner._cbom_from_detection(d)
        assert finding is not None
        out[(d["family"], d["parameter"], d["mode"])] = finding
    return out


def test_spec_acceptance_classification(tmp_path):
    found = _classified(tmp_path, _cs(
        "MD5.Create();\nvar aes = Aes.Create();\naes.Mode = CipherMode.ECB;\nRSA.Create(1024);\n"
        "var p = SslProtocols.Tls11;\nECDsa.Create(ECCurve.NamedCurves.nistP384);\n"
        "MLKem.GenerateKey(MLKemAlgorithm.MLKem768);\nvar c = new AesGcm(key, 16);"))
    md5 = found[("MD5", "", "")]
    assert (md5["classical_status"], md5["severity"]) == ("broken", "HIGH")
    aes = found[("AES", "", "ecb")]
    assert (aes["classical_status"], aes["severity"]) == ("broken", "HIGH")
    rsa = found[("RSA", "1024", "")]
    assert (rsa["classical_status"], rsa["severity"]) == ("broken", "HIGH")
    tls = found[("TLS", "1.1", "")]
    assert (tls["asset_type"], tls["classical_status"], tls["severity"]) == ("protocol", "broken", "HIGH")
    ec = found[("ECDSA", "P-384", "")]
    assert (ec["classical_status"], ec["quantum_status"], ec["severity"]) == ("acceptable", "vulnerable", "LOW")
    mlkem = found[("ML-KEM", "768", "")]
    assert (mlkem["quantum_status"], mlkem["severity"]) == ("resistant", None)
    gcm = found[("AES", "", "gcm")]
    assert gcm["classical_status"] == "acceptable"
    assert {f["detector"] for f in found.values()} == {"zagware:csharp"}


# ---- negatives ---------------------------------------------------------------

NEGATIVE = {
    "comments": _cs("// MD5.Create();\n/* RSA.Create(1024); SslProtocols.Tls11 */\n/// <c>DES.Create()</c>"),
    "preprocessor lines": _cs("#if LEGACY_MD5_Create\n#region SslProtocols.Tls\n#endregion\n#endif"),
    "strings are values": _cs("var a = \"MD5.Create()\";\nvar b = @\"SslProtocols.Tls11\";\n"
                              "var c = \"\"\"\n    RSA.Create(1024)\n    \"\"\";"),
    "interpolated strings": _cs("var a = $\"{MD5.Create()}\";\nvar b = $@\"{SslProtocols.Tls}\";\n"
                                "var c = $\"\"\"{RSA.Create(512)}\"\"\";\n"
                                "CryptoConfig.CreateFromName($\"{name}\");\nHMAC.Create($\"HMAC{bits}\");"),
    "unimported MD5": "namespace App;\nclass A { void F() { MD5.Create(); SHA1.HashData(d); RSA.Create(1024);"
                      " var p = SslProtocols.Tls; } }\n",
    "project class shadows the import": _cs("", SSC).replace("class A {", "class MD5 { public static MD5 Create() => new(); }\n"
                                                         "class A {") + "class B { object x = MD5.Create(); }\n",
    "unrelated namespace": "using System.Text;\nclass A { void F() { var h = MD5.Create(); } }\n",
    "comparisons, removals, tests and case labels": _cs(
        "if (p == SslProtocols.Tls) {}\nif (SslProtocols.Ssl3 != p) {}\np &= ~SslProtocols.Tls11;\n"
        "if (p.HasFlag(SslProtocols.Tls)) {}\nswitch (p) { case SslProtocols.Ssl2: break; }\n"
        "var s = p switch { SslProtocols.Tls11 => 1, _ => 0 };\nif (h == HashAlgorithmName.MD5) {}"),
    "os default pins nothing": _cs("ServicePointManager.SecurityProtocol = SecurityProtocolType.SystemDefault;\n"
                                   "handler.SslProtocols = SslProtocols.None;\nvar d = SslProtocols.Default;"),
    "non-literal algorithm names": _cs("CryptoConfig.CreateFromName(name);\nHashAlgorithm.Create(cfg.Alg);\n"
                                       "IncrementalHash.CreateHash(alg);\nformatter.SetHashAlgorithm(name);"),
    "unknown names": _cs("CryptoConfig.CreateFromName(\"Camellia\");\nformatter.SetHashAlgorithm(\"" + "x" * 200 +
                         "\");\nnew SigningCredentials(k, \"XYZ\");"),
    "jwt literals outside their APIs": _cs("var s = \"none\";\nvar arr = new[] { \"HS256\", \"none\" };", SSC + JWT),
    "valid algorithms without an identity model import": _cs("p.ValidAlgorithms = new[] { \"none\" };"),
    "legacy method names need the crypto import": "class A { void F() { f.SetHashAlgorithm(\"SHA1\"); } }\n",
    "bouncycastle needs its namespace": _cs("new MD5Digest();\nnew AesEngine();\n"
                                            "CipherUtilities.GetCipher(\"DES\");", "using Org.BouncyCastle;\n"),
    "reassigned constant": SSC + "class A { const string X = \"x\"; string T = \"MD5\"; void F() {\n"
                                 "T = Load();\nCryptoConfig.CreateFromName(T); } }\n",
    "sign calls on an unknown receiver": _cs("key.SignData(data, h);\nthis.a.b.SignData(data, h);\n"
                                             "GetKey().VerifyData(data, data, h);\n((Foo)o).SignHash(data, h);"),
    "inherited key under several generic key types": SSC + "class D : Base<RSA, ECDsa> {\n"
                                                           "  byte[] F(byte[] d) => _key.SignData(d, h);\n}\n",
    "key type in a generic constraint": SSC + "class E<T> where T : IKey<ECDsa> {\n"
                                              "  byte[] F(byte[] d) => _key.SignData(d, h);\n}\n",
    "inherited name declared in the file": SSC + "class C : Base<ECDsa> {\n  Foo _key;\n"
                                                 "  byte[] F(byte[] d) => _key.SignData(d, h);\n}\n",
    "x509 getters need their import": _cs("c.GetECDsaPrivateKey().SignData(data, h);"),
}


@pytest.mark.parametrize("source", NEGATIVE.values(), ids=NEGATIVE.keys())
def test_negative(tmp_path, source):
    assert _scan_src(tmp_path, source) == set()


def test_mode_on_a_different_variable(tmp_path):
    found = _scan_src(tmp_path, _cs("var aes = Aes.Create();\nvar other = Aes.Create();\n"
                                    "other.Mode = CipherMode.ECB;\nthird.Mode = CipherMode.CBC;"))
    assert found == {("ZCB-CS-0003", "AES", "", "cbc"), ("ZCB-CS-0003", "AES", "", "ecb")}
    _write(tmp_path, "A.cs", _cs("var aes = Aes.Create();\nhelper.Mode = CipherMode.ECB;"))
    assert [(d["line"], d["mode"]) for d in det.scan(str(tmp_path), _never)] == [(8, "cbc")]


# ---- lexer -------------------------------------------------------------------

@pytest.mark.parametrize("source,kinds", [
    ('"a\\"b\\u0041"', [("string", 'a"bA')]),
    ('@"C:\\x ""q"""', [("string", 'C:\\x "q"')]),
    ('$"x{{y}}"', [("string", "x{y}")]),
    ('$"x{a["k"]}y"', [("template", None)]),
    ('$@"{a}"', [("template", None)]),
    ('@$"{a}"', [("template", None)]),
    ('"""\n    MD5\n    """', [("string", "MD5")]),
    ('$$"""{x}{{y}}"""', [("template", None)]),
    ('$$"""{x}"""', [("string", "{x}")]),
    ("'\\''", [("char", "'")]),
    ("1_024UL", [("number", "1_024UL")]),
    ("0x400", [("number", "0x400")]),
    ("@class", [("ident", "class")]),
])
def test_lexer_literals(source, kinds):
    got = [(t.kind, t.value if kind_value is not None else None)
           for t, (_, kind_value) in zip(tokenize(source), kinds)]
    assert got == kinds
    assert len(tokenize(source)) == len(kinds)


def test_lexer_lines_and_preprocessor():
    toks = tokenize('#if X\nA /* 1\n2 */ B\n@"x\ny" C\n  #pragma warning disable\nD // E\n')
    assert [(t.value, t.line) for t in toks] == [("A", 2), ("B", 3), ("x\ny", 4), ("C", 5), ("D", 7)]


# ---- resolution, constants, tracking -----------------------------------------

RESOLUTION = {
    "fully qualified, no using": (
        "class A { void F() { System.Security.Cryptography.MD5.Create(); "
        "var p = System.Security.Authentication.SslProtocols.Tls; } }",
        {("ZCB-CS-0001", "MD5", "", ""), ("ZCB-CS-0017", "TLS", "1.0", "")}),
    "global:: prefix": (
        "class A { void F() { global::System.Security.Cryptography.SHA1.Create(); "
        "new global::System.Security.Cryptography.HMACMD5(); } }",
        {("ZCB-CS-0001", "SHA-1", "", ""), ("ZCB-CS-0002", "HMAC", "MD5", "")}),
    "using alias": (
        "using Hash = System.Security.Cryptography.MD5;\nusing Crypto = System.Security.Cryptography;\n"
        "class A { void F() { Hash.Create(); Crypto.DES.Create(); } }",
        {("ZCB-CS-0001", "MD5", "", ""), ("ZCB-CS-0003", "DES", "", "cbc")}),
    "using static": (
        "using static System.Security.Authentication.SslProtocols;\n"
        "using static System.Security.Cryptography.RandomNumberGenerator;\n"
        "class A { void F() { Use(Tls11); var b = GetBytes(16); } }",
        {("ZCB-CS-0017", "TLS", "1.1", ""), ("ZCB-CS-0014", "CSPRNG", "", "")}),
    "enclosing namespace": (
        "namespace System.Security.Cryptography.Tests { class A { void F() { MD5.Create(); } } }",
        {("ZCB-CS-0001", "MD5", "", "")}),
    "constants": (
        SSC + "class A { const int Bits = 1024; private static readonly string Name = \"SHA1\";\n"
              "void F() { RSA.Create(Bits); CryptoConfig.CreateFromName(Name); } }",
        {("ZCB-CS-0005", "RSA", "1024", ""), ("ZCB-CS-0021", "SHA-1", "", "")}),
    "bound value": (
        _cs("var h = HashAlgorithmName.SHA1;\nnew Rfc2898DeriveBytes(pwd, salt, 1000, h);\n"
            "var c = ECCurve.NamedCurves.nistP384;\nECDiffieHellman.Create(c);"),
        {("ZCB-CS-0007", "PBKDF2", "SHA-1", ""), ("ZCB-CS-0006", "ECDH", "P-384", "")}),
    "bouncycastle fully qualified": (
        "class A { object d = new Org.BouncyCastle.Crypto.Digests.Sha1Digest(); }",
        {("ZCB-CS-0027", "SHA-1", "", "")}),
}


@pytest.mark.parametrize("source,expected", RESOLUTION.values(), ids=RESOLUTION.keys())
def test_resolution(tmp_path, source, expected):
    assert _scan_src(tmp_path, source) == expected


def test_global_usings_and_csproj_items_apply_to_the_tree(tmp_path):
    _write(tmp_path, "GlobalUsings.cs", "global using System.Security.Cryptography;\n"
                                        "global using Auth = System.Security.Authentication.SslProtocols;\n")
    _write(tmp_path, "App.csproj", '<Project><ItemGroup><Using Include="System.Net" />'
                                   '<Using Include="System.Security.Authentication.SslProtocols" Static="true" />'
                                   "</ItemGroup></Project>\n")
    _write(tmp_path, "src/A.cs", "class A { void F() { MD5.Create(); var p = Auth.Tls; } }\n")
    _write(tmp_path, "src/B.cs", "class B { void F() { Use(Ssl3); var s = SecurityProtocolType.Tls11; } }\n")
    _write(tmp_path, "src/C.cs", "class C { int x = 1; }\n")
    stats: dict = {}
    found = det.scan(str(tmp_path), _never, stats)
    assert sorted((d["file_path"], d["family"], d["parameter"]) for d in found) == [
        ("src/A.cs", "MD5", ""), ("src/A.cs", "TLS", "1.0"), ("src/B.cs", "SSL", "3"), ("src/B.cs", "TLS", "1.1")]
    assert stats == {"files_seen": 5, "files_parsed": 5, "files_skipped": 0, "files_prefiltered": 0}


def test_irrelevant_global_usings_keep_the_prefilter(tmp_path):
    _write(tmp_path, "GlobalUsings.cs", "global using System;\nglobal using System.Linq;\n")
    _write(tmp_path, "A.cs", "class A { void F() { MD5.Create(); } }\n")
    stats: dict = {}
    assert det.scan(str(tmp_path), _never, stats) == []
    assert stats == {"files_seen": 2, "files_parsed": 0, "files_skipped": 0, "files_prefiltered": 2}


def test_tracking_binds_settings_to_the_right_creation(tmp_path):
    source = _cs(
        "var a = Aes.Create();\n"                                  # line 8
        "a.Mode = CipherMode.ECB;\na.KeySize = 128;\na.KeySize = 256;\n"
        "var a2 = new AesManaged { Mode = CipherMode.CBC, KeySize = 192 };\n"  # line 12
        "a = Aes.Create();\n"                                      # line 13: rebinding
        "a.EncryptEcb(data, PaddingMode.PKCS7);\n"
        "var r = RSA.Create(2048);\nr.KeySize = bits;\n"           # line 15: non-literal size
        "var e = ECDsa.Create();\ne.KeySize = 384;")               # line 17
    _write(tmp_path, "A.cs", source)
    found = det.scan(str(tmp_path), _never)
    assert [(d["line"], d["family"], d["parameter"], d["mode"]) for d in found] == [
        (8, "AES", "128", "ecb"), (8, "AES", "256", "ecb"), (12, "AES", "192", "cbc"), (13, "AES", "", "ecb"),
        (15, "RSA", "", ""), (17, "ECDSA", "P-384", "")]


def test_settings_on_a_declared_parameter_or_field(tmp_path):
    source = SSC + ("class A {\n  private readonly TripleDES _des;\n"
                    "  byte[] F(Aes aes, SymmetricAlgorithm any, byte[] d) {\n"
                    "    aes.Mode = CipherMode.ECB;\n"           # line 8
                    "    _des.EncryptCbc(d, iv);\n"              # line 9
                    "    any.Mode = CipherMode.ECB;\n"           # unknown family: nothing
                    "    aes.Padding = PaddingMode.None;\n"
                    "    return null;\n  }\n}\n")
    _write(tmp_path, "A.cs", source)
    found = det.scan(str(tmp_path), _never)
    assert [(d["line"], d["family"], d["mode"], d["evidence"]) for d in found] == [
        (8, "AES", "ecb", "Aes.Mode"), (9, "3DES", "cbc", "TripleDES.EncryptCbc")]


def test_consumed_values_are_not_reported_twice(tmp_path):
    found = _scan_src(tmp_path, _cs(
        "new Rfc2898DeriveBytes(pwd, salt, 1000, HashAlgorithmName.SHA256);\n"
        "ECDsa.Create(ECCurve.NamedCurves.nistP256);\nMLKem.GenerateKey(MLKemAlgorithm.MLKem768);\n"
        "new HMac(new Sha256Digest());", SSC + BC))
    assert found == {("ZCB-CS-0007", "PBKDF2", "SHA-256", ""), ("ZCB-CS-0006", "ECDSA", "P-256", ""),
                     ("ZCB-CS-0015", "ML-KEM", "768", ""), ("ZCB-CS-0030", "HMAC", "SHA-256", "")}


def test_sign_calls_on_keys_known_in_the_file(tmp_path):
    source = SSC + ("class A<T> : CertificateAlgorithm<ECDsa> where T : class {\n"
                    "  byte[] F(byte[] d) => _privateKey.SignData(d, HashAlgorithmName.SHA256);\n"   # line 6
                    "  bool V(byte[] d, byte[] s) => this._publicKey?.VerifyData(d, s, Name) ?? false;\n"  # line 7
                    "}\n"
                    "class B {\n  byte[] F(byte[] d, object o, HashAlgorithmName h) {\n"
                    "    var pad = RSASignaturePadding.Pss;\n"                                  # line 11
                    "    ((RSA)o).SignData(d, h, pad);\n"
                    "    var k = ECDsa.Create(ECCurve.NamedCurves.nistP256);\n"                 # line 13
                    "    k.SignData(d, h);\n"
                    "    return null;\n  }\n}\n")
    _write(tmp_path, "A.cs", source)
    found = det.scan(str(tmp_path), _never)
    assert [(d["line"], d["rule_id"], d["family"], d["parameter"], d["mode"], d["evidence"]) for d in found] == [
        (6, "ZCB-CS-0011", "SHA-2", "256", "", "HashAlgorithmName.SHA256"),
        (6, "ZCB-CS-0032", "ECDSA", "", "", "ECDsa.SignData"),
        (7, "ZCB-CS-0032", "ECDSA", "", "", "ECDsa.VerifyData"),
        (11, "ZCB-CS-0031", "RSA", "", "pss", "RSASignaturePadding.Pss"),
        (13, "ZCB-CS-0006", "ECDSA", "P-256", "", "ECDsa.Create")]


def test_rsa_padding_is_a_separate_asset(tmp_path):
    found = _classified(tmp_path, _cs("RSA.Create(2048);\n"
                                      "rsa.SignData(data, h, RSASignaturePadding.Pss);\n"
                                      "rsa.VerifyData(data, key, h, RSASignaturePadding.Pkcs1);"))
    assert {k: f["asset_name"] for k, f in found.items()} == {
        ("RSA", "2048", ""): "RSA-2048", ("RSA", "", "pss"): "RSA-PSS", ("RSA", "", "pkcs1v15"): "RSA-PKCS1V15"}
    pss, pkcs1 = found[("RSA", "", "pss")], found[("RSA", "", "pkcs1v15")]
    assert pss["similarity_id"] != pkcs1["similarity_id"]
    assert (pss["classical_status"], pss["quantum_status"]) == scanner._classify("RSA", "")


NON_SECURITY = {
    "cache key": ("var k = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(s)));\n_cache.Set(k, s);", True),
    "etag property": ("using var md5 = MD5.Create();\n"
                      "response.ETag = Convert.ToBase64String(md5.ComputeHash(data));", True),
    "checksum field": ("var c = new MD5CryptoServiceProvider();\nthis.Checksum = c.ComputeHash(data);", True),
    "incremental hash": ("using var h = IncrementalHash.CreateHash(HashAlgorithmName.MD5);\nh.AppendData(data);\n"
                         "var etag = h.GetHashAndReset();", True),
    "returned from an expression-bodied cache key": (
        "}\n  string GetCacheKey(string s) => Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(s)));\n"
        "  void G() {", True),
    "credential veto": ("var k = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(pwd)));\n"
                        "_cache.Set(k, s);", False),
    "comparison": ("var ok = MD5.HashData(data).SequenceEqual(key);", False),
    "stored without a sink": ("var id = new Guid(MD5.HashData(data));\nStore(id);", False),
}


@pytest.mark.parametrize("body,marked", NON_SECURITY.values(), ids=NON_SECURITY.keys())
def test_non_security_hashing_context(tmp_path, body, marked):
    source = SSC + "using System.Text;\nnamespace App;\nclass A {\n" \
                   "  void F(byte[] data, byte[] key, string pwd, string s) {\n" + body + "\n  }\n}\n"
    _write(tmp_path, "A.cs", source)
    found = det.scan(str(tmp_path), _never)
    assert [d["family"] for d in found if d["primitive"] == "hash"] in (["MD5"], ["SHA-1"])
    assert [d.get("context") for d in found if d["primitive"] == "hash"] == (["non-security"] if marked else [None])
    finding = scanner._cbom_from_detection(next(d for d in found if d["primitive"] == "hash"))
    scanner._apply_cbom_policy([finding], {})
    assert finding["severity"] == ("INFO" if marked else "HIGH")


def test_non_security_context_is_only_for_digests(tmp_path):
    _write(tmp_path, "A.cs", _cs("var h = new HMACMD5(key);\nthis.Checksum = h.ComputeHash(data);\n"
                                 "var e = SHA256.HashData(data);\nthis.ETag = e;"))
    found = det.scan(str(tmp_path), _never)
    assert [(d["family"], d["parameter"], d.get("context")) for d in found] == [
        ("HMAC", "MD5", None), ("SHA-2", "256", None)]



def test_output_carries_no_source_text(tmp_path):
    _write(tmp_path, "A.cs", _cs(
        "CryptoConfig.CreateFromName(\"TOPSECRET\");\nvar k = \"TOPSECRETKEYBYTES\";\n"
        "formatter.SetHashAlgorithm(\"TOPSECRET\");\nSignerUtilities.GetSigner(\"TOPSECRETwithRSA\");\n"
        "var TOPSECRET = Aes.Create();\nTOPSECRET.Mode = CipherMode.ECB;\nMD5.Create();", SSC + BC))
    found = det.scan(str(tmp_path), _never)
    assert {(d["family"], d["mode"]) for d in found} == {("RSA", ""), ("AES", "ecb"), ("MD5", "")}
    assert "TOPSECRET" not in json.dumps(found)
    assert all(set(d) == {"asset_type", "primitive", "family", "parameter", "mode", "oid", "file_path", "line",
                          "rule_id", "evidence", "detector"} for d in found)


def test_malformed_input_never_raises():
    sources = [p.read_text() for p in sorted(CSHARP_APP.rglob("*.cs"))]
    sources += ["MD5.Create(", "using", "using static", "using X =", "global::", "namespace", "new", "= =",
                ") ( } {", "\x00\ufffd", '$"{', '$"{a', '@"', '"""', '$$"""{{', "'", "#", "/* open",
                SSC + "var a = Aes.Create(); a.Mode =", SSC + "new AesManaged {", SSC + "p.ValidAlgorithms = new[] {",
                SSC + "ECDsa.Create(ECCurve.NamedCurves.", SSC + "x.EncryptEcb("]
    glob = det.Usings()
    glob.add("namespace", "System.Security.Cryptography")
    glob.add("static", "System.Security.Authentication.SslProtocols")
    for src in sources:
        for cut in range(0, len(src) + 1, 5):
            det.detect_source(src[:cut], "x.cs")
            det.detect_source(src[:cut], "x.cs", glob)


# ---- tree walk ----------------------------------------------------------------

def test_fixture_csharp_app_full_set():
    stats: dict = {}
    found = det.scan(str(CSHARP_APP), _never, stats)
    assert all(d["detector"] == "zagware:csharp" for d in found)
    legacy = "src/Legacy/LegacyCrypto.cs"
    settings = "src/Legacy/Settings.cs"
    modern = "src/Modern/Modern.cs"
    assert [(d["file_path"], d["line"], d["rule_id"], d["asset_type"], d["primitive"], d["family"],
             d["parameter"], d["mode"], d["evidence"]) for d in found] == [
        (legacy, 14, "ZCB-CS-0001", "algorithm", "hash", "MD5", "", "", "MD5.Create"),
        (legacy, 20, "ZCB-CS-0003", "algorithm", "block-cipher", "AES", "128", "ecb", "Aes.Create"),
        (legacy, 27, "ZCB-CS-0005", "algorithm", "pke", "RSA", "1024", "", "RSA.Create"),
        (legacy, 30, "ZCB-CS-0011", "algorithm", "hash", "SHA-1", "", "", "HashAlgorithmName.SHA1"),
        (legacy, 30, "ZCB-CS-0031", "algorithm", "signature", "RSA", "", "pkcs1v15", "RSASignaturePadding.Pkcs1"),
        (legacy, 34, "ZCB-CS-0007", "algorithm", "kdf", "PBKDF2", "SHA-1", "", "new Rfc2898DeriveBytes"),
        (legacy, 38, "ZCB-CS-0002", "algorithm", "mac", "HMAC", "SHA-1", "", "new HMACSHA1"),
        (legacy, 42, "ZCB-CS-0017", "protocol", "other", "TLS", "1.0", "", "SecurityProtocolType.Tls"),
        (legacy, 42, "ZCB-CS-0017", "protocol", "other", "TLS", "1.2", "", "SecurityProtocolType.Tls12"),
        (settings, 7, "ZCB-CS-0017", "protocol", "other", "TLS", "1.1", "", "SslProtocols.Tls11"),
        (settings, 7, "ZCB-CS-0017", "protocol", "other", "TLS", "1.2", "", "SslProtocols.Tls12"),
        (settings, 9, "ZCB-CS-0001", "algorithm", "hash", "SHA-1", "", "", "SHA1.HashData"),
        (modern, 12, "ZCB-CS-0006", "algorithm", "signature", "ECDSA", "P-384", "", "ECDsa.Create"),
        (modern, 14, "ZCB-CS-0015", "algorithm", "kem", "ML-KEM", "768", "", "MLKem.GenerateKey"),
        (modern, 18, "ZCB-CS-0004", "algorithm", "ae", "AES", "", "gcm", "new AesGcm"),
        (modern, 25, "ZCB-CS-0018", "algorithm", "signature", "ECDSA", "P-384", "", "SecurityAlgorithms.EcdsaSha384"),
        (modern, 25, "ZCB-CS-0020", "algorithm", "other", "JWT-none", "", "", "ValidAlgorithms"),
        (modern, 30, "ZCB-CS-0028", "algorithm", "ae", "AES", "", "gcm", "new AesEngine"),
        (modern, 31, "ZCB-CS-0030", "algorithm", "mac", "HMAC", "SHA-256", "", "new HMac"),
        (modern, 32, "ZCB-CS-0028", "algorithm", "block-cipher", "3DES", "", "ecb", "new DesEdeEngine"),
        (modern, 35, "ZCB-CS-0014", "algorithm", "drbg", "CSPRNG", "", "", "RandomNumberGenerator.GetInt32"),
    ]
    assert stats == {"files_seen": 6, "files_parsed": 6, "files_skipped": 0, "files_prefiltered": 0}


def test_file_selection_and_prefilter(tmp_path):
    md5 = _cs("MD5.Create();")
    for rel in ("a/A.cs", "a/Form1.Designer.cs", "a/Gen.g.cs", "a/View.g.i.cs", "a/A.vb", "a/A.csx"):
        _write(tmp_path, rel, md5)
    _write(tmp_path, "a/Plain.cs", "class Plain { int x = 1; }\n")
    _write(tmp_path, "a/App.csproj", "<Project />\n")
    stats: dict = {}
    found = det.scan(str(tmp_path), _never, stats)
    assert sorted({(d["file_path"], d["family"]) for d in found}) == [("a/A.cs", "MD5")]
    assert stats == {"files_seen": 3, "files_parsed": 1, "files_skipped": 0, "files_prefiltered": 2}


def test_excluded_paths_and_git_are_pruned(tmp_path):
    md5 = _cs("MD5.Create();")
    for rel in ("src/A.cs", "src/Skip.cs", "vendor/lib/X.cs", ".git/hooks/H.cs"):
        _write(tmp_path, rel, md5)
    asked: list[str] = []

    def is_excluded(rel: str) -> bool:
        asked.append(rel)
        return rel == "vendor" or rel == "src/Skip.cs"

    found = det.scan(str(tmp_path), is_excluded)
    assert [d["file_path"] for d in found] == ["src/A.cs"]
    assert not any(a.startswith((".git", "vendor/")) for a in asked)


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks unsupported")
def test_symlinks_escaping_root_are_not_read(tmp_path, monkeypatch):
    outside = tmp_path / "outside"
    _write(outside, "Secret.cs", _cs("MD5.Create();"))
    _write(outside, "Globals.cs", "global using System.Security.Cryptography;\n")
    repo = tmp_path / "repo"
    _write(repo, "Ok.cs", _cs("SHA1.Create();"))
    _write(repo, "Bare.cs", "class B { void F() { MD5.Create(); } }\n")
    os.symlink(outside / "Secret.cs", repo / "Link.cs")
    os.symlink(outside / "Globals.cs", repo / "Globals.cs")
    os.symlink(outside, repo / "linkdir")
    read: list[str] = []
    import zagware_cbom.common as common
    real_read = common.read_regular
    monkeypatch.setattr(common, "read_regular", lambda p: read.append(p) or real_read(p))
    found = det.scan(str(repo), _never)
    assert [(d["file_path"], d["family"]) for d in found] == [("Ok.cs", "SHA-1")]
    assert sorted(read) == [str(repo / "Bare.cs"), str(repo / "Ok.cs")]


def test_oversized_files_are_skipped(tmp_path):
    _write(tmp_path, "Big.cs", _cs("MD5.Create();") + "//" + "x" * det.MAX_FILE_BYTES)
    stats: dict = {}
    assert det.scan(str(tmp_path), _never, stats) == []
    assert stats["files_skipped"] == 1


def test_output_is_deterministic_and_sorted(tmp_path):
    for name in ("B.cs", "A.cs", "c/Z.cs"):
        _write(tmp_path, name, _cs("SHA1.Create();\nMD5.Create();\nRSA.Create(1024);"))
    first = det.scan(str(tmp_path), _never)
    assert first == det.scan(str(tmp_path), _never)
    keys = [(d["file_path"], d["line"], d["rule_id"]) for d in first]
    assert keys == sorted(keys)
    assert [d["file_path"] for d in first[::3]] == ["A.cs", "B.cs", "c/Z.cs"]


def test_rules_version_tracks_rules_file():
    import hashlib
    assert det.RULES_VERSION == hashlib.sha256(RULES_FILE.read_bytes()).hexdigest()[:12]
