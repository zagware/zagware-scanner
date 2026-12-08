"""Phase 3 JVM CBOM detector (docs/specs/cbom.md §7 Phase 3): Java/Kotlin source
and java.security files. Rules are data (src/zagware_cbom/rules/jvm.json);
every rule id has a positive case here and the coverage guard below fails
when a rule is added without one."""
from __future__ import annotations

import copy
import json
import os
import textwrap
from pathlib import Path

import pytest

import scanner
from zagware_cbom import jvm_detector as det

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_FILE = REPO_ROOT / "src" / "zagware_cbom" / "rules" / "jvm.json"
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "cbom"
JVM_APP = FIXTURES / "jvm-app"
JAVA_SECURITY = FIXTURES / "certs-and-config" / "java.security"

JCA = ("import javax.crypto.*;\nimport java.security.*;\nimport java.security.spec.*;\n"
       "import javax.net.ssl.*;\n")
KT = ("import javax.crypto.*\nimport java.security.*\nimport java.security.spec.*\n"
      "import javax.net.ssl.*\n")
BC = "import org.bouncycastle.crypto.digests.*;\nimport org.bouncycastle.crypto.engines.*;\n" \
     "import org.bouncycastle.crypto.modes.*;\nimport org.bouncycastle.crypto.macs.HMac;\n" \
     "import org.bouncycastle.crypto.generators.*;\nimport org.bouncycastle.crypto.signers.*;\n" \
     "import org.bouncycastle.crypto.agreement.*;\nimport org.bouncycastle.crypto.params.*;\n" \
     "import org.bouncycastle.pqc.crypto.mlkem.*;\n"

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


def _scan_src(tmp_path: Path, source: str, name: str = "A.java") -> set[Key]:
    _write(tmp_path, name, source)
    return _keys(det.scan(str(tmp_path), _never))


def _java(body: str) -> str:
    return JCA + "class A { void f() throws Exception {\n" + body + "\n}}\n"


def _kotlin(body: str) -> str:
    return KT + "fun f() {\n" + body + "\n}\n"


DISABLED_ALL = ("jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, DTLSv1.0, RC4, DES, "
                "3DES_EDE_CBC, MD5withRSA\n")

# (file name, source, expected {(rule_id, family, parameter, mode)}); the
# source must produce exactly the expected set.
POSITIVE: list[tuple[str, str, set[Key]]] = [
    ("A.java", _java('Cipher.getInstance("AES/ECB/PKCS5Padding");\nCipher.getInstance("AES");\n'
                     'Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");\n'
                     'Cipher.getInstance("AES_256/GCM/NoPadding", "BC");\nCipher.getInstance("DESede/CBC/NoPadding");\n'
                     'Cipher.getInstance("ARCFOUR");\nCipher.getInstance("ChaCha20-Poly1305");\n'
                     'Cipher.getInstance("Blowfish/CFB8/NoPadding");\nCipher.getInstance("Camellia/CBC/NoPadding");'),
     {("ZCB-JV-0001", "AES", "", "ecb"), ("ZCB-JV-0001", "RSA", "", ""), ("ZCB-JV-0001", "AES", "256", "gcm"),
      ("ZCB-JV-0001", "3DES", "", "cbc"), ("ZCB-JV-0001", "RC4", "", ""),
      ("ZCB-JV-0001", "ChaCha20-Poly1305", "256", ""), ("ZCB-JV-0001", "Blowfish", "", "cfb")}),
    ("A.java", _java('Cipher.getInstance("PBEWithMD5AndDES");\n'
                     'SecretKeyFactory.getInstance("PBEWithHmacSHA256AndAES_128");'),
     {("ZCB-JV-0002", "DES", "", "cbc"), ("ZCB-JV-0002", "MD5", "", ""),
      ("ZCB-JV-0002", "AES", "128", "cbc"), ("ZCB-JV-0002", "PBKDF2", "SHA-256", "")}),
    ("A.java", _java('MessageDigest.getInstance("SHA-512/256");\nMessageDigest.getInstance("SHA");\n'
                     'MessageDigest.getInstance("SHA3-384");\nMessageDigest.getInstance("unknown");'),
     {("ZCB-JV-0003", "SHA-2", "256", ""), ("ZCB-JV-0003", "SHA-1", "", ""), ("ZCB-JV-0003", "SHA-3", "384", "")}),
    ("A.java", _java('Mac.getInstance("HmacMD5");\nMac.getInstance("HmacSHA3-256");'),
     {("ZCB-JV-0004", "HMAC", "MD5", ""), ("ZCB-JV-0004", "HMAC", "SHA3-256", "")}),
    ("A.java", _java('Signature.getInstance("SHA256withECDSA");\nSignature.getInstance("Ed25519");\n'
                     'Signature.getInstance("RSASSA-PSS");\nSignature.getInstance("ML-DSA-65");\n'
                     'Signature.getInstance("NONEwithDSA");'),
     {("ZCB-JV-0005", "ECDSA", "", ""), ("ZCB-JV-0006", "SHA-2", "256", ""), ("ZCB-JV-0005", "EdDSA", "Ed25519", ""),
      ("ZCB-JV-0005", "RSA", "", "pss"), ("ZCB-JV-0005", "ML-DSA", "65", ""), ("ZCB-JV-0005", "DSA", "", "")}),
    ("A.java", _java('Signature.getInstance("MD5withRSA");\nSignature.getInstance("SHA256withRSA/PSS");\n'
                     'Signature.getInstance("SHA384withRSAandMGF1");'),
     {("ZCB-JV-0005", "RSA", "", "pkcs1v15"), ("ZCB-JV-0005", "RSA", "", "pss"), ("ZCB-JV-0006", "MD5", "", ""),
      ("ZCB-JV-0006", "SHA-2", "256", ""), ("ZCB-JV-0006", "SHA-2", "384", "")}),
    ("A.java", _java('KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\nkpg.initialize(1024);\n'
                     'KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");\nec.initialize(256);\n'
                     'KeyPairGenerator.getInstance("Ed25519");'),
     {("ZCB-JV-0007", "RSA", "1024", ""), ("ZCB-JV-0007", "ECDSA", "P-256", ""),
      ("ZCB-JV-0007", "EdDSA", "Ed25519", "")}),
    ("A.java", _java('KeyGenerator kg = KeyGenerator.getInstance("AES");\nkg.init(128);\n'
                     'KeyGenerator.getInstance("HmacSHA1");\nKeyGenerator.getInstance("DESede");'),
     {("ZCB-JV-0008", "AES", "128", ""), ("ZCB-JV-0008", "HMAC", "SHA-1", ""), ("ZCB-JV-0008", "3DES", "", "")}),
    ("A.java", _java('KeyAgreement.getInstance("DiffieHellman");\nKeyAgreement.getInstance("X25519");'),
     {("ZCB-JV-0009", "DH", "", ""), ("ZCB-JV-0009", "X25519", "", "")}),
    ("A.java", _java('SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1");\nSecretKeyFactory.getInstance("DESede");'),
     {("ZCB-JV-0010", "PBKDF2", "SHA-1", ""), ("ZCB-JV-0010", "3DES", "", "")}),
    ("A.java", _java('KeyFactory.getInstance("DSA");'), {("ZCB-JV-0011", "DSA", "", "")}),
    ("A.java", _java('KEM.getInstance("ML-KEM-1024");'), {("ZCB-JV-0012", "ML-KEM", "1024", "")}),
    ("A.java", _java('SSLContext.getInstance("SSLv3");\nSSLContext.getInstance("TLSv1.2");\n'
                     'SSLContext.getInstance("DTLSv1.0");\nSSLContext.getInstance("TLS");\n'
                     'SSLContext.getInstance("Default");'),
     {("ZCB-JV-0013", "SSL", "3", ""), ("ZCB-JV-0013", "TLS", "1.2", ""), ("ZCB-JV-0013", "DTLS", "1.0", "")}),
    ("A.java", _java('engine.setEnabledProtocols(new String[]{"TLSv1", "TLSv1.3", proto});\n'
                     'params.setProtocols(new String[] {"SSLv2Hello"});'),
     {("ZCB-JV-0014", "TLS", "1.0", ""), ("ZCB-JV-0014", "TLS", "1.3", ""), ("ZCB-JV-0014", "SSL", "2", "")}),
    ("A.kt", _kotlin('socket.enabledProtocols = arrayOf("TLSv1.1")\nsocket.setEnabledProtocols(arrayOf<String>("SSLv3"))'),
     {("ZCB-JV-0014", "TLS", "1.1", ""), ("ZCB-JV-0014", "SSL", "3", "")}),
    ("A.java", _java('System.setProperty("https.protocols", "TLSv1,TLSv1.1, TLSv1.2");\n'
                     'System.setProperty("other.protocols", "SSLv3");'),
     {("ZCB-JV-0015", "TLS", "1.0", ""), ("ZCB-JV-0015", "TLS", "1.1", ""), ("ZCB-JV-0015", "TLS", "1.2", "")}),
    ("A.java", _java('new SecureRandom();\nSecureRandom.getInstance("SHA1PRNG");\nSecureRandom.getInstanceStrong();'),
     {("ZCB-JV-0016", "CSPRNG", "", "")}),
    ("A.kt", _kotlin('val r = SecureRandom()'), {("ZCB-JV-0016", "CSPRNG", "", "")}),
    ("A.java", _java('new RSAKeyGenParameterSpec(1024, RSAKeyGenParameterSpec.F4);'),
     {("ZCB-JV-0017", "RSA", "1024", "")}),
    ("A.java", _java('new ECGenParameterSpec("secp256k1");\nnew ECGenParameterSpec("prime256v1");'),
     {("ZCB-JV-0018", "ECDSA", "secp256k1", ""), ("ZCB-JV-0018", "ECDSA", "P-256", "")}),
    ("A.java", BC + 'class A { void f() { new MD5Digest(); new SHA3Digest(512); SHA256Digest.newInstance(); } }',
     {("ZCB-JV-0019", "MD5", "", ""), ("ZCB-JV-0019", "SHA-3", "512", ""), ("ZCB-JV-0019", "SHA-2", "256", "")}),
    ("A.java", BC + 'class A { void f() { new CBCBlockCipher(new DESEngine()); new RC4Engine();\n'
                    'GCMBlockCipher.newInstance(AESEngine.newInstance()); new AESEngine(); } }',
     {("ZCB-JV-0020", "DES", "", "cbc"), ("ZCB-JV-0020", "RC4", "", ""), ("ZCB-JV-0020", "AES", "", "gcm"),
      ("ZCB-JV-0020", "AES", "", "")}),
    ("A.kt", BC.replace(";", "") + 'fun f() {\n  RSAKeyPairGenerator()\n  ECDSASigner()\n  Ed25519Signer()\n'
                                   '  MLKEMKeyPairGenerator()\n  X25519Agreement()\n}\n',
     {("ZCB-JV-0021", "RSA", "", ""), ("ZCB-JV-0021", "ECDSA", "", ""), ("ZCB-JV-0021", "EdDSA", "Ed25519", ""),
      ("ZCB-JV-0021", "ML-KEM", "", ""), ("ZCB-JV-0021", "X25519", "", "")}),
    ("A.java", BC + 'import org.bouncycastle.crypto.generators.SCrypt;\nclass A { void f() {\n'
                    'new HMac(new SHA1Digest()); new PKCS5S2ParametersGenerator(); new HKDFBytesGenerator(d);\n'
                    'SCrypt.generate(p, s, 16384, 8, 1, 32); } }',
     {("ZCB-JV-0022", "HMAC", "SHA-1", ""), ("ZCB-JV-0022", "PBKDF2", "SHA-1", ""), ("ZCB-JV-0022", "HKDF", "", ""),
      ("ZCB-JV-0022", "scrypt", "", "")}),
    ("java.security", "jdk.tls.disabledAlgorithms=SSLv3, TLSv1.1, RC4, DES, 3DES_EDE_CBC, MD5\n",
     {("ZCB-JV-0023", "TLS", "1.0", ""), ("ZCB-JV-0023", "DTLS", "1.0", "")}),
    ("custom.security", "jdk.certpath.disabledAlgorithms=MD2, SHA1 jdkCA & usage TLSServer\n",
     {("ZCB-JV-0024", "MD5", "", "")}),
    ("java.security", DISABLED_ALL.replace(" RC4,", "") + "jdk.tls.legacyAlgorithms=NULL, anon, RC4_40, RC4, DES40_CBC\n",
     {("ZCB-JV-0023", "RC4", "", ""), ("ZCB-JV-0025", "RC4", "40", "")}),
    # java-jwt: return new RSAAlgorithm("RS256", "SHA256withRSA", keyProvider); jjwt: super(id, TRANSFORMATION, n)
    ("A.java", 'class A extends B {\n  private static final String T = "AES/GCM/NoPadding";\n'
               '  static final int BITS = 512;\n'
               '  A(int n) { super("A" + n + "GCM", T, n); }\n'
               '  A() { this("HS512", "HmacSHA" + BITS); }\n'
               '  static B rs() { return new RSAAlgorithm("RS256", "SHA256withRSA", null); }\n'
               '  static B ps() { return new RSAAlgorithm("PS256", "RSASSA-PSS", null); }\n'
               '  static B kw() { return new Wrap("AESWrap"); }\n}\n',
     {("ZCB-JV-0026", "AES", "", "gcm"), ("ZCB-JV-0026", "HMAC", "SHA-512", ""),
      ("ZCB-JV-0026", "RSA", "", "pkcs1v15"), ("ZCB-JV-0026", "SHA-2", "256", ""), ("ZCB-JV-0026", "RSA", "", "pss"),
      ("ZCB-JV-0026", "AES", "", "kw")}),
    ("A.kt", 'class A : B("SHA384withECDSA")\nval x = Alg("ES256", "RSA/ECB/OAEPWithSHA-256AndMGF1Padding")\n',
     {("ZCB-JV-0026", "ECDSA", "", ""), ("ZCB-JV-0026", "SHA-2", "384", ""), ("ZCB-JV-0026", "RSA", "", "")}),
]


@pytest.mark.parametrize("name,source,expected", POSITIVE, ids=[f"{sorted(e)[0][0]}-{n}" for n, _, e in POSITIVE])
def test_rule_positive(tmp_path, name, source, expected):
    assert _scan_src(tmp_path, source, name) == expected


def test_every_rule_has_a_positive_case():
    rule_ids = {r["id"] for r in json.loads(RULES_FILE.read_text())["rules"]}
    covered = {rid for _, _, expected in POSITIVE for rid, *_ in expected}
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
    for rule in doc["rules"]:
        if rule.get("family") and scanner._classify(rule["family"], "")[0] == "unknown":
            unknown.append(("rule", rule["id"]))
    assert unknown == []


def _bad_rules(tmp_path, monkeypatch, mutate) -> None:
    doc = json.loads(RULES_FILE.read_text())
    mutate(doc)
    path = tmp_path / "jvm.json"
    path.write_text(json.dumps(doc))
    monkeypatch.setattr(det, "_RULES_PATH", path)
    with pytest.raises(ValueError):
        det._Rules()


@pytest.mark.parametrize("mutate", [
    lambda d: d["rules"].append(copy.deepcopy(d["rules"][2])),
    lambda d: d["tables"]["hash"]["entries"]["md5"].update(family="MD6"),
    lambda d: d["tables"]["hash"]["entries"]["md5"].update(primitive="magic"),
    lambda d: d["rules"][2].update(asset_type="thing"),
    lambda d: d["rules"][2].update(kind="mystery"),
    lambda d: d["rules"][0].update(pbe_rule="ZCB-JV-0003"),
    lambda d: d["tables"]["hash"]["strings"].update(sha="nope"),
    lambda d: d["rules"][2]["arg"].update(tables=["no_such_table"]),
    lambda d: d["rules"][-1].update(bare={"key": ["nope"]}),
    lambda d: d["rules"][2].update(bare={"key": ["rsa"]}),
    lambda d: d["rules"][3].update(context=True),
    lambda d: d["rules"][2].update(context="yes"),
], ids=["duplicate-id", "unknown-family", "unknown-primitive", "bad-asset-type", "unknown-kind",
        "pbe-rule-wrong-kind", "alias-to-missing-entry", "unknown-table", "bare-not-an-entry",
        "bare-on-other-kind", "context-on-a-mac-rule", "context-not-a-bool"])
def test_invalid_rules_fail_to_load(tmp_path, monkeypatch, mutate):
    _bad_rules(tmp_path, monkeypatch, mutate)


# ---- spec acceptance and classification -------------------------------------

def _classified(tmp_path: Path, source: str, name: str = "A.java") -> dict[tuple[str, str, str], dict]:
    _write(tmp_path, name, source)
    out = {}
    for d in det.scan(str(tmp_path), _never):
        finding = scanner._cbom_from_detection(d)
        assert finding is not None
        out[(d["family"], d["parameter"], d["mode"])] = finding
    return out


def test_spec_acceptance_classification(tmp_path):
    found = _classified(tmp_path, _java(
        'Cipher.getInstance("AES/ECB/PKCS5Padding");\n'
        'Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");\n'
        'KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\nkpg.initialize(1024);\n'
        'KEM.getInstance("ML-KEM-768");\nSSLContext.getInstance("TLSv1");\nMac.getInstance("HmacSHA1");'))
    aes = found[("AES", "", "ecb")]
    assert (aes["classical_status"], aes["severity"]) == ("broken", "HIGH")
    rsa = found[("RSA", "", "")]
    assert (rsa["classical_status"], rsa["quantum_status"], rsa["severity"]) == ("acceptable", "vulnerable", "LOW")
    assert rsa["mode"] == ""
    weak = found[("RSA", "1024", "")]
    assert (weak["classical_status"], weak["severity"]) == ("broken", "HIGH")
    mlkem = found[("ML-KEM", "768", "")]
    assert (mlkem["quantum_status"], mlkem["severity"]) == ("resistant", None)
    tls = found[("TLS", "1.0", "")]
    assert (tls["asset_type"], tls["classical_status"]) == ("protocol", "broken")
    hmac = found[("HMAC", "SHA-1", "")]
    assert (hmac["classical_status"], hmac["severity"]) == ("deprecated", "MEDIUM")
    assert {f["detector"] for f in found.values()} == {"zagware:jvm"}


# ---- negatives ---------------------------------------------------------------

NEGATIVE = {
    "comments": _java('// Cipher.getInstance("DES");\n/* MessageDigest.getInstance("MD5"); */\n'
                      '/** SSLContext.getInstance("SSLv3") */'),
    "string and text block": _java('String s = "Cipher.getInstance(\\"DES\\")";\n'
                                   'String t = """\n  MessageDigest.getInstance("MD5")\n  """;'),
    "variable transformation": _java('Cipher.getInstance(transformation);\nCipher.getInstance(cfg.alg());\n'
                                     'Cipher.getInstance("AES/" + mode + "/NoPadding");'),
    "unrelated getInstance": _java('Calendar.getInstance();\nNumberFormat.getInstance(Locale.US);\n'
                                   'Foo.Cipher.getInstance("DES");'),
    "pins nothing": _java('SSLContext.getInstance("TLS");\nSSLContext.getInstance("Default");\n'
                          'SSLContext.getInstance("DTLS");'),
    "unknown algorithms": _java('Cipher.getInstance("Camellia/GCM/NoPadding");\nKeyAgreement.getInstance("DHKEM");\n'
                                'Cipher.getInstance("ECIES");\nMessageDigest.getInstance("' + "x" * 200 + '");'),
    "unimported class names": ('class A { void f() { Cipher.getInstance("DES"); MessageDigest.getInstance("MD5");'
                               ' new MD5Digest(); new AESEngine(); } }'),
    "project class shadowing JCA": ('import com.example.Cipher;\nclass A { void f() { Cipher.getInstance("DES"); } }'),
    "java needs new for constructors": BC + 'class A { void f() { MD5Digest(); } }',
    "filtering protocol lists is not enabling them": _java(
        'socket.setEnabledProtocols(Arrays.stream(p).filter(x -> !x.equals("SSLv3")).toArray(String[]::new));'),
    "reassigned constant": JCA + 'class A { String T = "DES"; void f() throws Exception {\n'
                                 'T = load();\nCipher.getInstance(T); } }',
    "other system property": _java('System.setProperty("jdk.tls.namedGroups", "TLSv1");\n'
                                   'System.getProperty("https.protocols", "TLSv1");'),
    # constructor arguments: only whole JCA names whose every part is known
    "constructor arguments that are not whole JCA names": _java(
        'new RSAAlgorithm("RS256", "RSA", "AES", "EC", key);\nnew Foo("SHA256withFOO", "FOOwithRSA", "HmacFoo");\n'
        'new Foo("AES/GCM", "AES/FOO/NoPadding", "Camellia/CBC/NoPadding", "a/b/c");\n'
        'new Foo("HmacSHA" + bits, "SHA" + bits + "withRSA", "PBKDF2WithHmacSHA256");\n'
        'new Foo(log("SHA256withRSA"));\nfoo("SHA256withRSA");\nx.bar("HmacSHA256");'),
    "message text is not a name": _java(
        'throw new IllegalStateException("Algorithm: SHA256withECDSA");'),
    "concatenation must start with a string": JCA + 'class A { static final int N = 256;\n'
                                                    'void f() throws Exception { Mac.getInstance(N + "HmacSHA"); } }',
}


@pytest.mark.parametrize("source", NEGATIVE.values(), ids=NEGATIVE.keys())
def test_negative(tmp_path, source):
    assert _scan_src(tmp_path, source) == set()


KOTLIN_NEGATIVE = {
    "string template": _kotlin('Cipher.getInstance("AES/$mode/PKCS5Padding")\n'
                               'MessageDigest.getInstance("${alg}")\nSSLContext.getInstance("""TLSv$v""")'),
    "nested block comment": _kotlin('/* outer /* inner */ Cipher.getInstance("DES") */'),
    "declaration, not construction": (
        "import org.bouncycastle.crypto.digests.MD5Digest\nclass MD5Digest(val x: Int)\nfun MD5Digest(a: Int) = a\n"),
}


@pytest.mark.parametrize("source", KOTLIN_NEGATIVE.values(), ids=KOTLIN_NEGATIVE.keys())
def test_kotlin_negative(tmp_path, source):
    assert _scan_src(tmp_path, source, "A.kt") == set()


# ---- resolution, constants and key sizes -------------------------------------

RESOLUTION = {
    "fully qualified, no import": (
        'class A { void f() { javax.crypto.Cipher.getInstance("DES"); '
        'new java.security.SecureRandom(); } }', "A.java",
        {("ZCB-JV-0001", "DES", "", "ecb"), ("ZCB-JV-0016", "CSPRNG", "", "")}),
    "explicit import": ('import java.security.MessageDigest;\nclass A { Object d = MessageDigest.getInstance("MD5"); }',
                        "A.java", {("ZCB-JV-0003", "MD5", "", "")}),
    "kotlin import alias": ('import javax.crypto.Cipher as JCipher\nval c = JCipher.getInstance("DES/CBC/NoPadding")\n',
                            "A.kt", {("ZCB-JV-0001", "DES", "", "cbc")}),
    "kotlin typed constants": (KT + 'const val ALG: String = "MD5"\nprivate val SIZE = 2048\n'
                               'fun f() {\n  MessageDigest.getInstance(ALG)\n'
                               '  val g: KeyPairGenerator = KeyPairGenerator.getInstance("RSA")\n'
                               '  g.initialize(SIZE)\n}\n', "A.kt",
                               {("ZCB-JV-0003", "MD5", "", ""), ("ZCB-JV-0007", "RSA", "2048", "")}),
    "bouncycastle fully qualified": (
        'class A { Object d = new org.bouncycastle.crypto.digests.SHA1Digest(); }', "A.java",
        {("ZCB-JV-0019", "SHA-1", "", "")}),
    "constant concatenation": (
        JCA + 'class A {\n  private static final int BITS = 384;\n  static final String P = "Hmac";\n'
              '  static final String MAC = P + "SHA" + BITS;\n  static final String ALIAS = MAC;\n'
              '  void f() throws Exception {\n    Mac.getInstance(ALIAS);\n'
              '    Signature.getInstance("SHA" + 512 + "withECDSA");\n    Mac.getInstance("HmacSHA" + BITS);\n  } }',
        "A.java", {("ZCB-JV-0004", "HMAC", "SHA-384", ""), ("ZCB-JV-0005", "ECDSA", "", ""),
                   ("ZCB-JV-0006", "SHA-2", "512", "")}),
    "kotlin constant concatenation": (KT + 'const val BITS = 256\nconst val ALG = "SHA-" + BITS\n'
                                      'fun f() {\n  MessageDigest.getInstance(ALG)\n}\n', "A.kt",
                                      {("ZCB-JV-0003", "SHA-2", "256", "")}),
}


@pytest.mark.parametrize("source,name,expected", RESOLUTION.values(), ids=RESOLUTION.keys())
def test_resolution(tmp_path, source, name, expected):
    assert _scan_src(tmp_path, source, name) == expected


@pytest.mark.parametrize("arg,parameter", [
    ("1024", "1024"), ("n", ""), ("cfg.size()", ""), ("99999999", ""), ("0x800", "2048"),
    ("new RSAKeyGenParameterSpec(512, RSAKeyGenParameterSpec.F4)", "512"), ("2048, new SecureRandom()", "2048"),
])
def test_key_size_literal_vs_non_literal(tmp_path, arg, parameter):
    found = _scan_src(tmp_path, _java(f'KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\n'
                                      f'kpg.initialize({arg});'))
    assert ("ZCB-JV-0007", "RSA", parameter, "") in found
    assert not any(k[0] == "ZCB-JV-0017" for k in found)


def test_key_size_binding_rules(tmp_path):
    source = _java(
        'KeyPairGenerator a = KeyPairGenerator.getInstance("RSA");\n'  # line 6
        'a.initialize(1024);\na.initialize(4096);\n'
        'ECGenParameterSpec spec = new ECGenParameterSpec("secp384r1");\n'  # consumed below
        'KeyPairGenerator e = KeyPairGenerator.getInstance("EC");\n'  # line 10
        'e.initialize(spec);\n'
        'if (a == KeyPairGenerator.getInstance("DSA")) {}\n'  # line 12: comparison, not a binding
        'a.initialize(2048);\n'
        'KeyPairGenerator d = KeyPairGenerator.getInstance("DSA");\n')  # line 14: init before binding
    _write(tmp_path, "A.java", source)
    found = det.scan(str(tmp_path), _never)
    assert [(d["line"], d["family"], d["parameter"]) for d in found] == [
        (6, "RSA", "1024"), (6, "RSA", "2048"), (6, "RSA", "4096"),
        (10, "ECDSA", "P-384"), (12, "DSA", ""), (14, "DSA", "")]


def test_kotlin_scope_functions_set_size(tmp_path):
    source = _kotlin('KeyPairGenerator.getInstance("RSA").apply { initialize(1024) }\n'
                     'KeyGenerator.getInstance("AES").also { it.init(256) }\n'
                     'KeyPairGenerator.getInstance("EC").run { this.initialize(ECGenParameterSpec("secp521r1")) }\n'
                     'KeyPairGenerator.getInstance("DSA").apply { other.initialize(512) }')
    assert _scan_src(tmp_path, source, "A.kt") == {
        ("ZCB-JV-0007", "RSA", "1024", ""), ("ZCB-JV-0008", "AES", "256", ""),
        ("ZCB-JV-0007", "ECDSA", "P-521", ""), ("ZCB-JV-0007", "DSA", "", "")}


def test_bouncycastle_wrapped_digest_is_not_double_counted(tmp_path):
    source = BC + 'class A { void f() {\nnew HMac(new MD5Digest());\nnew RSADigestSigner(new SHA1Digest());\n} }'
    assert _scan_src(tmp_path, source) == {
        ("ZCB-JV-0022", "HMAC", "MD5", ""), ("ZCB-JV-0021", "RSA", "", ""), ("ZCB-JV-0019", "SHA-1", "", "")}


def test_output_carries_no_source_text(tmp_path):
    _write(tmp_path, "A.java", _java(
        'Cipher.getInstance("TOPSECRET/CBC/NoPadding");\n'
        'byte[] k = "TOPSECRETKEYBYTES".getBytes();\nMac.getInstance("HmacTOPSECRET");\n'
        'System.setProperty("https.protocols", "TOPSECRET,TLSv1");\n'
        'Signature.getInstance("TOPSECRETwithRSA");\nMessageDigest.getInstance("MD5");'))
    found = det.scan(str(tmp_path), _never)
    assert {(d["family"], d["parameter"]) for d in found} == {("TLS", "1.0"), ("RSA", ""), ("MD5", "")}
    assert "TOPSECRET" not in json.dumps(found)
    assert all(set(d) == {"asset_type", "primitive", "family", "parameter", "mode", "oid", "file_path", "line",
                          "rule_id", "evidence", "detector"} for d in found)


def test_malformed_input_never_raises():
    sources = [p.read_text() for p in sorted(JVM_APP.rglob("*.java")) + sorted(JVM_APP.rglob("*.kt"))]
    sources += ['Cipher.getInstance(', 'import', 'import javax.', 'x = ', '"unterminated', '/* open',
                'Cipher.getInstance("AES"', 'kpg.initialize(', 'new', '= =', ') ( } {', '\x00\ufffd',
                JCA + 'KeyPairGenerator k = KeyPairGenerator.getInstance("RSA").apply {']
    for src in sources:
        for cut in range(0, len(src) + 1, 7):
            for lang in ("java", "kotlin", "security"):
                det.detect_source(src[:cut], "x", lang)


# ---- java.security ------------------------------------------------------------

def test_fixture_java_security():
    """The certs-and-config fixture disables SSLv3, RC4, DES, 3DES_EDE_CBC and
    MD5withRSA for TLS and MD2/MD5/SHA1 (with constraints) for cert paths;
    its jdk.tls.disabledAlgorithms does not list TLSv1, TLSv1.1 or DTLSv1.0."""
    found = det.detect_source(JAVA_SECURITY.read_text(), "java.security", "security")
    assert sorted((d["line"], d["rule_id"], d["asset_type"], d["family"], d["parameter"], d["evidence"])
                  for d in found) == [
        (11, "ZCB-JV-0023", "protocol", "DTLS", "1.0", "jdk.tls.disabledAlgorithms"),
        (11, "ZCB-JV-0023", "protocol", "TLS", "1.0", "jdk.tls.disabledAlgorithms"),
        (11, "ZCB-JV-0023", "protocol", "TLS", "1.1", "jdk.tls.disabledAlgorithms"),
    ]


def test_java_security_properties_syntax():
    text = (
        "# jdk.tls.disabledAlgorithms=SSLv3\n"
        "! jdk.certpath.disabledAlgorithms=nothing\n"
        "   jdk.tls.disabledAlgorithms : SSLv3, TLSv1, \\\n"
        "      TLSv1.1, DTLSv1.0, RC4, \\\n"
        "# not a comment: continuation content, \\\n"
        "      DES, 3DES_EDE_CBC\n"
        "jdk.certpath.disabledAlgorithms MD2,\\u0020MD5\n"
    )
    found = det.detect_source(text, "java.security", "security")
    assert sorted((d["line"], d["rule_id"], d["family"]) for d in found) == [
        (3, "ZCB-JV-0023", "MD5"), (7, "ZCB-JV-0024", "SHA-1")]


def test_java_security_last_definition_wins_and_absent_property_reports_nothing():
    text = "jdk.tls.disabledAlgorithms=RC4\n" + DISABLED_ALL
    assert det.detect_source(text, "java.security", "security") == []
    partial = "jdk.tls.legacyAlgorithms=RC4\nsecurity.provider.1=SUN\n"
    assert det.detect_source(partial, "java.security", "security") == []


def test_java_security_permissive_override():
    found = det.detect_source("jdk.tls.disabledAlgorithms=\n", "java.security", "security")
    assert {(d["family"], d["parameter"]) for d in found} == {
        ("SSL", "3"), ("TLS", "1.0"), ("TLS", "1.1"), ("DTLS", "1.0"), ("RC4", ""), ("DES", ""), ("3DES", ""),
        ("MD5", "")}


# ---- tree walk ----------------------------------------------------------------

def test_fixture_jvm_app_full_set():
    stats: dict = {}
    found = det.scan(str(JVM_APP), _never, stats)
    assert all(d["detector"] == "zagware:jvm" for d in found)
    java = "src/main/java/com/example/LegacyCrypto.java"
    kt = "src/main/kotlin/com/example/Modern.kt"
    assert [(d["file_path"], d["line"], d["rule_id"], d["asset_type"], d["primitive"], d["family"],
             d["parameter"], d["mode"], d["evidence"]) for d in found] == [
        (java, 18, "ZCB-JV-0001", "algorithm", "block-cipher", "AES", "", "ecb", "Cipher.getInstance"),
        (java, 23, "ZCB-JV-0001", "algorithm", "pke", "RSA", "", "", "Cipher.getInstance"),
        (java, 24, "ZCB-JV-0001", "algorithm", "ae", "AES", "", "gcm", "Cipher.getInstance"),
        (java, 29, "ZCB-JV-0007", "algorithm", "pke", "RSA", "1024", "", "KeyPairGenerator.getInstance"),
        (java, 35, "ZCB-JV-0003", "algorithm", "hash", "MD5", "", "", "MessageDigest.getInstance"),
        (java, 36, "ZCB-JV-0005", "algorithm", "signature", "RSA", "", "pkcs1v15", "Signature.getInstance"),
        (java, 36, "ZCB-JV-0006", "algorithm", "hash", "SHA-1", "", "", "Signature.getInstance"),
        (java, 37, "ZCB-JV-0004", "algorithm", "mac", "HMAC", "SHA-256", "", "Mac.getInstance"),
        (java, 40, "ZCB-JV-0016", "algorithm", "drbg", "CSPRNG", "", "", "new SecureRandom"),
        (java, 44, "ZCB-JV-0013", "protocol", "other", "TLS", "1.0", "", "SSLContext.getInstance"),
        (java, 45, "ZCB-JV-0014", "protocol", "other", "TLS", "1.1", "", "setEnabledProtocols"),
        (java, 45, "ZCB-JV-0014", "protocol", "other", "TLS", "1.2", "", "setEnabledProtocols"),
        (kt, 15, "ZCB-JV-0007", "algorithm", "signature", "ECDSA", "P-256", "", "KeyPairGenerator.getInstance"),
        (kt, 17, "ZCB-JV-0007", "algorithm", "pke", "RSA", "3072", "", "KeyPairGenerator.getInstance"),
        (kt, 21, "ZCB-JV-0012", "algorithm", "kem", "ML-KEM", "768", "", "KEM.getInstance"),
        (kt, 24, "ZCB-JV-0020", "algorithm", "ae", "AES", "", "gcm", "AESEngine.newInstance"),
        (kt, 25, "ZCB-JV-0022", "algorithm", "mac", "HMAC", "SHA-256", "", "new HMac"),
        (kt, 26, "ZCB-JV-0020", "algorithm", "block-cipher", "3DES", "", "", "new DESedeEngine"),
        (kt, 30, "ZCB-JV-0015", "protocol", "other", "SSL", "3", "", "jdk.tls.client.protocols"),
        (kt, 30, "ZCB-JV-0015", "protocol", "other", "TLS", "1.3", "", "jdk.tls.client.protocols"),
    ]
    assert stats == {"files_seen": 2, "files_parsed": 2, "files_skipped": 0, "files_prefiltered": 0}


def test_file_selection_and_prefilter(tmp_path):
    md5 = _java('MessageDigest.getInstance("MD5");')
    _write(tmp_path, "a/A.java", md5)
    _write(tmp_path, "a/B.kt", _kotlin('MessageDigest.getInstance("MD5")'))
    _write(tmp_path, "a/build.gradle.kts", _kotlin('MessageDigest.getInstance("MD5")'))
    _write(tmp_path, "a/C.scala", md5)
    _write(tmp_path, "a/Plain.java", "class Plain { int x = 1; }\n")
    _write(tmp_path, "conf/app.security", DISABLED_ALL.replace(" RC4,", ""))
    _write(tmp_path, "conf/notes.security", "nothing here\n")
    stats: dict = {}
    found = det.scan(str(tmp_path), _never, stats)
    assert sorted({(d["file_path"], d["family"]) for d in found}) == [
        ("a/A.java", "MD5"), ("a/B.kt", "MD5"), ("a/build.gradle.kts", "MD5"), ("conf/app.security", "RC4")]
    assert stats == {"files_seen": 6, "files_parsed": 4, "files_skipped": 0, "files_prefiltered": 2}


def test_excluded_paths_and_git_are_pruned(tmp_path):
    md5 = _java('MessageDigest.getInstance("MD5");')
    for rel in ("src/A.java", "src/Skip.java", "vendor/lib/X.java", ".git/hooks/H.java"):
        _write(tmp_path, rel, md5)
    asked: list[str] = []

    def is_excluded(rel: str) -> bool:
        asked.append(rel)
        return rel == "vendor" or rel == "src/Skip.java"

    found = det.scan(str(tmp_path), is_excluded)
    assert [d["file_path"] for d in found] == ["src/A.java"]
    assert not any(a.startswith((".git", "vendor/")) for a in asked)


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks unsupported")
def test_symlinks_escaping_root_are_not_read(tmp_path, monkeypatch):
    outside = tmp_path / "outside"
    _write(outside, "Secret.java", _java('MessageDigest.getInstance("MD5");'))
    _write(outside, "java.security", DISABLED_ALL.replace(" RC4,", ""))
    repo = tmp_path / "repo"
    _write(repo, "Ok.java", _java('MessageDigest.getInstance("SHA-1");'))
    os.symlink(outside / "Secret.java", repo / "Link.java")
    os.symlink(outside / "java.security", repo / "java.security")
    os.symlink(outside, repo / "linkdir")
    read: list[str] = []
    import zagware_cbom.common as common
    real_read = common.read_regular
    monkeypatch.setattr(common, "read_regular", lambda p: read.append(p) or real_read(p))
    found = det.scan(str(repo), _never)
    assert [(d["file_path"], d["family"]) for d in found] == [("Ok.java", "SHA-1")]
    assert read == [str(repo / "Ok.java")]


def test_oversized_files_are_skipped(tmp_path):
    _write(tmp_path, "Big.java", _java('MessageDigest.getInstance("MD5");') + "//" + "x" * det.MAX_FILE_BYTES)
    stats: dict = {}
    assert det.scan(str(tmp_path), _never, stats) == []
    assert stats["files_skipped"] == 1


def test_output_is_deterministic_and_sorted(tmp_path):
    for name in ("B.java", "A.java", "c/Z.java"):
        _write(tmp_path, name, _java('Signature.getInstance("SHA1withRSA");\nMessageDigest.getInstance("MD5");'))
    first = det.scan(str(tmp_path), _never)
    assert first == det.scan(str(tmp_path), _never)
    keys = [(d["file_path"], d["line"], d["rule_id"]) for d in first]
    assert keys == sorted(keys)
    assert [d["file_path"] for d in first[::3]] == ["A.java", "B.java", "c/Z.java"]


def test_rules_version_tracks_rules_file():
    import hashlib
    assert det.RULES_VERSION == hashlib.sha256(RULES_FILE.read_bytes()).hexdigest()[:12]


# Non-security hashing (docs/cbom/classification.md): an MD5 / SHA-1 digest
# whose value only reaches cache / ETag / checksum / dedupe sinks.
MD = "import java.security.MessageDigest;\n"
NON_SECURITY = {
    "return from an etag method": (
        MD + "class A { String etag(byte[] b) throws Exception {\n"
             "  return hex(MessageDigest.getInstance(\"MD5\").digest(b)); } }\n", "java", True),
    "local name into a cache": (
        MD + "class A { void f(Map<String, V> cache) throws Exception {\n"
             "  String cacheKey = toHex(MessageDigest.getInstance(\"SHA-1\").digest(b));\n"
             "  cache.put(cacheKey, v); } }\n", "java", True),
    "Kotlin expression-bodied checksum": (
        MD + "fun checksum(b: ByteArray): String = MessageDigest.getInstance(\"MD5\").digest(b).toHex()\n",
        "kotlin", True),
    "compared digest": (
        MD + "class A { boolean f() throws Exception {\n"
             "  byte[] d = MessageDigest.getInstance(\"MD5\").digest(b); return Arrays.equals(d, x); } }\n",
        "java", False),
    "credential veto": (
        MD + "class A { String cacheKey(String password) throws Exception {\n"
             "  return hex(MessageDigest.getInstance(\"MD5\").digest(password.getBytes())); } }\n", "java", False),
}


@pytest.mark.parametrize("source,lang,expected", NON_SECURITY.values(), ids=NON_SECURITY.keys())
def test_non_security_context(source, lang, expected):
    found = det.detect_source(source, "A.kt" if lang == "kotlin" else "A.java", lang)
    assert len(found) == 1
    assert (found[0].get("context") == "non-security") is expected
    finding = scanner._cbom_from_detection(found[0])
    scanner._apply_cbom_policy([finding], {})
    assert finding["severity"] == ("INFO" if expected else "HIGH")
