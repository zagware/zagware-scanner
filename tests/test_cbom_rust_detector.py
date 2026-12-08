"""Phase 4 Rust CBOM detector (docs/specs/cbom.md §7 Phase 4). Rules are data
(src/zagware_cbom/rules/rust.json); every rule id has a positive case here and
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
from zagware_cbom import rust_detector as det
from zagware_cbom.lex_rust import tokenize

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_FILE = REPO_ROOT / "src" / "zagware_cbom" / "rules" / "rust.json"
RUST_APP = Path(__file__).resolve().parent / "fixtures" / "cbom" / "rust-app"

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


def _scan_src(tmp_path: Path, source: str, name: str = "lib.rs") -> set[Key]:
    _write(tmp_path, name, source)
    return _keys(det.scan(str(tmp_path), _never))


def _rs(uses: str, body: str) -> str:
    return uses + "\nfn f() {\n" + body + "\n}\n"


# (source, expected {(rule_id, family, parameter, mode)}); the source must
# produce exactly the expected set.
POSITIVE: list[tuple[str, set[Key]]] = [
    (_rs("use ring::digest;", "digest::digest(&digest::SHA256, b\"\");\nring::digest::SHA1_FOR_LEGACY_USE_ONLY;"),
     {("ZCB-RS-0001", "SHA-2", "256", ""), ("ZCB-RS-0001", "SHA-1", "", "")}),
    (_rs("use ring::hmac;", "hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, k);\nhmac::HMAC_SHA512;"),
     {("ZCB-RS-0002", "HMAC", "SHA-1", ""), ("ZCB-RS-0002", "HMAC", "SHA-512", "")}),
    (_rs("use aws_lc_rs::aead::{UnboundKey, AES_128_GCM, CHACHA20_POLY1305};",
         "UnboundKey::new(&AES_128_GCM, k);\nUnboundKey::new(&CHACHA20_POLY1305, k);"),
     {("ZCB-RS-0003", "AES", "128", "gcm"), ("ZCB-RS-0003", "ChaCha20-Poly1305", "256", "")}),
    (_rs("use ring::agreement::{self, X25519};",
         "agreement::EphemeralPrivateKey::generate(&X25519, &rng);\nagreement::ECDH_P384;"),
     {("ZCB-RS-0004", "X25519", "", ""), ("ZCB-RS-0004", "ECDH", "P-384", "")}),
    (_rs("use ring::signature::{self, RsaKeyPair};",
         "RsaKeyPair::from_pkcs8(der);\nsignature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY;\n"
         "signature::ECDSA_P256_SHA256_ASN1_SIGNING;\nsignature::ED25519;"),
     {("ZCB-RS-0005", "RSA", "1024", ""), ("ZCB-RS-0005", "SHA-1", "", ""), ("ZCB-RS-0005", "ECDSA", "P-256", ""),
      ("ZCB-RS-0005", "SHA-2", "256", ""), ("ZCB-RS-0005", "EdDSA", "Ed25519", "")}),
    (_rs("", "ring::pbkdf2::derive(ring::pbkdf2::PBKDF2_HMAC_SHA1, n, salt, pw, &mut out);"),
     {("ZCB-RS-0006", "PBKDF2", "SHA-1", "")}),
    (_rs("use ring::hkdf;", "hkdf::Salt::new(hkdf::HKDF_SHA256, b\"\");"), {("ZCB-RS-0007", "HKDF", "SHA-256", "")}),
    (_rs("", "let rng = ring::rand::SystemRandom::new();"), {("ZCB-RS-0008", "CSPRNG", "", "")}),
    (_rs("", "rustls::ClientConfig::builder()\n"
             "    .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13]);"),
     {("ZCB-RS-0009", "TLS", "1.2", ""), ("ZCB-RS-0009", "TLS", "1.3", "")}),
    (_rs("use rustls::crypto::ring::cipher_suite::{TLS13_AES_256_GCM_SHA384, "
         "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256};",
         "let s = vec![TLS13_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256];"),
     {("ZCB-RS-0010", "AES", "256", "gcm"), ("ZCB-RS-0010", "ChaCha20-Poly1305", "256", "")}),
    (_rs("", "let g = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768, "
             "rustls::crypto::ring::kx_group::SECP256R1];"),
     {("ZCB-RS-0011", "Hybrid-KEM", "X25519MLKEM768", ""), ("ZCB-RS-0011", "ECDH", "P-256", "")}),
    (_rs("use md5::{Md5, Digest};", "Md5::digest(x);\nmd5::compute(x);\nsha2::Sha224::new();\n"
                                     "sha3::Keccak256::new();\nblake2::Blake2b512::new();\nripemd::Ripemd160::new();"),
     {("ZCB-RS-0012", "MD5", "", ""), ("ZCB-RS-0012", "SHA-2", "224", ""), ("ZCB-RS-0012", "Keccak", "256", ""),
      ("ZCB-RS-0012", "BLAKE2", "512", ""), ("ZCB-RS-0012", "RIPEMD-160", "", "")}),
    (_rs("use tiny_keccak::{Hasher, Keccak, Sha3};",
         "let k = Keccak::v256();\nlet s = Sha3::v512();\ntiny_keccak::keccak512(b\"x\");\n"
         "sha3::Sha3_256::new();\nsha3::Keccak384::new();"),
     {("ZCB-RS-0012", "Keccak", "256", ""), ("ZCB-RS-0012", "SHA-3", "512", ""), ("ZCB-RS-0012", "Keccak", "512", ""),
      ("ZCB-RS-0012", "SHA-3", "256", ""), ("ZCB-RS-0012", "Keccak", "384", "")}),
    ("use rustls::version::{TLS12, TLS13};\nuse rustls::ServerConfig;\n"
     "static VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&TLS13];\n"
     "fn f() {\nlet legacy: Vec<&rustls::SupportedProtocolVersion> = vec![&TLS12];\n"
     "ServerConfig::builder_with_protocol_versions(VERSIONS);\n"
     "rustls::ClientConfig::builder().with_protocol_versions(&legacy);\n}\n",
     {("ZCB-RS-0009", "TLS", "1.3", ""), ("ZCB-RS-0009", "TLS", "1.2", "")}),
    (_rs("use hmac::Hmac;\nuse sha2::Sha256;\ntype H = Hmac<Sha256>;", "Hmac::<md5::Md5>::new_from_slice(k);"),
     {("ZCB-RS-0013", "HMAC", "SHA-256", ""), ("ZCB-RS-0013", "HMAC", "MD5", "")}),
    (_rs("use des::Des;", "Des::new(k);\naes::Aes192::new(k);\nrc4::Rc4::new(k);\nblowfish::Blowfish::new(k);"),
     {("ZCB-RS-0014", "DES", "", ""), ("ZCB-RS-0014", "AES", "192", ""), ("ZCB-RS-0014", "RC4", "", ""),
      ("ZCB-RS-0014", "Blowfish", "", "")}),
    (_rs("use aes_gcm::Aes256Gcm;", "Aes256Gcm::new(k);\nchacha20poly1305::XChaCha20Poly1305::new(k);\n"
                                     "aes_gcm_siv::Aes128GcmSiv::new(k);"),
     {("ZCB-RS-0015", "AES", "256", "gcm"), ("ZCB-RS-0015", "ChaCha20-Poly1305", "256", ""),
      ("ZCB-RS-0015", "AES", "128", "gcm-siv")}),
    (_rs("use aes::{Aes128, Aes256};\nuse blowfish::Blowfish;\ntype C = cbc::Decryptor<des::TdesEde3>;\n"
         "type G = aes_gcm::AesGcm<Aes256, U12>;\ntype B = block_modes::Cbc<Blowfish, Pkcs7>;",
         "ecb::Encryptor::<Aes128>::new(k);\nlet c: ctr::Ctr128BE<aes::Aes256> = x;\ncbc::Encryptor::<Mystery>::new(k);"),
     {("ZCB-RS-0016", "AES", "128", "ecb"), ("ZCB-RS-0016", "3DES", "", "cbc"), ("ZCB-RS-0016", "AES", "256", "gcm"),
      ("ZCB-RS-0016", "Blowfish", "", "cbc"), ("ZCB-RS-0016", "AES", "256", "ctr")}),
    (_rs("use rsa::RsaPrivateKey;", "RsaPrivateKey::new(&mut rng, 1024);\n"
                                    "RsaPrivateKey::new_with_exp(&mut rng, 0x800, &e);\nRsaPrivateKey::new(&mut rng, bits);"),
     {("ZCB-RS-0017", "RSA", "1024", ""), ("ZCB-RS-0017", "RSA", "2048", ""), ("ZCB-RS-0017", "RSA", "", "")}),
    (_rs("use p256::ecdsa::SigningKey;", "SigningKey::random(&mut rng);\np384::ecdh::EphemeralSecret::random(&mut rng);\n"
                                         "ecdsa::SigningKey::<k256::Secp256k1>::random(&mut rng);"),
     {("ZCB-RS-0018", "ECDSA", "P-256", ""), ("ZCB-RS-0018", "ECDH", "P-384", ""),
      ("ZCB-RS-0018", "ECDSA", "secp256k1", "")}),
    (_rs("", "ed25519_dalek::SigningKey::generate(&mut csprng);\nx25519_dalek::EphemeralSecret::random();"),
     {("ZCB-RS-0019", "EdDSA", "Ed25519", ""), ("ZCB-RS-0019", "X25519", "", "")}),
    (_rs("", "dsa::Components::generate(&mut rng, dsa::KeySize::DSA_1024_160);"), {("ZCB-RS-0020", "DSA", "1024", "")}),
    (_rs("use pbkdf2::pbkdf2_hmac;\nuse hkdf::Hkdf;\nuse hmac::Hmac;\nuse sha1::Sha1;\nuse sha2::{Sha256, Sha384};",
         "pbkdf2_hmac::<Sha1>(pw, salt, n, &mut k);\npbkdf2::pbkdf2::<Hmac<Sha256>>(pw, salt, n, &mut k);\n"
         "Hkdf::<Sha384>::new(None, ikm);\npbkdf2::Algorithm::Pbkdf2Sha512;"),
     {("ZCB-RS-0021", "PBKDF2", "SHA-1", ""), ("ZCB-RS-0021", "PBKDF2", "SHA-256", ""),
      ("ZCB-RS-0021", "HKDF", "SHA-384", ""), ("ZCB-RS-0021", "PBKDF2", "SHA-512", "")}),
    (_rs("", "argon2::Argon2::default();\nscrypt::scrypt(pw, salt, &p, &mut out);\nbcrypt::hash(\"pw\", 12);"),
     {("ZCB-RS-0022", "Argon2", "", ""), ("ZCB-RS-0022", "scrypt", "", ""), ("ZCB-RS-0022", "bcrypt", "", "")}),
    (_rs("use ml_kem::{MlKem1024, KemCore};\nuse pqcrypto_mlkem::mlkem512;",
         "MlKem1024::generate(&mut rng);\nml_dsa::MlDsa65::key_gen(&mut rng);\nmlkem512::keypair();"),
     {("ZCB-RS-0023", "ML-KEM", "1024", ""), ("ZCB-RS-0023", "ML-DSA", "65", ""), ("ZCB-RS-0023", "ML-KEM", "512", "")}),
    (_rs("use rand::rngs::OsRng;", "OsRng.fill_bytes(&mut b);\ngetrandom::fill(&mut b);\naes_gcm::aead::OsRng;"),
     {("ZCB-RS-0024", "CSPRNG", "", "")}),
    (_rs("use openssl::hash::MessageDigest;", "MessageDigest::md5();\nopenssl::sha::sha256(b\"\");\n"
                                              "MessageDigest::from_name(\"SHA3-512\");\nMessageDigest::from_name(name);"),
     {("ZCB-RS-0025", "MD5", "", ""), ("ZCB-RS-0025", "SHA-2", "256", ""), ("ZCB-RS-0025", "SHA-3", "512", "")}),
    (_rs("use openssl::symm::Cipher;", "Cipher::aes_128_ecb();\nCipher::des_ede3();\nCipher::aes_256_gcm();\n"
                                       "Cipher::rc4();\nCipher::camellia_128_cbc();"),
     {("ZCB-RS-0026", "AES", "128", "ecb"), ("ZCB-RS-0026", "3DES", "", "ecb"), ("ZCB-RS-0026", "AES", "256", "gcm"),
      ("ZCB-RS-0026", "RC4", "", "")}),
    (_rs("use openssl::{rsa::Rsa, dsa::Dsa, dh::Dh, nid::Nid, pkey::PKey, ec::EcGroup};",
         "Rsa::generate(1024);\nDsa::generate(2048);\nDh::get_1024_160();\n"
         "EcGroup::from_curve_name(Nid::SECP384R1);\nPKey::generate_x25519();"),
     {("ZCB-RS-0027", "RSA", "1024", ""), ("ZCB-RS-0027", "DSA", "2048", ""), ("ZCB-RS-0027", "DH", "1024", ""),
      ("ZCB-RS-0027", "ECDSA", "P-384", ""), ("ZCB-RS-0027", "X25519", "", "")}),
    (_rs("use openssl::hash::MessageDigest;\nuse openssl::pkcs5;",
         "pkcs5::pbkdf2_hmac(pw, salt, 1000, MessageDigest::md5(), &mut key);\nopenssl::rand::rand_bytes(&mut buf);"),
     {("ZCB-RS-0028", "PBKDF2", "MD5", ""), ("ZCB-RS-0028", "CSPRNG", "", "")}),
    (_rs("use openssl::ssl::SslVersion;", "b.set_min_proto_version(Some(SslVersion::TLS1_1))?;\n"
                                          "b.set_max_proto_version(Some(openssl::ssl::SslVersion::TLS1_3))?;"),
     {("ZCB-RS-0029", "TLS", "1.1", ""), ("ZCB-RS-0029", "TLS", "1.3", "")}),
    (_rs("use openssl::ssl::{SslContext, SslMethod};", "SslContext::new(SslMethod::Sslv3);"),
     {("ZCB-RS-0030", "SSL", "3", "")}),
    (_rs("use native_tls::{Protocol, TlsConnector};",
         "TlsConnector::builder().min_protocol_version(Some(Protocol::Tlsv10)).build();"),
     {("ZCB-RS-0031", "TLS", "1.0", "")}),
    (_rs("use jsonwebtoken::{Algorithm, Header, Validation};",
         "Header::new(Algorithm::RS256);\nValidation::new(Algorithm::HS512);\nlet a = jsonwebtoken::Algorithm::ES256;"),
     {("ZCB-RS-0032", "RSA", "", ""), ("ZCB-RS-0032", "HMAC", "SHA-512", ""), ("ZCB-RS-0032", "ECDSA", "P-256", "")}),
    (_rs("use jsonwebtoken::{encode, Header};", "encode(&Header::default(), &claims, &key);"),
     {("ZCB-RS-0033", "HMAC", "SHA-256", "")}),
    (_rs("use rustls_aws_lc_rs as provider;\nuse rustls_ring::kx_group;",
         "let s = [provider::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256];\n"
         "let g = [provider::kx_group::MLKEM1024, kx_group::X25519];"),
     {("ZCB-RS-0010", "ChaCha20-Poly1305", "256", ""), ("ZCB-RS-0011", "ML-KEM", "1024", ""),
      ("ZCB-RS-0011", "X25519", "", "")}),
    (_rs("use aws_lc_rs::kem;", "let a = &kem::ML_KEM_768;\naws_lc_rs::kem::ML_KEM_1024;\n"
                               "kem::DecapsulationKey::generate(a);"),
     {("ZCB-RS-0034", "ML-KEM", "768", ""), ("ZCB-RS-0034", "ML-KEM", "1024", "")}),
    (_rs("use rustls::crypto::kx::NamedGroup;",
         "let a = NamedGroup::X25519MLKEM768;\nlet b = rustls::NamedGroup::MLKEM768;\nlet c = NamedGroup::X25519;"),
     {("ZCB-RS-0035", "Hybrid-KEM", "X25519MLKEM768", ""), ("ZCB-RS-0035", "ML-KEM", "768", "")}),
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


def test_every_emittable_family_and_parameter_classifies():
    """Every (family, parameter) the rules can emit, including the ones built
    from generic and digest arguments, has a known classical status."""
    hashes = list(det._RULES.tables["hash"].entries.values())
    ciphers = list(det._RULES.tables["cipher"].entries.values())
    emitted: set[tuple[str, str]] = set()
    for sym in det._RULES.symbols.values():
        e = sym.entry
        generic = e.get("generic")
        if generic == "cipher":
            emitted |= {(c["family"], c.get("parameter", "")) for c in ciphers}
        elif generic == "digest":
            emitted |= {(e["family"], h["display"]) for h in hashes} | {(e["family"], "")}
        elif "name_arg" in e:
            emitted |= {(h["family"], h.get("parameter", "")) for h in hashes}
        elif "arg" in e:
            emitted |= {(e["family"], ""), (e["family"], "1024"), (e["family"], "4096")}
        else:
            emitted.add((e["family"], e["parameter"]))
        if "digest" in e:
            h = det._RULES.tables["hash"].entries[e["digest"]]
            emitted.add((h["family"], h.get("parameter", "")))
    curves = {e["parameter"] for s in det._RULES.symbols.values() for e in [s.entry]
              if e["family"] == "ECDSA" and e["parameter"]}
    emitted |= {("ECDSA", c) for c in curves}
    unknown = sorted(fp for fp in emitted if scanner._classify(*fp)[0] == "unknown")
    assert unknown == []


def _bad_rules(tmp_path, monkeypatch, mutate) -> None:
    doc = json.loads(RULES_FILE.read_text())
    mutate(doc)
    path = tmp_path / "rust.json"
    path.write_text(json.dumps(doc))
    monkeypatch.setattr(det, "_RULES_PATH", path)
    with pytest.raises(ValueError):
        det._Rules()


@pytest.mark.parametrize("mutate", [
    lambda d: d["rules"].append(copy.deepcopy(d["rules"][2])),
    lambda d: d["rules"][0].update(id="ZCB-RS-1"),
    lambda d: d["tables"]["hash"]["entries"]["md5"].update(family="MD6"),
    lambda d: d["tables"]["hash"]["entries"]["md5"].update(primitive="magic"),
    lambda d: d["rules"][8]["symbols"]["rustls::version"]["TLS12"].update(asset_type="thing"),
    lambda d: d["rules"][11]["symbols"]["md5"]["Md5"].update({"is": "hash:md6"}),
    lambda d: d["rules"][12]["symbols"]["hmac"]["Hmac"].update(generic="mystery"),
    lambda d: d["rules"][0]["symbols"].update({"sha2": {"Sha256": {"is": "hash:sha256"}}}),
    lambda d: d["rules"][4]["symbols"]["ring::signature"]["ED25519"].update(digest="sha999"),
    lambda d: d["rules"][0].update(within="set_min_proto_version"),
    lambda d: d["rules"][0]["symbols"]["ring::digest"]["SHA256"].update(colour="red"),
    lambda d: d["reexports"].update({"a::b": "a::b"}),
], ids=["duplicate-id", "malformed-id", "unknown-family", "unknown-primitive", "bad-asset-type", "unknown-is-target",
        "unknown-generic", "symbol-in-two-rules", "unknown-digest", "within-not-a-list", "unknown-entry-key",
        "identity-reexport"])
def test_invalid_rules_fail_to_load(tmp_path, monkeypatch, mutate):
    _bad_rules(tmp_path, monkeypatch, mutate)


# ---- spec acceptance and classification -------------------------------------

def test_spec_acceptance_classification(tmp_path):
    _write(tmp_path, "lib.rs", _rs(
        "use md5::{Md5, Digest};\nuse rsa::RsaPrivateKey;\nuse aes::Aes128;\nuse ml_kem::{MlKem768, KemCore};\n"
        "use openssl::ssl::SslVersion;",
        "let h = Md5::new();\nlet k = RsaPrivateKey::new(&mut rng, 1024)?;\n"
        "let c = ecb::Encryptor::<Aes128>::new(key.into());\n"
        "let d = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, b\"x\");\n"
        "let (dk, ek) = MlKem768::generate(&mut rng);\nb.set_min_proto_version(Some(SslVersion::TLS1))?;"))
    found = {}
    for d in det.scan(str(tmp_path), _never):
        finding = scanner._cbom_from_detection(d)
        assert finding is not None
        found[(d["family"], d["parameter"], d["mode"])] = finding
    assert set(found) == {("MD5", "", ""), ("RSA", "1024", ""), ("AES", "128", "ecb"), ("SHA-1", "", ""),
                          ("ML-KEM", "768", ""), ("TLS", "1.0", "")}
    for key in (("MD5", "", ""), ("RSA", "1024", ""), ("AES", "128", "ecb"), ("SHA-1", "", "")):
        assert (found[key]["classical_status"], found[key]["severity"]) == ("broken", "HIGH"), key
    mlkem = found[("ML-KEM", "768", "")]
    assert (mlkem["classical_status"], mlkem["quantum_status"], mlkem["severity"]) == ("acceptable", "resistant", None)
    tls = found[("TLS", "1.0", "")]
    assert (tls["asset_type"], tls["classical_status"], tls["severity"]) == ("protocol", "broken", "HIGH")
    assert {f["detector"] for f in found.values()} == {"zagware:rust"}


# ---- negatives ---------------------------------------------------------------

MD5 = "use md5::{Md5, Digest};\n"

NEGATIVE = {
    "comments": MD5 + "// Md5::new();\n/* outer /* nested */ Md5::new(); */\n/// Md5::new()\n//! Md5::new()\n"
                      "/** Md5::new() */ fn f() {}\n",
    "raw and byte strings containing code": MD5 + 'fn f() {\nlet a = r#"Md5::new()"#;\n'
                                                  'let b = r##"x "# Md5::new() "##;\nlet c = br#"Md5::new()"#;\n'
                                                  'let d = b"Md5::new()";\nlet e = "Md5::new() \\" Md5::new()";\n}\n',
    "lifetime is not a char literal": MD5 + "fn f<'a>(x: &'a str) {\nlet s: &'a str = \"x'; let h = Md5::new(); '\";\n}\n",
    "unimported Md5": "fn f() { let h = Md5::new(); Md5::digest(b\"x\"); }\n",
    "local struct named Sha1": ("use sha1::*;\nstruct Sha1 { s: [u32; 5] }\n"
                                "impl Sha1 { fn new() -> Self { Sha1 { s: [0; 5] } } }\nfn f() { Sha1::new(); }\n"),
    "local module shadows the crate": "mod md5 { pub fn compute(x: &[u8]) {} }\nfn f() { md5::compute(b\"\"); }\n",
    "crate-relative paths": "use crate::md5::Md5;\nfn f() { Md5::new(); self::sha2::Sha256::new(); }\n",
    "use declarations alone": "use md5::{Md5, Digest};\npub use sha1::Sha1 as S;\nuse ring::digest::*;\n",
    "methods and fields": MD5 + "fn f(x: X) { x.md5(); x.compute(); let y = x.sha1; md5.Md5; }\n",
    "version comparisons": "use openssl::ssl::SslVersion;\nuse native_tls::Protocol;\n"
                           "fn f() { if v == Some(SslVersion::TLS1) {} let p = Protocol::Tlsv10; "
                           "b.set_ciphersuites(SslVersion::TLS1); }\n",
    "non-literal digest names": "use openssl::hash::MessageDigest;\nfn f() {\nMessageDigest::from_name(name);\n"
                                "MessageDigest::from_name(&format!(\"md{}\", 5));\n"
                                "MessageDigest::from_name(concat!(\"m\", \"d5\"));\n"
                                "MessageDigest::from_name(\"x" + "x" * 100 + "\");\n}\n",
    "unresolvable cipher in a mode wrapper": "use cbc::Encryptor;\nfn f() { Encryptor::<C>::new(k); ecb::Decryptor::new(k); }\n",
    "macro names": "fn f() { md5!(x); sha2::Sha256!(y); }\n",
    "rustls versions outside the version calls": (
        "use rustls::version::{TLS12, TLS13};\nconst UNUSED: &[&rustls::SupportedProtocolVersion] = &[&TLS12];\n"
        "fn f(c: &Conn) {\nif c.protocol_version() == Some(rustls::version::TLS13.version) {}\n"
        "let all = [&TLS12, &TLS13];\nlog(&rustls::version::TLS12);\n"
        "rustls::ClientConfig::builder().with_safe_defaults();\n}\n"),
}


@pytest.mark.parametrize("source", NEGATIVE.values(), ids=NEGATIVE.keys())
def test_negative(tmp_path, source):
    assert _scan_src(tmp_path, source) == set()


def test_lexing_does_not_hide_code_after_literals(tmp_path):
    """A char literal holding a quote, a lifetime and a nested comment must
    not swallow the code that follows them."""
    source = MD5 + ("fn f<'a>(x: &'a [u8]) {\nlet q = '\"'; let p = '\\''; let h = Md5::new();\n"
                    "/* a /* b */ c */ md5::compute(x); let s = r#\"\"#;\nsha1::Sha1::new();\n}\n")
    assert _scan_src(tmp_path, source) == {("ZCB-RS-0012", "MD5", "", ""), ("ZCB-RS-0012", "SHA-1", "", "")}


def test_tokenizer():
    toks = tokenize("let n = 1024usize + 0x10_u32 + 1_000 + 0b101 + 1.5f32 + 2.max(3);\n"
                    "r#type; 'a; '\\u{1F600}'; b'x'; r##\"a \"# b\"##; br#\"z\"#; b\"\\x41\"; \"x\\\n    y\";\n"
                    "format!(\"{x}\", inner(\"lit\")); concat!(\"a\"); vec![\"v\"];")
    nums = [t.value for t in toks if t.kind == "number"]
    assert nums == ["1024", "16", "1000", "5", "1.5", "2", "3"]
    assert [(t.kind, t.value) for t in toks if t.kind in ("string", "template", "char")] == [
        ("char", "\U0001F600"), ("char", "x"), ("string", 'a "# b'), ("string", "z"), ("string", "A"),
        ("string", "xy"), ("template", "{x}"), ("string", "lit"), ("template", "a"), ("string", "v")]
    idents = {t.value for t in toks if t.kind == "ident"}
    assert {"r#type", "'a"} <= idents and "type" not in idents
    assert [t.line for t in tokenize("/* a\n/* b\n*/ c\n*/ x \"\n\" y")] == [4, 4, 5]


# ---- resolution, constants and generics -------------------------------------

RESOLUTION = {
    "nested groups, self and renames": (
        "use ring::{digest::{self, SHA256 as S}, hmac};\nfn f() { S; digest::SHA384; hmac::HMAC_SHA256; }\n",
        {("ZCB-RS-0001", "SHA-2", "256", ""), ("ZCB-RS-0001", "SHA-2", "384", ""), ("ZCB-RS-0002", "HMAC", "SHA-256", "")}),
    "glob import": ("use md5::*;\nfn f() { Md5::new(); }\n", {("ZCB-RS-0012", "MD5", "", "")}),
    "extern crate rename": ("extern crate md5 as legacy;\nfn f() { legacy::compute(b\"\"); }\n",
                            {("ZCB-RS-0012", "MD5", "", "")}),
    "leading colons": ("fn f() { ::md5::compute(b\"\"); }\n", {("ZCB-RS-0012", "MD5", "", "")}),
    "type rename": ("use sha2::Sha256 as H;\nfn f() { H::new(); }\n", {("ZCB-RS-0012", "SHA-2", "256", "")}),
    "qualified-self HMAC": ("use hmac::{Hmac, Mac};\nuse sha1::Sha1;\nfn f() { <Hmac<Sha1> as Mac>::new_from_slice(k); }\n",
                            {("ZCB-RS-0013", "HMAC", "SHA-1", "")}),
    "re-exported cipher": ("fn f() { let c: cbc::Encryptor<aes_gcm::aes::Aes256> = x; }\n",
                           {("ZCB-RS-0016", "AES", "256", "cbc")}),
    "unsized mention dropped when sized": (
        "use rsa::{RsaPrivateKey, RsaPublicKey};\nfn f(k: &RsaPublicKey) { RsaPrivateKey::new(&mut r, 3072); }\n",
        {("ZCB-RS-0017", "RSA", "3072", "")}),
    "generic arg without a digest": ("use hmac::Hmac;\nfn f<D>() -> Hmac<D> { todo!() }\n",
                                     {("ZCB-RS-0013", "HMAC", "", "")}),
}


@pytest.mark.parametrize("source,expected", RESOLUTION.values(), ids=RESOLUTION.keys())
def test_resolution(tmp_path, source, expected):
    assert _scan_src(tmp_path, source) == expected


@pytest.mark.parametrize("binding,arg,parameter", [
    ("", "1024", "1024"), ("", "2048usize", "2048"), ("", "bits", ""), ("", "cfg.bits()", ""),
    ("", "99999999", ""), ("const BITS: usize = 1024;", "BITS", "1024"),
    ("static BITS: u32 = 0x800;", "BITS", "2048"), ("let bits = 1024;", "bits", "1024"),
    ("let mut bits = 1024; bits = 4096;", "bits", ""), ("let bits = 1024; let bits = 4096;", "bits", ""),
    ("let mut bits = 1024; bits += 1;", "bits", ""),
])
def test_key_size_literal_vs_non_literal(tmp_path, binding, arg, parameter):
    found = _scan_src(tmp_path, f"use rsa::RsaPrivateKey;\nfn f() {{ {binding}\nRsaPrivateKey::new(&mut rng, {arg}); }}\n")
    assert found == {("ZCB-RS-0017", "RSA", parameter, "")}


def test_output_carries_no_source_text(tmp_path):
    _write(tmp_path, "lib.rs", 'use openssl::hash::MessageDigest;\nuse md5::Md5;\nfn f() {\n'
                               'let key = b"TOPSECRETKEYBYTES";\nMessageDigest::from_name("TOPSECRET");\n'
                               'Md5::new(); // TOPSECRET\n}\n')
    found = det.scan(str(tmp_path), _never)
    assert [(d["family"], d["evidence"]) for d in found] == [("MD5", "md5::Md5")]
    assert "TOPSECRET" not in json.dumps(found)
    assert all(set(d) == {"asset_type", "primitive", "family", "parameter", "mode", "oid", "file_path", "line",
                          "rule_id", "evidence", "detector"} for d in found)


def test_malformed_input_never_raises():
    sources = [p.read_text() for p in sorted(RUST_APP.rglob("*.rs"))]
    sources += ["use", "use md5::", "use {", "use a::{b::{c::{", "use ::", "extern crate", "Md5::", "Hmac::<",
                "Hmac<Sha1", "ecb::Encryptor::<", "r#\"", "r###", "b'", "'", "'\\u{", "\"\\", "/* /*", "0x", "1e",
                "RsaPrivateKey::new(&mut rng,", ") ( } { > <", "\x00\ufffd", "use a::{" * 200,
                "<" * 300 + "Hmac", "Some(" * 50 + "SslVersion::TLS1"]
    for src in sources:
        for cut in range(0, len(src) + 1, 7):
            det.detect_source(src[:cut], "x.rs")
            det.detect_source(MD5 + src[:cut], "x.rs")


def test_scan_survives_garbage_files(tmp_path):
    (tmp_path / "bad.rs").write_bytes(b"use md5::Md5;\n\xff\xfe\x00" + b"{[(" * 5000 + b"Md5::new(\"")
    (tmp_path / "trunc.rs").write_bytes(b"use rustls::version::TLS13;\nfn f() { x.with_protocol_versions(&[&TLS13")
    stats: dict = {}
    det.scan(str(tmp_path), _never, stats)
    assert stats["files_parsed"] == 2


# ---- tree walk ----------------------------------------------------------------

def test_fixture_rust_app_full_set():
    stats: dict = {}
    found = det.scan(str(RUST_APP), _never, stats)
    assert all(d["detector"] == "zagware:rust" for d in found)
    legacy, modern = "src/legacy.rs", "src/modern.rs"
    assert [(d["file_path"], d["line"], d["rule_id"], d["asset_type"], d["primitive"], d["family"],
             d["parameter"], d["mode"], d["evidence"]) for d in found] == [
        (legacy, 10, "ZCB-RS-0013", "algorithm", "mac", "HMAC", "SHA-1", "", "hmac::Hmac"),
        (legacy, 16, "ZCB-RS-0012", "algorithm", "hash", "MD5", "", "", "md5::Md5"),
        (legacy, 18, "ZCB-RS-0024", "algorithm", "drbg", "CSPRNG", "", "", "rand::thread_rng"),
        (legacy, 19, "ZCB-RS-0017", "algorithm", "pke", "RSA", "1024", "", "rsa::RsaPrivateKey::new"),
        (legacy, 20, "ZCB-RS-0016", "algorithm", "block-cipher", "AES", "128", "ecb", "ecb::Encryptor"),
        (legacy, 21, "ZCB-RS-0001", "algorithm", "hash", "SHA-1", "", "", "digest::SHA1_FOR_LEGACY_USE_ONLY"),
        (legacy, 23, "ZCB-RS-0026", "algorithm", "block-cipher", "3DES", "", "cbc", "symm::Cipher::des_ede3_cbc"),
        (legacy, 25, "ZCB-RS-0029", "protocol", "other", "TLS", "1.0", "", "ssl::SslVersion::TLS1"),
        (modern, 15, "ZCB-RS-0023", "algorithm", "kem", "ML-KEM", "768", "", "ml_kem::MlKem768"),
        (modern, 15, "ZCB-RS-0024", "algorithm", "drbg", "CSPRNG", "", "", "rngs::OsRng"),
        (modern, 16, "ZCB-RS-0015", "algorithm", "ae", "AES", "256", "gcm", "aes_gcm::Aes256Gcm"),
        (modern, 17, "ZCB-RS-0019", "algorithm", "signature", "EdDSA", "Ed25519", "", "ed25519_dalek::SigningKey"),
        (modern, 17, "ZCB-RS-0024", "algorithm", "drbg", "CSPRNG", "", "", "rngs::OsRng"),
        (modern, 18, "ZCB-RS-0009", "protocol", "other", "TLS", "1.3", "", "version::TLS13"),
        (modern, 19, "ZCB-RS-0032", "algorithm", "signature", "ECDSA", "P-256", "", "jsonwebtoken::Algorithm::ES256"),
        (modern, 20, "ZCB-RS-0012", "algorithm", "hash", "SHA-2", "384", "", "sha2::Sha384"),
    ]
    assert stats == {"files_seen": 3, "files_parsed": 2, "files_skipped": 0, "files_prefiltered": 1}


def test_file_selection_and_prefilter(tmp_path):
    md5 = "use md5::Md5;\nfn f() { Md5::new(); }\n"
    _write(tmp_path, "a/lib.rs", md5)
    _write(tmp_path, "a/lib.rs.bak", md5)
    _write(tmp_path, "a/notes.txt", md5)
    _write(tmp_path, "a/plain.rs", "fn main() { let ring_buffer = 1; }\n")
    stats: dict = {}
    found = det.scan(str(tmp_path), _never, stats)
    assert [(d["file_path"], d["family"]) for d in found] == [("a/lib.rs", "MD5")]
    assert stats == {"files_seen": 2, "files_parsed": 1, "files_skipped": 0, "files_prefiltered": 1}


def test_excluded_paths_and_git_are_pruned(tmp_path):
    md5 = "use md5::Md5;\nfn f() { Md5::new(); }\n"
    for rel in ("src/lib.rs", "src/skip.rs", "target/debug/build/x.rs", ".git/hooks/h.rs"):
        _write(tmp_path, rel, md5)
    asked: list[str] = []

    def is_excluded(rel: str) -> bool:
        asked.append(rel)
        return rel == "target" or rel == "src/skip.rs"

    found = det.scan(str(tmp_path), is_excluded)
    assert [d["file_path"] for d in found] == ["src/lib.rs"]
    assert not any(a.startswith((".git", "target/")) for a in asked)


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks unsupported")
def test_symlinks_escaping_root_are_not_read(tmp_path, monkeypatch):
    outside = tmp_path / "outside"
    _write(outside, "secret.rs", "use md5::Md5;\nfn f() { Md5::new(); }\n")
    repo = tmp_path / "repo"
    _write(repo, "ok.rs", "fn f() { sha1::Sha1::new(); }\n")
    os.symlink(outside / "secret.rs", repo / "link.rs")
    os.symlink(outside, repo / "linkdir")
    read: list[str] = []
    import zagware_cbom.common as common
    real_read = common.read_regular
    monkeypatch.setattr(common, "read_regular", lambda p: read.append(p) or real_read(p))
    found = det.scan(str(repo), _never)
    assert [(d["file_path"], d["family"]) for d in found] == [("ok.rs", "SHA-1")]
    assert read == [str(repo / "ok.rs")]


def test_oversized_files_are_skipped(tmp_path):
    _write(tmp_path, "big.rs", "use md5::Md5;\nfn f() { Md5::new(); }\n//" + "x" * det.MAX_FILE_BYTES)
    stats: dict = {}
    assert det.scan(str(tmp_path), _never, stats) == []
    assert stats["files_skipped"] == 1


def test_output_is_deterministic_and_sorted(tmp_path):
    for name in ("b.rs", "a.rs", "c/z.rs"):
        _write(tmp_path, name, "use md5::Md5;\nfn f() { ring::digest::SHA256; Md5::new(); }\n")
    first = det.scan(str(tmp_path), _never)
    assert first == det.scan(str(tmp_path), _never)
    keys = [(d["file_path"], d["line"], d["rule_id"]) for d in first]
    assert keys == sorted(keys)
    assert [d["file_path"] for d in first[::2]] == ["a.rs", "b.rs", "c/z.rs"]


def test_rules_version_tracks_rules_file():
    assert det.RULES_VERSION == hashlib.sha256(RULES_FILE.read_bytes()).hexdigest()[:12]
