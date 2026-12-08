"""Phase 4 IaC CBOM detector (docs/specs/cbom.md §7 Phase 4): Terraform,
CloudFormation (YAML and JSON) and ARM crypto choices. Every rule id in
rules/iac.json needs a positive case in POSITIVE; the coverage test fails
when a rule is added without one."""
from __future__ import annotations

import copy
import json
import os
import time
from pathlib import Path

import pytest

import scanner
from zagware_cbom import iac_detector as det
from zagware_cbom import iac_tree

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_FILE = REPO_ROOT / "src" / "zagware_cbom" / "rules" / "iac.json"
IAC_APP = Path(__file__).resolve().parent / "fixtures" / "cbom" / "iac-app"

Key = tuple[str, str, str, str]


def _never(_path: str) -> bool:
    return False


def _write(root: Path, rel: str, source: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source)
    return path


def _keys(found: list[dict]) -> set[Key]:
    return {(d["rule_id"], d["family"], d["parameter"], d["mode"]) for d in found}


def _scan_src(tmp_path: Path, source: str, name: str = "main.tf") -> set[Key]:
    _write(tmp_path, name, source)
    return _keys(det.scan(str(tmp_path), _never))


def _cfn(resources: str) -> str:
    return 'AWSTemplateFormatVersion: "2010-09-09"\nResources:\n' + resources


def _arm(resources: list[dict]) -> str:
    return json.dumps({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
                       "resources": resources}, indent=1)


PQ = {("ZCB-IAC-0005", "Hybrid-KEM", g, "") for g in ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")}

# (file name, source, expected {(rule_id, family, parameter, mode)}); the
# source must produce exactly the expected set.
POSITIVE: list[tuple[str, str, set[Key]]] = [
    ("main.tf", 'resource "aws_kms_key" "k" {\n  customer_master_key_spec = "RSA_2048"\n  key_usage = "SIGN_VERIFY"\n}\n'
                'resource "aws_kms_key" "h" {\n  key_spec = "HMAC_384"\n  key_usage = "GENERATE_VERIFY_MAC"\n}\n'
                'resource "aws_kms_key" "e" { key_spec = "ECC_SECG_P256K1" }\n'
                'resource "aws_kms_key" "d" {}\n',
     {("ZCB-IAC-0001", "RSA", "2048", ""), ("ZCB-IAC-0001", "HMAC", "SHA-384", ""),
      ("ZCB-IAC-0001", "ECDSA", "secp256k1", ""), ("ZCB-IAC-0001", "AES", "256", "gcm")}),
    ("t.yaml", _cfn("  K:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: ECC_NIST_EDWARDS25519\n"),
     {("ZCB-IAC-0001", "EdDSA", "Ed25519", "")}),
    ("main.tf", 'resource "aws_acm_certificate" "c" {\n  domain_name = "a.example"\n  key_algorithm = "RSA_1024"\n}\n'
                'resource "aws_acm_certificate" "d" {\n  domain_name = "b.example"\n}\n'
                'resource "aws_acm_certificate" "imported" {\n  certificate_body = file("c.pem")\n}\n',
     {("ZCB-IAC-0002", "RSA", "1024", ""), ("ZCB-IAC-0002", "RSA", "2048", "")}),
    ("t.yaml", _cfn("  C:\n    Type: AWS::CertificateManager::Certificate\n    Properties:\n"
                    "      DomainName: a.example\n      KeyAlgorithm: EC_secp384r1\n"),
     {("ZCB-IAC-0002", "ECDSA", "P-384", "")}),
    ("main.tf", 'resource "aws_acmpca_certificate_authority" "ca" {\n  certificate_authority_configuration {\n'
                '    key_algorithm     = "RSA_4096"\n    signing_algorithm = "SHA512WITHRSA"\n  }\n}\n'
                'resource "aws_acmpca_certificate" "c" { signing_algorithm = "SHA256WITHECDSA" }\n',
     {("ZCB-IAC-0003", "RSA", "4096", ""), ("ZCB-IAC-0004", "SHA-2", "512", ""), ("ZCB-IAC-0004", "SHA-2", "256", "")}),
    ("t.json", json.dumps({"Resources": {"CA": {"Type": "AWS::ACMPCA::CertificateAuthority", "Properties": {
        "KeyAlgorithm": "ML_DSA_87", "SigningAlgorithm": "ML_DSA_87"}}}}),
     {("ZCB-IAC-0003", "ML-DSA", "87", "")}),
    ("main.tf", 'resource "aws_lb_listener" "a" {\n  protocol = "HTTPS"\n  ssl_policy = "ELBSecurityPolicy-TLS-1-1-2017-01"\n}\n'
                'resource "aws_alb_listener" "b" {\n  protocol = "TLS"\n}\n'
                'resource "aws_lb_listener" "plain" {\n  protocol = "HTTP"\n}\n'
                'resource "aws_lb_listener" "pq" { ssl_policy = "ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09" }\n'
                'resource "aws_lb_listener" "cnsa" { ssl_policy = "ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07" }\n',
     {("ZCB-IAC-0005", "TLS", "1.1", ""), ("ZCB-IAC-0005", "TLS", "1.0", ""), ("ZCB-IAC-0005", "TLS", "1.3", ""),
      ("ZCB-IAC-0005", "TLS", "1.2", ""), ("ZCB-IAC-0005", "ML-KEM", "1024", "")} | PQ),
    ("t.yaml", _cfn("  L:\n    Type: AWS::ElasticLoadBalancingV2::Listener\n    Properties:\n      Protocol: HTTPS\n"),
     {("ZCB-IAC-0005", "TLS", "1.0", "")}),
    ("main.tf", 'resource "aws_load_balancer_policy" "p" {\n  policy_type_name = "SSLNegotiationPolicyType"\n'
                '  policy_attribute {\n    name  = "Reference-Security-Policy"\n    value = "ELBSecurityPolicy-2015-05"\n  }\n}\n',
     {("ZCB-IAC-0006", "TLS", "1.0", "")}),
    ("main.tf", 'resource "aws_lb_ssl_negotiation_policy" "p" {\n'
                '  attribute {\n    name  = "Protocol-SSLv3"\n    value = "true"\n  }\n'
                '  attribute {\n    name  = "Protocol-TLSv1.2"\n    value = "true"\n  }\n'
                '  attribute {\n    name  = "Protocol-TLSv1"\n    value = "false"\n  }\n}\n',
     {("ZCB-IAC-0007", "SSL", "3", ""), ("ZCB-IAC-0007", "TLS", "1.2", "")}),
    ("main.tf", 'resource "aws_cloudfront_distribution" "d" {\n  viewer_certificate {\n'
                '    minimum_protocol_version = "SSLv3"\n  }\n}\n'
                'resource "aws_cloudfront_distribution" "e" {\n  viewer_certificate {\n'
                '    cloudfront_default_certificate = true\n  }\n}\n',
     {("ZCB-IAC-0008", "SSL", "3", ""), ("ZCB-IAC-0008", "TLS", "1.0", "")}),
    ("main.tf", 'resource "aws_cloudfront_distribution" "d" {\n  origin {\n    custom_origin_config {\n'
                '      origin_ssl_protocols = ["SSLv3", "TLSv1.1"]\n    }\n  }\n'
                '  viewer_certificate { minimum_protocol_version = "TLSv1.3_2025" }\n}\n',
     {("ZCB-IAC-0009", "SSL", "3", ""), ("ZCB-IAC-0009", "TLS", "1.1", ""), ("ZCB-IAC-0008", "TLS", "1.3", "")}),
    ("t.yaml", _cfn("  NoCert:\n    Type: AWS::CloudFront::Distribution\n    Properties:\n"
                    "      DistributionConfig:\n        Enabled: true\n"),
     {("ZCB-IAC-0008", "TLS", "1.0", "")}),
    ("t.yaml", _cfn("  DefaultCert:\n    Type: AWS::CloudFront::Distribution\n    Properties:\n"
                    "      DistributionConfig:\n        ViewerCertificate:\n"
                    "          CloudFrontDefaultCertificate: true\n"),
     {("ZCB-IAC-0008", "TLS", "1.0", "")}),
    ("t.json", json.dumps({"Resources": {"D": {"Type": "AWS::CloudFront::Distribution", "Properties": {
        "DistributionConfig": {"ViewerCertificate": {"AcmCertificateArn": "arn:aws:acm:us-east-1:1:certificate/x",
                                                     "SslSupportMethod": "sni-only",
                                                     "MinimumProtocolVersion": "TLSv1.2_2021"}}}}}}),
     {("ZCB-IAC-0008", "TLS", "1.2", "")}),
    ("main.tf", 'resource "aws_api_gateway_domain_name" "a" { security_policy = "SecurityPolicy_TLS13_1_3_2025_09" }\n'
                'resource "aws_apigatewayv2_domain_name" "b" {\n  domain_name_configuration {\n'
                '    security_policy = "TLS_1_2"\n  }\n}\n',
     {("ZCB-IAC-0010", "TLS", "1.3", ""), ("ZCB-IAC-0010", "TLS", "1.2", "")}),
    ("main.tf", 'resource "aws_opensearch_domain" "d" {\n  domain_endpoint_options {\n'
                '    tls_security_policy = "Policy-Min-TLS-1-0-2019-07"\n  }\n}\n',
     {("ZCB-IAC-0011", "TLS", "1.0", "")}),
    ("main.tf", 'resource "azurerm_key_vault_key" "a" {\n  key_type = "RSA"\n  key_size = 2048\n}\n'
                'resource "azurerm_key_vault_key" "b" {\n  key_type = "EC-HSM"\n  curve = "P-256K"\n}\n'
                'resource "azurerm_key_vault_key" "c" {\n  key_type = "EC"\n}\n'
                'resource "azurerm_key_vault_managed_hardware_security_module_key" "d" {\n  key_type = "oct-HSM"\n  key_size = 256\n}\n',
     {("ZCB-IAC-0012", "RSA", "2048", ""), ("ZCB-IAC-0012", "ECDSA", "secp256k1", ""),
      ("ZCB-IAC-0012", "ECDSA", "P-256", ""), ("ZCB-IAC-0012", "AES", "256", "")}),
    ("azuredeploy.json", _arm([{"type": "Microsoft.KeyVault/vaults/keys", "properties": {"kty": "EC", "curveName": "P-521"}}]),
     {("ZCB-IAC-0013", "ECDSA", "P-521", "")}),
    ("main.tf", 'resource "azurerm_storage_account" "s" { min_tls_version = "TLS1_1" }\n'
                'resource "azurerm_application_gateway" "g" {\n  ssl_policy {\n    policy_type = "Custom"\n'
                '    min_protocol_version = "TLSv1_3"\n  }\n}\n'
                'resource "azurerm_postgresql_server" "p" { ssl_minimal_tls_version_enforced = "TLS1_0" }\n',
     {("ZCB-IAC-0014", "TLS", "1.1", ""), ("ZCB-IAC-0014", "TLS", "1.3", ""), ("ZCB-IAC-0014", "TLS", "1.0", "")}),
    ("main.tf", 'resource "azurerm_mssql_server" "a" { minimum_tls_version = "Disabled" }\n'
                'resource "azurerm_mssql_server" "b" { minimum_tls_version = "1.2" }\n',
     {("ZCB-IAC-0015", "TLS", "1.0", ""), ("ZCB-IAC-0015", "TLS", "1.2", "")}),
    ("main.tf", 'resource "azurerm_cosmosdb_account" "c" { minimal_tls_version = "Tls" }\n',
     {("ZCB-IAC-0016", "TLS", "1.0", "")}),
    ("main.tf", 'resource "azurerm_application_gateway" "g" {\n  ssl_policy {\n'
                '    policy_type = "Predefined"\n    policy_name = "AppGwSslPolicy20170401"\n  }\n}\n',
     {("ZCB-IAC-0017", "TLS", "1.1", "")}),
    ("main.tf", 'resource "google_kms_crypto_key" "a" {\n  purpose = "ASYMMETRIC_DECRYPT"\n'
                '  version_template { algorithm = "RSA_DECRYPT_OAEP_3072_SHA1" }\n}\n'
                'resource "google_kms_crypto_key" "b" {\n  purpose = "ASYMMETRIC_SIGN"\n'
                '  version_template { algorithm = "RSA_SIGN_PKCS1_4096_SHA512" }\n}\n'
                'resource "google_kms_crypto_key" "c" { name = "symmetric" }\n'
                'resource "google_kms_crypto_key" "d" {\n  purpose = "KEY_ENCAPSULATION"\n'
                '  version_template { algorithm = "KEM_XWING" }\n}\n'
                'resource "google_kms_crypto_key" "e" {\n  purpose = "MAC"\n'
                '  version_template { algorithm = "HMAC_SHA1" }\n}\n',
     {("ZCB-IAC-0018", "RSA", "3072", ""), ("ZCB-IAC-0018", "RSA", "4096", ""), ("ZCB-IAC-0018", "SHA-2", "512", ""),
      ("ZCB-IAC-0018", "AES", "256", "gcm"), ("ZCB-IAC-0018", "Hybrid-KEM", "X25519MLKEM768", ""),
      ("ZCB-IAC-0018", "HMAC", "SHA-1", "")}),
    ("main.tf", 'resource "google_compute_ssl_policy" "a" { min_tls_version = "TLS_1_2" }\n'
                'resource "google_compute_region_ssl_policy" "b" { profile = "MODERN" }\n',
     {("ZCB-IAC-0019", "TLS", "1.2", ""), ("ZCB-IAC-0019", "TLS", "1.0", "")}),
    ("main.tf", 'resource "google_privateca_certificate_authority" "ca" {\n  key_spec {\n'
                '    algorithm = "EC_P384_SHA384"\n  }\n}\n',
     {("ZCB-IAC-0020", "ECDSA", "P-384", ""), ("ZCB-IAC-0020", "SHA-2", "384", "")}),
    ("main.tf", 'resource "tls_private_key" "a" {\n  algorithm = "RSA"\n  rsa_bits  = 4096\n}\n'
                'resource "tls_private_key" "b" { algorithm = "RSA" }\n'
                'resource "tls_private_key" "c" {\n  algorithm   = "ECDSA"\n  ecdsa_curve = "P384"\n}\n'
                'resource "tls_private_key" "d" { algorithm = "ECDSA" }\n'
                'resource "tls_private_key" "e" { algorithm = "ED25519" }\n',
     {("ZCB-IAC-0021", "RSA", "4096", ""), ("ZCB-IAC-0021", "RSA", "2048", ""), ("ZCB-IAC-0021", "ECDSA", "P-384", ""),
      ("ZCB-IAC-0021", "ECDSA", "P-224", ""), ("ZCB-IAC-0021", "EdDSA", "Ed25519", "")}),
    ("main.tf", 'resource "azurerm_mysql_server" "m" {\n  ssl_enforcement_enabled = false\n'
                '  ssl_minimal_tls_version_enforced = "TLSEnforcementDisabled"\n}\n',
     {("ZCB-IAC-0022", "TLS", "1.0", "")}),
    ("azuredeploy.json", _arm([{"type": "Microsoft.DBforPostgreSQL/servers",
                                "properties": {"sslEnforcement": "Disabled", "minimalTlsVersion": "TLSEnforcementDisabled"}},
                               {"type": "Microsoft.Cdn/profiles/customDomains",
                                "properties": {"tlsSettings": {"certificateType": "ManagedCertificate",
                                                               "minimumTlsVersion": "TLS13"}}},
                               {"type": "Microsoft.Network/frontdoors/frontendEndpoints/customHttpsConfiguration",
                                "properties": {"protocolType": "ServerNameIndication", "minimumTlsVersion": "1.0"}}]),
     {("ZCB-IAC-0022", "TLS", "1.0", ""), ("ZCB-IAC-0014", "TLS", "1.3", ""), ("ZCB-IAC-0014", "TLS", "1.0", "")}),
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
    doc = json.loads(RULES_FILE.read_text())
    ids = [r["id"] for r in doc["rules"]]
    assert len(ids) == len(set(ids)) and ids == sorted(ids)
    assert all(r["note"].strip() for r in doc["rules"])
    assert all(t["note"].strip() for t in doc["tables"].values())


def test_every_table_family_and_parameter_classifies():
    """Every (family, parameter) the rules can emit, including the 'also'
    detections, has a known classical status in the scanner's table."""
    doc = json.loads(RULES_FILE.read_text())
    unknown = []
    for name, table in doc["tables"].items():
        for key, entry in table["entries"].items():
            for d in (entry, *entry.get("also", ())):
                params = [d["parameter"]] if d["parameter"] or "size" not in d else ["", "2048", "256"]
                for p in params:
                    if scanner._classify(d["family"], p)[0] == "unknown":
                        unknown.append((name, key, d["family"], p))
    assert unknown == []


def _bad_rules(tmp_path, monkeypatch, mutate) -> None:
    doc = json.loads(RULES_FILE.read_text())
    mutate(doc)
    path = tmp_path / "iac.json"
    path.write_text(json.dumps(doc))
    monkeypatch.setattr(det, "_RULES_PATH", path)
    with pytest.raises(ValueError):
        det._Rules()


@pytest.mark.parametrize("mutate", [
    lambda d: d["rules"].append(copy.deepcopy(d["rules"][2])),
    lambda d: d["tables"]["aws_kms_key_spec"]["entries"]["rsa2048"].update(family="RSA2"),
    lambda d: d["tables"]["aws_kms_key_spec"]["entries"]["rsa2048"].update(primitive="magic"),
    lambda d: d["rules"][0].update(asset_type="thing"),
    lambda d: d["rules"][0].update(kind="mystery"),
    lambda d: d["rules"][0].update(id="ZCB-IAC-1"),
    lambda d: d["rules"][0].update(tables=["no_such_table"]),
    lambda d: d["tables"]["tls_version"]["strings"].update(tlsv9="nope"),
    lambda d: d["tables"]["tls_version"]["entries"].update({"TLS-1.0": {"family": "TLS", "parameter": "1.0"}}),
    lambda d: d["rules"][0]["defaults"][0].update(value="RSA_9999"),
    lambda d: d["rules"][0]["defaults"][0].update(symbol="aws_kms_key.nope"),
    lambda d: d["rules"][0]["symbols"].append("aws_kms_key"),
    lambda d: d["rules"][11].pop("size_attrs"),
    lambda d: d["rules"][5].pop("names"),
    lambda d: d["tables"]["elb_policy"]["entries"]["elbsecuritypolicytls1312pq202509"]["also"][0].pop("asset_type"),
    lambda d: d["rules"][0].update(material_type="private-key"),
    lambda d: d["rules"][20].update(material_type="secret-key"),
    lambda d: d["tables"]["tls_private_key_algorithm"]["entries"]["ed25519"].update(absent="Ed448"),
], ids=["duplicate-id", "unknown-family", "unknown-primitive", "bad-asset-type", "unknown-kind", "bad-id",
        "unknown-table", "alias-to-missing-entry", "key-not-normalised", "default-does-not-resolve",
        "default-symbol-not-in-rule", "symbol-without-attribute", "key-rule-without-size-attrs",
        "pair-rule-without-names", "also-without-asset-type", "material-type-on-algorithm-rule",
        "unknown-material-type", "absent-without-size"])
def test_invalid_rules_fail_to_load(tmp_path, monkeypatch, mutate):
    _bad_rules(tmp_path, monkeypatch, mutate)


# ---- spec acceptance and classification -------------------------------------

def _classified(tmp_path: Path, files: dict[str, str]) -> dict[tuple[str, str, str], dict]:
    for rel, src in files.items():
        _write(tmp_path, rel, src)
    out = {}
    for d in det.scan(str(tmp_path), _never):
        finding = scanner._cbom_from_detection(d)
        assert finding is not None
        out[(d["family"], d["parameter"], d["file_path"])] = finding
    return out


def test_spec_acceptance_classification(tmp_path):
    found = _classified(tmp_path, {
        "kms.tf": 'resource "aws_kms_key" "k" {\n  customer_master_key_spec = "RSA_2048"\n  key_usage = "SIGN_VERIFY"\n}\n',
        "lb.tf": 'resource "aws_lb_listener" "l" {\n  protocol = "HTTPS"\n  ssl_policy = "ELBSecurityPolicy-2016-08"\n}\n',
        "cdn.tf": 'resource "aws_cloudfront_distribution" "d" {\n  viewer_certificate {\n'
                  '    acm_certificate_arn = "arn:aws:acm:us-east-1:1:certificate/x"\n'
                  '    minimum_protocol_version = "TLSv1.2_2021"\n  }\n}\n',
        "stack.yaml": _cfn("  K:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: ECC_NIST_P384\n"
                           "      KeyUsage: SIGN_VERIFY\n"),
        "gcp.tf": 'resource "google_kms_crypto_key" "k" {\n  purpose = "ASYMMETRIC_SIGN"\n'
                  '  version_template {\n    algorithm = "EC_SIGN_P256_SHA256"\n  }\n}\n',
        "azure.tf": 'resource "azurerm_storage_account" "s" {\n  min_tls_version = "TLS1_0"\n}\n',
    })
    rsa = found[("RSA", "2048", "kms.tf")]
    assert (rsa["classical_status"], rsa["quantum_status"], rsa["severity"]) == ("acceptable", "vulnerable", "LOW")
    lb = found[("TLS", "1.0", "lb.tf")]
    assert (lb["asset_type"], lb["classical_status"], lb["severity"]) == ("protocol", "broken", "HIGH")
    assert lb["evidence"] == "aws_lb_listener.ssl_policy"
    cdn = found[("TLS", "1.2", "cdn.tf")]
    assert (cdn["classical_status"], cdn["severity"]) == ("acceptable", "INFO")
    p384 = found[("ECDSA", "P-384", "stack.yaml")]
    assert (p384["quantum_status"], p384["evidence"]) == ("vulnerable", "AWS::KMS::Key.KeySpec")
    assert found[("ECDSA", "P-256", "gcp.tf")]["severity"] == "LOW"
    assert found[("SHA-2", "256", "gcp.tf")]["quantum_status"] == "weakened"
    azure = found[("TLS", "1.0", "azure.tf")]
    assert (azure["classical_status"], azure["severity"]) == ("broken", "HIGH")
    assert len(found) == 7
    assert {f["detector"] for f in found.values()} == {"zagware:iac"}


def test_pq_listener_policy_is_quantum_resistant(tmp_path):
    found = _classified(tmp_path, {"lb.tf": 'resource "aws_lb_listener" "l" {\n'
                                            '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"\n}\n'})
    assert {k[:2] for k in found} == {("TLS", "1.2"), ("Hybrid-KEM", "X25519MLKEM768"),
                                     ("Hybrid-KEM", "SecP256r1MLKEM768"), ("Hybrid-KEM", "SecP384r1MLKEM1024")}
    hybrid = found[("Hybrid-KEM", "X25519MLKEM768", "lb.tf")]
    assert (hybrid["quantum_status"], hybrid["severity"], hybrid["asset_type"]) == ("resistant", None, "algorithm")


# ---- negatives ---------------------------------------------------------------

NEGATIVE = {
    "interpolated": ("main.tf", 'resource "aws_kms_key" "k" { customer_master_key_spec = "${var.spec}" }\n'),
    "variable": ("main.tf", 'resource "aws_kms_key" "k" { key_spec = var.spec }\n'),
    "conditional": ("main.tf", 'resource "aws_kms_key" "k" { key_spec = var.x ? "RSA_2048" : "RSA_4096" }\n'),
    "function-call": ("main.tf", 'resource "aws_lb_listener" "l" {\n  protocol = "HTTPS"\n'
                                 '  ssl_policy = lookup(var.p, "x", "ELBSecurityPolicy-2016-08")\n}\n'),
    "hash-comment": ("main.tf", '# resource "aws_kms_key" "k" { key_spec = "RSA_2048" }\n'),
    "line-comment": ("main.tf", 'resource "aws_kms_key" "k" {\n  // key_spec = "RSA_2048"\n  key_usage = "SIGN_VERIFY"\n}\n'),
    "block-comment": ("main.tf", 'resource "aws_kms_key" "k" {\n  /* key_spec = "RSA_2048"\n */ key_usage = "SIGN_VERIFY"\n}\n'),
    "unrelated-resource": ("main.tf", 'resource "aws_lb_target_group" "t" { ssl_policy = "ELBSecurityPolicy-2016-08" }\n'),
    "unrelated-attribute": ("main.tf", 'resource "aws_kms_key" "k" {\n  description = "RSA_2048"\n'
                                       '  key_usage = "SIGN_VERIFY"\n}\n'),
    "data-source": ("main.tf", 'data "aws_kms_key" "k" { key_spec = "RSA_2048" }\n'),
    "attribute-in-wrong-block": ("main.tf", 'resource "aws_cloudfront_distribution" "d" {\n'
                                            '  minimum_protocol_version = "SSLv3"\n'
                                            '  viewer_certificate { minimum_protocol_version = local.v }\n}\n'),
    "listener-without-tls": ("main.tf", 'resource "aws_lb_listener" "l" { protocol = "HTTP" }\n'),
    "kms-non-literal-usage": ("main.tf", 'resource "aws_kms_key" "k" { key_usage = var.usage }\n'),
    "sm2": ("main.tf", 'resource "aws_kms_key" "k" {\n  key_spec = "SM2"\n  key_usage = "SIGN_VERIFY"\n}\n'),
    "external-key": ("main.tf", 'resource "google_kms_crypto_key" "k" {\n  purpose = "ENCRYPT_DECRYPT"\n'
                                '  version_template { algorithm = "EXTERNAL_SYMMETRIC_ENCRYPTION" }\n}\n'),
    "heredoc": ("main.tf", 'resource "aws_kms_key" "k" {\n  key_spec = <<EOT\nRSA_2048\nEOT\n  key_usage = "SIGN_VERIFY"\n}\n'
                           'resource "aws_kms_key" "j" {\n  policy = <<-EOT\n    ${jsonencode({})}\n  EOT\n'
                           '  key_usage = "SIGN_VERIFY"\n}\n'),
    "cfn-ref": ("t.yaml", _cfn("  K:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: !Ref Spec\n")),
    "cfn-sub": ("t.yaml", _cfn("  L:\n    Type: AWS::ElasticLoadBalancingV2::Listener\n    Properties:\n"
                               "      Protocol: HTTPS\n      SslPolicy: !Sub '${Prefix}-2016-08'\n")),
    "cfn-if-block": ("t.yaml", _cfn("  K:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: !If\n"
                                    "        - IsProd\n        - RSA_4096\n        - RSA_2048\n")),
    "cfn-long-form-if": ("t.yaml", _cfn("  K:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec:\n"
                                        "        Fn::If: [IsProd, RSA_4096, RSA_2048]\n")),
    "cfn-json-ref": ("t.json", json.dumps({"Resources": {"K": {"Type": "AWS::KMS::Key", "Properties": {
        "KeySpec": {"Ref": "Spec"}}}}})),
    "cfn-comment": ("t.yaml", _cfn("  K:\n    Type: AWS::KMS::Key\n    Properties:\n      # KeySpec: RSA_2048\n"
                                   "      KeyUsage: SIGN_VERIFY\n")),
    "cfn-type-not-literal": ("t.yaml", _cfn("  K:\n    Type: !Ref KeyType\n    Properties:\n      KeySpec: RSA_2048\n")),
    "not-cloudformation": ("k8s.yaml", "kind: ConfigMap\ndata:\n  Type: AWS::KMS::Key\n  KeySpec: RSA_2048\n"),
    "resources-not-at-root": ("t.yaml", "Outputs:\n  Resources:\n    K:\n      Type: AWS::KMS::Key\n"
                                        "      Properties:\n        KeySpec: RSA_2048\n"),
    "arm-expression": ("azuredeploy.json", _arm([{"type": "Microsoft.Storage/storageAccounts",
                                                   "properties": {"minimumTlsVersion": "[parameters('tls')]"}}])),
    "tf-json-interpolated": ("main.tf.json", json.dumps({"resource": {"aws_kms_key": {"k": {"key_spec": "${var.s}"}}}})),
    "cfn-cloudfront-if-cert": ("t.yaml", _cfn("  D:\n    Type: AWS::CloudFront::Distribution\n    Properties:\n"
                                              "      DistributionConfig:\n        ViewerCertificate: !If\n"
                                              "          - HasCert\n          - MinimumProtocolVersion: TLSv1.2_2021\n"
                                              "          - !Ref AWS::NoValue\n")),
    "cfn-cloudfront-json-fn-if": ("t.json", json.dumps({"Resources": {"D": {
        "Type": "AWS::CloudFront::Distribution", "Properties": {"DistributionConfig": {"ViewerCertificate": {
            "Fn::If": ["HasCert", {"MinimumProtocolVersion": "TLSv1.2_2021"}, {"Ref": "AWS::NoValue"}]}}}}}})),
    "cfn-cloudfront-config-ref": ("t.yaml", _cfn("  D:\n    Type: AWS::CloudFront::Distribution\n    Properties:\n"
                                                 "      DistributionConfig: !Ref Config\n")),
    "tls-private-key-variable": ("main.tf", 'resource "tls_private_key" "k" {\n  algorithm = var.algorithm\n'
                                            '  rsa_bits = 4096\n}\n'),
    "mysql-tls-enforced": ("main.tf", 'resource "azurerm_mysql_server" "m" {\n  ssl_enforcement_enabled = false\n}\n'),
    "arm-linked-deployment": ("azuredeploy.json", _arm([{"type": "Microsoft.Resources/deployments", "properties": {
        "templateLink": {"uri": "https://example.invalid/t.json"},
        "parameters": {"minimumTlsVersion": {"value": "TLS1_0"}}}}])),
    "arm-nested-expression": ("azuredeploy.json", _arm([{"type": "Microsoft.Resources/deployments", "properties": {
        "template": {"resources": [{"type": "Microsoft.Storage/storageAccounts",
                                    "properties": {"minimumTlsVersion": "[parameters('tls')]"}}]}}}])),
    "arm-existing-symbolic": ("azuredeploy.json", json.dumps({"languageVersion": "2.0", "resources": {
        "sa": {"type": "Microsoft.Storage/storageAccounts", "existing": True,
               "properties": {"minimumTlsVersion": "TLS1_0"}}}})),
    "arm-symbolic-without-language-version": ("azuredeploy.json", json.dumps({"resources": {
        "sa": {"type": "Microsoft.Storage/storageAccounts", "properties": {"minimumTlsVersion": "TLS1_0"}}}})),
}


@pytest.mark.parametrize("name,source", NEGATIVE.values(), ids=NEGATIVE.keys())
def test_negative(tmp_path, name, source):
    assert _scan_src(tmp_path, source, name) == set()


# ---- formats ------------------------------------------------------------------

def _lines(src: str, name: str) -> list[tuple[int, str, str]]:
    return sorted((d["line"], d["family"], d["parameter"]) for d in det.detect_source(src, name))


def test_yaml_reader_forms():
    src = _cfn(
        "  A:   # comment after a key\n"
        "    Type: AWS::KMS::Key\n"
        "    Properties: &props\n"
        "      KeySpec: \"RSA_3072\"\n"
        "      KeyUsage: 'SIGN_VERIFY'\n"
        "  B:\n"
        "    Type: AWS::CloudFront::Distribution\n"
        "    Properties:\n"
        "      DistributionConfig:\n"
        "        Origins:\n"
        "        - Id: a\n"
        "          CustomOriginConfig:\n"
        "            OriginSSLProtocols:\n"
        "              - TLSv1.1\n"
        "              - 'TLSv1.2' # quoted\n"
        "        - {Id: b, CustomOriginConfig: {OriginSSLProtocols: [SSLv3,\n"
        "            \"TLSv1\"]}}\n"
        "  C:\n"
        "    Type: AWS::ElasticLoadBalancingV2::Listener\n"
        "    Properties:\n"
        "      Protocol: HTTPS\n"
        "      SslPolicy: >-\n"
        "        ELBSecurityPolicy-2016-08\n"
        "  D:\n"
        "    Type: AWS::ACMPCA::CertificateAuthority\n"
        "    Properties:\n"
        "      KeyAlgorithm: RSA_2048 # multi-line plain scalars are not literals\n"
        "        continued\n"
        "      SigningAlgorithm: SHA384WITHRSA\n"
    )
    assert _lines(src, "t.yaml") == [
        (6, "RSA", "3072"), (12, "TLS", "1.0"), (16, "TLS", "1.1"), (17, "TLS", "1.2"), (18, "SSL", "3"),
        (19, "TLS", "1.0"), (31, "SHA-2", "384")]


def test_yaml_multi_document_and_tabs():
    src = ("---\nkind: Namespace\n---\n" + _cfn("  K:\n    Type: AWS::KMS::Key\n    Properties:\n"
                                               "      KeySpec: RSA_4096\n      KeyUsage: SIGN_VERIFY\n") + "...\n")
    assert _lines(src, "t.yml") == [(9, "RSA", "4096")]


def test_template_extension_sniffs_json_or_yaml():
    yaml_src = _cfn("  K:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: RSA_4096\n")
    json_src = json.dumps({"Resources": {"K": {"Type": "AWS::KMS::Key", "Properties": {"KeySpec": "RSA_3072"}}}})
    assert _lines(yaml_src, "stack.template") == [(6, "RSA", "4096")]
    assert _lines("\n  " + json_src, "stack.template") == [(2, "RSA", "3072")]


def test_hcl_reader_forms():
    src = (
        'resource "aws_lb_listener" "a" {\n'
        '  ssl_policy = "ELBSecurityPolicy-FS-1-1-2019-08" # trailing comment\n'
        '}\n'
        'resource "aws_lb_listener" "b" { ssl_policy = "ELBSecurity\\u0050olicy-TLS13-1-0-2021-06" }\n'
        'resource "aws_cloudfront_distribution" "c" {\n'
        '  dynamic "origin" {\n'
        '    for_each = var.origins\n'
        '    content {\n'
        '      custom_origin_config { origin_ssl_protocols = ["TLSv1.2", origin.value.proto] }\n'
        '    }\n'
        '  }\n'
        '  viewer_certificate { minimum_protocol_version = "$${x}" }\n'
        '}\n'
        'resource "azurerm_key_vault_key" "d" {\n  key_type = "RSA-HSM"\n  key_size = var.size\n}\n'
        'locals {\n  x = { a = "${var.y}", b = [1, 2] }\n}\n'
    )
    assert _lines(src, "main.tf") == [
        (2, "TLS", "1.1"), (4, "TLS", "1.0"), (9, "TLS", "1.2"), (15, "RSA", "")]


def test_cfn_json_and_arm_in_one_file_shape():
    src = _arm([
        {"type": "Microsoft.Network/applicationGateways",
         "properties": {"sslPolicy": {"policyType": "Predefined", "policyName": "AppGwSslPolicy20150501"}}},
        {"type": "Microsoft.Sql/servers", "properties": {"minimalTlsVersion": "None"}},
        {"type": "Microsoft.DocumentDB/databaseAccounts", "properties": {"minimalTlsVersion": "Tls12"}},
        {"type": "Microsoft.KeyVault/managedHSMs/keys", "properties": {"kty": "RSA", "keySize": "[parameters('n')]"}},
    ])
    found = det.detect_source(src, "azuredeploy.json")
    assert sorted((d["rule_id"], d["family"], d["parameter"]) for d in found) == [
        ("ZCB-IAC-0013", "RSA", ""), ("ZCB-IAC-0015", "TLS", "1.0"), ("ZCB-IAC-0016", "TLS", "1.2"),
        ("ZCB-IAC-0017", "TLS", "1.0")]


def test_arm_nested_deployments_symbolic_names_and_type_case():
    src = json.dumps({"languageVersion": "2.0", "resources": {
        "redis": {"type": "Microsoft.Cache/Redis", "properties": {"minimumTlsVersion": "1.1"}},
        "outer": {"type": "Microsoft.Resources/deployments", "properties": {"mode": "Incremental", "template": {
            "resources": [
                {"type": "Microsoft.EventHub/namespaces", "properties": {"minimumTlsVersion": "1.0"}},
                {"type": "Microsoft.Resources/deployments", "properties": {"template": {
                    "resources": [{"type": "Microsoft.KeyVault/vaults", "resources": [
                        {"type": "keys", "properties": {"kty": "EC", "curveName": "P-384"}}]}]}}},
            ]}}},
    }}, indent=1)
    lines = src.split("\n")
    found = det.detect_source(src, "azuredeploy.json")
    got = sorted((d["family"], d["parameter"], d["evidence"], lines[d["line"] - 1].strip()) for d in found)
    assert got == [
        ("ECDSA", "P-384", "Microsoft.KeyVault/vaults/keys.properties.kty", '"kty": "EC",'),
        ("TLS", "1.0", "Microsoft.EventHub/namespaces.properties.minimumTlsVersion", '"minimumTlsVersion": "1.0"'),
        ("TLS", "1.1", "Microsoft.Cache/redis.properties.minimumTlsVersion", '"minimumTlsVersion": "1.1"'),
    ]


def test_arm_nested_deployment_depth_is_bounded():
    template: dict = {"resources": [{"type": "Microsoft.Storage/storageAccounts",
                                     "properties": {"minimumTlsVersion": "TLS1_0"}}]}
    for _ in range(20):
        template = {"resources": [{"type": "Microsoft.Resources/deployments", "properties": {"template": template}}]}
    assert det.detect_source(json.dumps(template), "azuredeploy.json") == []


def test_tls_private_key_is_private_key_material():
    found = det.detect_source('resource "tls_private_key" "k" {\n  algorithm = "ECDSA"\n  ecdsa_curve = "P521"\n}\n',
                              "main.tf")
    assert [(d["asset_type"], d.get("material_type"), d["family"], d["parameter"], d["line"]) for d in found] == [
        ("related-crypto-material", "private-key", "ECDSA", "P-521", 2)]


def test_defaults_line_is_innermost_existing_block():
    src = ('resource "aws_cloudfront_distribution" "d" {\n  enabled = true\n'
           '  viewer_certificate {\n    cloudfront_default_certificate = true\n  }\n}\n'
           'resource "aws_kms_key" "k" {\n  description = "x"\n}\n')
    found = det.detect_source(src, "main.tf")
    assert sorted((d["line"], d["family"], d["parameter"], d["evidence"]) for d in found) == [
        (3, "TLS", "1.0", "aws_cloudfront_distribution.viewer_certificate.minimum_protocol_version"),
        (7, "AES", "256", "aws_kms_key.key_spec")]


def test_output_carries_no_source_text(tmp_path):
    _write(tmp_path, "main.tf",
           'resource "aws_kms_key" "TOPSECRET" {\n  description = "TOPSECRET"\n  key_spec = "TOPSECRET"\n}\n'
           'resource "aws_lb_listener" "l" { ssl_policy = "ELBSecurityPolicy-2016-08" }\n')
    found = det.scan(str(tmp_path), _never)
    assert {(d["family"], d["parameter"]) for d in found} == {("TLS", "1.0")}
    assert "TOPSECRET" not in json.dumps(found)
    assert all(set(d) == {"asset_type", "primitive", "family", "parameter", "mode", "oid", "file_path", "line",
                          "rule_id", "evidence", "detector"} for d in found)


def test_malformed_input_never_raises():
    sources = [p.read_text() for p in sorted(IAC_APP.rglob("*")) if p.is_file()]
    sources += ['resource "aws_kms_key" {', 'resource', '"${', '"${"${"${', '<<EOT\n', '/* open', 'a = = =',
                ') ( } { ] [', '\x00\ufffd', '- - - - x', 'Resources:\n  - Type: AWS::KMS::Key', '{"Resources": [',
                'Resources:\n  K:\n    Type: AWS::KMS::Key\n    Properties: [\n', "'unterminated", 'k: "a\\',
                'Resources: {K: {Type: AWS::KMS::Key, Properties: {KeySpec: RSA_2048', '{"a": 1,,, }']
    for src in sources:
        for cut in range(0, len(src) + 1, 5):
            for kind in ("tf", "tfjson", "json", "yaml", "template"):
                det.detect_source(src[:cut], "x", kind)


def test_deep_nesting_is_bounded():
    for src, kind in (("[" * 50_000, "json"), ("{a=" * 20_000, "tf"), ('"${' * 20_000, "tf"),
                      ("- " * 50_000 + "x", "yaml"), ("[" * 50_000, "yaml"),
                      ("".join(f"{' ' * i}k{i}:\n" for i in range(2_000)), "yaml")):
        det.detect_source(src, "x", kind)
    assert iac_tree.yaml_roots("[" * 50_000)


def test_cfn_cloudfront_default_line_is_innermost_existing_block():
    src = _cfn("  D:\n    Type: AWS::CloudFront::Distribution\n    Properties:\n"
               "      DistributionConfig:\n        Enabled: true\n"
               "        ViewerCertificate:\n          CloudFrontDefaultCertificate: true\n")
    # A YAML mapping's line is its first entry's.
    assert _lines(src, "t.yaml") == [(9, "TLS", "1.0")]


def _timed(fn) -> float:
    start = time.monotonic()
    fn()
    return time.monotonic() - start


@pytest.mark.parametrize("src,kind", [
    # Every quoted flow scalar used to copy the rest of the text (> 60 s at 250k).
    ("Resources:\n  X:\n    Type: AWS::CloudFront::Distribution\n    k: [" + '"a",' * 250_000 + '"a"]\n', "yaml"),
    ("Resources:\n  X:\n    Type: AWS::CloudFront::Distribution\n    k: {" + "'a': 'b'," * 100_000 + "}\n", "yaml"),
    ('{"Resources": {"X": {"Type": "AWS::CloudFront::Distribution", "k": [' + '"a",' * 250_000 + '"a"]}}}', "json"),
    ('resource "aws_cloudfront_distribution" "x" {\n k = [' + '"a",' * 250_000 + '"a"]\n}\n', "tf"),
], ids=["yaml-flow-seq", "yaml-flow-map", "json-array", "hcl-list"])
def test_large_flow_collections_are_linear(src, kind):
    assert _timed(lambda: det.detect_source(src, "x", kind)) < 5


def test_scan_survives_garbage_files(tmp_path):
    garbage = b"\xff\xfe\x00AWS::CloudFront::Distribution aws_cloudfront_distribution "
    for name, tail in (("a.tf", b'resource "aws_cloudfront_distribution" "x" {' + b'"${' * 3000),
                       ("b.json", b'{"Resources": {"X": {"Type": "AWS::CloudFront::Distribution", ' + b'[{' * 3000),
                       ("c.yaml", b"Resources:\n  X:\n    Type: AWS::CloudFront::Distribution\n    k: ['" + b"[{" * 3000),
                       ("d.template", b"\t- - {[\"'" * 3000)):
        (tmp_path / name).write_bytes(garbage + tail)
    stats: dict = {}
    det.scan(str(tmp_path), _never, stats)
    assert stats["files_parsed"] == 4


def test_unknown_kind_is_an_error():
    with pytest.raises(ValueError):
        det.detect_source("", "x.py")


# ---- tree walk ----------------------------------------------------------------

def test_fixture_iac_app_full_set():
    stats: dict = {}
    found = det.scan(str(IAC_APP), _never, stats)
    assert all(d["detector"] == "zagware:iac" for d in found)
    assert [(d["file_path"], d["line"], d["rule_id"], d["asset_type"], d["primitive"], d["family"],
             d["parameter"], d["mode"], d["evidence"]) for d in found] == [
        ("arm/azuredeploy.json", 14, "ZCB-IAC-0013", "algorithm", "pke", "RSA", "4096", "",
         "Microsoft.KeyVault/vaults/keys.properties.kty"),
        ("arm/azuredeploy.json", 26, "ZCB-IAC-0014", "protocol", "other", "TLS", "1.1", "",
         "Microsoft.Cache/redis.properties.minimumTlsVersion"),
        ("cloudformation/stack.json", 7, "ZCB-IAC-0001", "algorithm", "signature", "ML-DSA", "65", "",
         "AWS::KMS::Key.KeySpec"),
        ("cloudformation/stack.json", 24, "ZCB-IAC-0010", "protocol", "other", "TLS", "1.2", "",
         "AWS::ApiGateway::DomainName.SecurityPolicy"),
        ("cloudformation/stack.yaml", 10, "ZCB-IAC-0001", "algorithm", "signature", "ECDSA", "P-384", "",
         "AWS::KMS::Key.KeySpec"),
        ("cloudformation/stack.yaml", 21, "ZCB-IAC-0005", "protocol", "other", "TLS", "1.3", "",
         "AWS::ElasticLoadBalancingV2::Listener.SslPolicy"),
        ("cloudformation/stack.yaml", 30, "ZCB-IAC-0006", "protocol", "other", "TLS", "1.1", "",
         "AWS::ElasticLoadBalancing::LoadBalancer.Policies.Attributes"),
        ("cloudformation/stack.yaml", 38, "ZCB-IAC-0008", "protocol", "other", "TLS", "1.1", "",
         "AWS::CloudFront::Distribution.DistributionConfig.ViewerCertificate.MinimumProtocolVersion"),
        ("terraform/aws.tf", 6, "ZCB-IAC-0001", "algorithm", "pke", "RSA", "2048", "",
         "aws_kms_key.customer_master_key_spec"),
        ("terraform/aws.tf", 10, "ZCB-IAC-0001", "algorithm", "ae", "AES", "256", "gcm", "aws_kms_key.key_spec"),
        ("terraform/aws.tf", 22, "ZCB-IAC-0005", "protocol", "other", "TLS", "1.0", "", "aws_lb_listener.ssl_policy"),
        ("terraform/aws.tf", 28, "ZCB-IAC-0005", "algorithm", "kem", "Hybrid-KEM", "SecP256r1MLKEM768", "",
         "aws_lb_listener.ssl_policy"),
        ("terraform/aws.tf", 28, "ZCB-IAC-0005", "algorithm", "kem", "Hybrid-KEM", "SecP384r1MLKEM1024", "",
         "aws_lb_listener.ssl_policy"),
        ("terraform/aws.tf", 28, "ZCB-IAC-0005", "algorithm", "kem", "Hybrid-KEM", "X25519MLKEM768", "",
         "aws_lb_listener.ssl_policy"),
        ("terraform/aws.tf", 28, "ZCB-IAC-0005", "protocol", "other", "TLS", "1.2", "", "aws_lb_listener.ssl_policy"),
        ("terraform/aws.tf", 40, "ZCB-IAC-0009", "protocol", "other", "TLS", "1.0", "",
         "aws_cloudfront_distribution.origin.custom_origin_config.origin_ssl_protocols"),
        ("terraform/aws.tf", 40, "ZCB-IAC-0009", "protocol", "other", "TLS", "1.2", "",
         "aws_cloudfront_distribution.origin.custom_origin_config.origin_ssl_protocols"),
        ("terraform/aws.tf", 46, "ZCB-IAC-0008", "protocol", "other", "TLS", "1.2", "",
         "aws_cloudfront_distribution.viewer_certificate.minimum_protocol_version"),
        ("terraform/aws.tf", 52, "ZCB-IAC-0002", "algorithm", "signature", "ECDSA", "P-256", "",
         "aws_acm_certificate.key_algorithm"),
        ("terraform/azure_gcp.tf", 4, "ZCB-IAC-0012", "algorithm", "signature", "ECDSA", "P-384", "",
         "azurerm_key_vault_key.key_type"),
        ("terraform/azure_gcp.tf", 11, "ZCB-IAC-0014", "protocol", "other", "TLS", "1.0", "",
         "azurerm_storage_account.min_tls_version"),
        ("terraform/azure_gcp.tf", 17, "ZCB-IAC-0014", "protocol", "other", "TLS", "1.2", "",
         "azurerm_linux_web_app.site_config.minimum_tls_version"),
        ("terraform/azure_gcp.tf", 26, "ZCB-IAC-0018", "algorithm", "signature", "ECDSA", "P-256", "",
         "google_kms_crypto_key.version_template.algorithm"),
        ("terraform/azure_gcp.tf", 26, "ZCB-IAC-0018", "algorithm", "hash", "SHA-2", "256", "",
         "google_kms_crypto_key.version_template.algorithm"),
        ("terraform/azure_gcp.tf", 34, "ZCB-IAC-0018", "algorithm", "signature", "ML-DSA", "65", "",
         "google_kms_crypto_key.version_template.algorithm"),
        ("terraform/azure_gcp.tf", 38, "ZCB-IAC-0019", "protocol", "other", "TLS", "1.0", "",
         "google_compute_ssl_policy.min_tls_version"),
        ("terraform/legacy.tf.json", 6, "ZCB-IAC-0010", "protocol", "other", "TLS", "1.0", "",
         "aws_api_gateway_domain_name.security_policy"),
    ]
    # README.md is not an IaC file; package.json is pre-filtered; k8s/deployment.yaml is parsed.
    assert stats == {"files_seen": 8, "files_parsed": 7, "files_skipped": 0, "files_prefiltered": 1}


def test_file_selection_and_prefilter(tmp_path):
    kms = 'resource "aws_kms_key" "k" {}\n'
    cfn = _cfn("  K:\n    Type: AWS::KMS::Key\n")
    _write(tmp_path, "a/main.tf", kms)
    _write(tmp_path, "a/main.tf.json", json.dumps({"resource": {"aws_kms_key": {"k": {}}}}))
    _write(tmp_path, "a/stack.yml", cfn)
    _write(tmp_path, "a/stack.template", cfn)
    _write(tmp_path, "a/kms.tfvars", kms)
    _write(tmp_path, "a/stack.txt", cfn)
    _write(tmp_path, "a/other.tf", 'resource "aws_s3_bucket" "b" {}\n')
    _write(tmp_path, "a/values.yaml", "replicas: 3\n")
    _write(tmp_path, "a/.tf", kms)
    stats: dict = {}
    found = det.scan(str(tmp_path), _never, stats)
    assert sorted({d["file_path"] for d in found}) == ["a/main.tf", "a/main.tf.json", "a/stack.template", "a/stack.yml"]
    assert stats == {"files_seen": 6, "files_parsed": 4, "files_skipped": 0, "files_prefiltered": 2}


def test_excluded_paths_and_git_are_pruned(tmp_path):
    kms = 'resource "aws_kms_key" "k" {}\n'
    for rel in ("infra/main.tf", "infra/skip.tf", "vendor/mod/main.tf", ".git/x/main.tf"):
        _write(tmp_path, rel, kms)
    asked: list[str] = []

    def is_excluded(rel: str) -> bool:
        asked.append(rel)
        return rel == "vendor" or rel == "infra/skip.tf"

    found = det.scan(str(tmp_path), is_excluded)
    assert [d["file_path"] for d in found] == ["infra/main.tf"]
    assert not any(a.startswith((".git", "vendor/")) for a in asked)


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks unsupported")
def test_symlinks_escaping_root_are_not_read(tmp_path, monkeypatch):
    outside = tmp_path / "outside"
    _write(outside, "secret.tf", 'resource "aws_kms_key" "k" { key_spec = "RSA_4096" }\n')
    repo = tmp_path / "repo"
    _write(repo, "ok.tf", 'resource "aws_kms_key" "k" { key_spec = "RSA_2048" }\n')
    os.symlink(outside / "secret.tf", repo / "link.tf")
    os.symlink(outside, repo / "linkdir")
    read: list[str] = []
    import zagware_cbom.common as common
    real_read = common.read_regular
    monkeypatch.setattr(common, "read_regular", lambda p: read.append(p) or real_read(p))
    found = det.scan(str(repo), _never)
    assert [(d["file_path"], d["parameter"]) for d in found] == [("ok.tf", "2048")]
    assert read == [str(repo / "ok.tf")]


def test_oversized_files_are_skipped(tmp_path):
    _write(tmp_path, "big.tf", 'resource "aws_kms_key" "k" {}\n' + "#" * det.MAX_FILE_BYTES)
    stats: dict = {}
    assert det.scan(str(tmp_path), _never, stats) == []
    assert stats["files_skipped"] == 1


def test_output_is_deterministic_and_sorted(tmp_path):
    src = ('resource "aws_lb_listener" "l" { ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09" }\n'
           'resource "aws_kms_key" "k" {}\n')
    for name in ("b.tf", "a.tf", "c/z.tf"):
        _write(tmp_path, name, src)
    first = det.scan(str(tmp_path), _never)
    assert first == det.scan(str(tmp_path), _never)
    keys = [(d["file_path"], d["line"], d["rule_id"]) for d in first]
    assert keys == sorted(keys)
    assert [d["file_path"] for d in first[::5]] == ["a.tf", "b.tf", "c/z.tf"]


def test_rules_version_tracks_rules_file():
    import hashlib
    assert det.RULES_VERSION == hashlib.sha256(RULES_FILE.read_bytes()).hexdigest()[:12]
