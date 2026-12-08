# Spec: CBOM engine for zagware-scanner

| | |
|---|---|
| Status | Phase 0 done (`docs/specs/cbom-spike.md`, verdict GO); Phase 1 in progress |
| Target | `zagware/zagware-scanner` @ `34614a3` (v3.5.0) |
| First release | v3.6.0 (Phase 1, opt-in beta) |
| Owner | Davy |
| Implementer | Claude Code / omp, one phase per branch/PR |

---

## 1. Why

Post-quantum migration deadlines (NIST's deprecation of quantum-vulnerable public-key
algorithms, CNSA 2.0, EU/UK guidance) all start with the same control: *an inventory of
the cryptography you use*. The CycloneDX Cryptography Bill of Materials (CBOM, CycloneDX
≥1.6) is the de facto format for that inventory.

The open-source tooling is immature: IBM/PQCA CBOMkit is research-grade with narrow
language coverage; cdxgen and Trivy are adding CBOM support but as side features. Nothing
does what zagware-scanner already does for IaC/SCA/secrets: **diff base vs PR, comment only on
what's new, suppress with an audit trail, and fail the build on policy.** That is the gap.

### Goals

1. A fourth engine, **CBOM**, that inventories crypto assets in the scanned tree and emits a
   valid CycloneDX 1.6 CBOM per branch.
2. Classify every algorithm by **classical status** (broken / deprecated / acceptable) and
   **quantum status** (vulnerable / weakened / resistant).
3. Report **net-new risky crypto introduced by a PR** in the existing comment, with the existing
   suppression, artifact, platform-upload and local-scan contracts.
4. Phase 1 uses existing open-source tools only. Later phases add language coverage, ending with
   a Zagware-owned detector where upstream coverage is weak.

### Non-goals

- Runtime/network discovery (TLS endpoint scanning, passive traffic). That is the enterprise
  CPM market and a different product.
- Key/certificate lifecycle management.
- Remediation PRs. That can come later and isn't in this spec.
- Replacing betterleaks. Private keys found by the CBOM engine are reported as crypto *material*,
  never as secret values (see §6).

---

## 2. How the current codebase shapes this

These constraints come from reading the repo. Every phase must respect them.

| Existing contract | Where | What the CBOM engine must do |
|---|---|---|
| Single-file, **stdlib-only** Python orchestrator | `src/scanner.py`, Dockerfile `COPY src/scanner.py` | No new pip dependencies in the image. Phase 2 introduces a package only via an explicit decision (§8, D3). |
| Engines are external binaries, **pinned and verified** | Dockerfile stages; `publish.yml` SUP-10/SUP-15 | Every new tool is pinned by commit or checksum. Go tools are **built from source at a content-addressed commit**, KICS-style. |
| `ScanFailure` ≠ zero findings (QUAL-01) | `run_secrets_scan`, `main()` | `run_cbom_scan()` returns `None` (disabled) / `[]` (clean) / list, and raises `ScanFailure` on crash, timeout or unreadable output. |
| Base vs head diff by `similarity_id` | `new_*_findings()` | `new_cbom_findings(base, head, suppressed)` with the same shape. |
| Stable fingerprints across differing tmp dirs | secrets runs with `cwd=path`, target `.` | Run tools with `cwd=path`, normalise every path to repo-relative before hashing. |
| Suppression by id prefix ≥6 hex | `resolve_suppression_id()` | Add a `novel_cbom` argument. A CBOM id must be suppressible by PR comment and in `.zagware/suppressions.yaml`. |
| Three render outcomes (QUAL-08) | `render_sca_section`, `render_secrets_section` | Disabled → `""`; scanned-clean → ✅ line; findings → table. |
| Compact JSON artifacts (SEC-11) | `_write_artifacts()` | Add `cbom-base.cdx.json`, `cbom-head.cdx.json`, `cbom-new.json`. |
| Non-fatal platform upload | `upload_secrets_to_platform()` | `upload_cbom_to_platform()` → `POST /api/v1/cbom/upload`, same base/head pairing. |
| Local mode, per-engine isolation | `run_local()` `engines{}` | `engines["cbom"]`, `counts["cbom"]`, `findings["cbom"]`, `cbom.json` in `ZAGWARE_LOCAL_OUTPUT`. |
| Boolean env parsing via `_env_bool` (QUAL-19) | top of `scanner.py` | All new flags use `_env_bool` / `_env_int`. |
| Non-root, untrusted input | Dockerfile SUP-06 | New binaries run as uid 1000 over attacker-authored trees, with timeouts. |
| Every pin is watched | `tool-currency.yml` (the osv-scanner/govulncheck lesson) | New tools are added to the currency workflow **in the same PR** that adds them. |
| Licence/NOTICE parity | `NOTICE`, `tests/test_license_and_notices.py`, OCI labels | NOTICE entry + label update + test update. |
| Docs parity | `tests/test_doc_parity.py`, README tables, `examples/*.yml` | README artifact table (now 14 files), config table, comment example and examples' artifact lists all updated together. |

---

## 3. Phase 0: spike (time-boxed, about 1 day, no production code)

Several facts below are from upstream docs and need confirming against the real binaries
before building on them. Output: a short `docs/specs/cbom-spike.md` with answers and
measurements.

**Outcome (2026-12-01):** done. See `docs/specs/cbom-spike.md`. Verdict **GO**. Its §7
changes are folded into §4–§8 below: Phase 1 scope narrowed, pin and invocation contract fixed,
and new decisions D7–D9.

1. **CBOMkit-theia** (`github.com/PQCA/cbomkit-theia`, Apache-2.0, Go):
   - Confirm the exact CLI for scanning a directory (expected `cbomkit-theia dir <path>`), the
     output destination (stdout vs file) and the CycloneDX spec version emitted.
   - List its plugins (expected: certificates, keys, java.security, openssl.cnf, secrets,
     problematic-CA) and how to select or disable them. **The secrets/gitleaks plugin must be
     disabled.** It duplicates betterleaks and risks secret material in output.
   - Check exactly what it emits for private keys and certificates. Does any field carry key
     bytes, PEM or a raw fingerprint of private material? (This decides the §6 redaction list.)
   - `CGO_ENABLED=0 go build -trimpath` at a pinned commit: does it build static? What Go
     version does its `go.mod` require? What's the binary size?
   - Is there a tagged release whose tag→commit can be verified like SUP-15?
   - Run it over 3 fixture repos (below) and record runtime and peak RSS.
2. **cdxgen CBOM** (`@cdxgen/cdxgen`, Apache-2.0, Node):
   - Does `cbom` / `--include-crypto` for **JS/TS source** and **Java keystores** run with Node
     only, or does it need the atom stack (JDK)? Is the standalone `cbom` release binary usable
     on Wolfi as uid 1000 with no network?
   - Record the output shape for crypto components (`cryptoProperties`, `evidence.occurrences`).
   - This only decides whether cdxgen goes into the **reachability** image in Phase 3. The core
     image never gets Node.
3. **sonar-cryptography / CBOMkit-hyperion**: confirm it needs a SonarQube runtime and therefore
   isn't embeddable. Note its detection-rule coverage (Java JCA/BouncyCastle, Python pyca, Go)
   as a **reference corpus** for Phase 2–3 rules (Apache-2.0, so rule *knowledge* can be ported
   with attribution).
4. **Trivy**: check what CBOM support exists in the current release. This is competitive
   intelligence only. We aren't adding Trivy.
5. **Fixtures**: commit three small fixture trees under `tests/fixtures/cbom/`:
   - `certs-and-config/`: RSA-2048 and P-256 certs, an Ed25519 public key, a dummy
     **test-only** RSA private key (clearly labelled, already allowlisted for betterleaks), an
     `openssl.cnf` with `MinProtocol = TLSv1`, and a `java.security` with `jdk.tls.disabledAlgorithms`.
   - `python-app/`: hashlib md5/sha1/sha256, `cryptography` RSA/ECDSA/Ed25519/AES-GCM/Fernet,
     pycryptodome DES3, an `ssl.SSLContext` with `PROTOCOL_TLSv1`.
   - `go-app/`: `crypto/rsa`, `crypto/ecdsa`, `crypto/md5`, `crypto/tls` with `MinVersion: tls.VersionTLS10`,
     `crypto/mlkem` (Go ≥1.24) as a quantum-resistant positive.

**Go/no-go for Phase 1:** theia builds static from a verifiable commit, emits no private key
material once configured, and finishes the `certs-and-config` fixture in under 10 s.

---

## 4. Finding model (shared by every phase)

Every detector, whether upstream tool or our own, is normalised into one dict shape before
diffing. The CycloneDX CBOM is the inventory artifact. Findings are what the PR comment and gate
act on.

```python
{
  "similarity_id":   "<sha256 hex>",          # see fingerprint below
  "asset_type":      "algorithm|certificate|protocol|related-crypto-material",
  "asset_name":      "RSA-2048",               # normalised display name
  "primitive":       "pke|signature|kem|key-agree|hash|mac|block-cipher|stream-cipher|ae|kdf|drbg|other",
  "algorithm_family":"RSA",                    # normalised family, the classification key
  "parameter":       "2048",                   # key size / curve / mode, "" if unknown
  "oid":             "1.2.840.113549.1.1.1",   # if known, else ""
  "file_path":       "src/auth/sign.py",       # repo-relative, POSIX separators
  "line":            42,                       # display only, NOT part of fingerprint
  "detector":        "theia:certificates|zagware:python|cdxgen|…",
  "rule_id":         "ZCB-PY-0007",            # stable rule id (ours) or detector-prefixed id
  "classical_status":"broken|deprecated|acceptable|unknown",
  "quantum_status":  "vulnerable|weakened|resistant|unknown",
  "severity":        "HIGH|MEDIUM|LOW|INFO",   # derived from policy, §5
  "evidence":        "hashlib.md5",            # short API/symbol string, NEVER key material
  "cert": {                                    # only for asset_type=certificate
    "subject_cn": "...", "not_after": "2027-03-01", "sig_alg": "sha256WithRSAEncryption"
  }
}
```

**Fingerprint:** `sha256("cbom:" + asset_type + ":" + algorithm_family + ":" + parameter + ":" + file_path)`.

- No line number, so line shifts don't churn (consistent with the README's fingerprinting
  promises).
- One finding per (asset, file). Repeated `hashlib.md5` calls in one file collapse to one
  finding, and `line` reports the first occurrence. This is intentional: the suppression unit is
  "MD5 in this file".
- For certificates, theia emits no cert fingerprint and no serial (spike §1.5). Instead, add
  the SHA-256 of the certificate's subject public key (SPKI DER, decoded from the tool's
  `relatedCryptoMaterialProperties.value` and then discarded) and its `notValidAfter` to the
  key. Two different certs in one file stay distinct, and a re-issued cert on the same key is a
  new finding.

**CycloneDX output:** per branch, merge all detector outputs into one CycloneDX **1.6** document
(D7; upstream tools emit 1.7, but we rebuild the document and need nothing from 1.7).
`components[]` has `type: "cryptographic-asset"` with `cryptoProperties`, and
`evidence.occurrences[]` lists every location (including the collapsed duplicates). `bom-ref`
is derived deterministically from the fingerprint inputs *minus* `file_path`, so the same
algorithm across files is one component with many occurrences. Upstream `bom-ref`s are random
UUIDs per run and are never reused. Add a `metadata.tools` entry for every detector, with pinned versions.

---

## 5. Classification and policy

Classification is a static table in `scanner.py` (`_CBOM_ALGO_CLASS`), keyed by normalised
algorithm family plus parameter predicate. Initial table:

| Family / condition | classical | quantum |
|---|---|---|
| RSA (any size), DSA, DH/FFDH, ECDH, ECDSA, EdDSA (Ed25519/Ed448), X25519/X448, secp256k1, ElGamal | acceptable (but RSA/DSA/DH <2048 → **broken**) | **vulnerable** |
| ML-KEM, ML-DSA, SLH-DSA, LMS, XMSS, FN-DSA (Falcon) | acceptable | resistant |
| Hybrid KEMs (e.g. X25519MLKEM768) | acceptable | resistant |
| AES-256, ChaCha20-Poly1305, SHA-384/512, SHA3-384/512, HMAC-SHA-256+ | acceptable | resistant |
| AES-128/192, SHA-256, SHA3-256 | acceptable | weakened (CNSA 2.0 wants 256-bit) |
| MD5, SHA-1, DES, 3DES/TDEA, RC4, RC2, Blowfish, ECB mode (any cipher) | **broken** / deprecated | n/a |
| TLS ≤1.1, SSLv2/v3 | **broken** | n/a |
| Unrecognised | unknown | unknown |

Note: hash/MAC misuse is context-dependent (MD5 as a cache key isn't a vulnerability). Phase 1
reports it and lets suppressions handle the false positives. Phase 3 may add a "non-security
context" heuristic.

**Severity mapping** (default policy `ZAGWARE_CBOM_POLICY=default`):

| Condition | Severity |
|---|---|
| classical **broken** | HIGH |
| classical **deprecated** | MEDIUM |
| quantum **vulnerable** | LOW |
| quantum **weakened** | INFO |
| resistant / acceptable | not a finding (inventory only) |
| unknown | INFO |

Policy profiles (Phase 1 ships `default` only; the others go in Phase 4):

- `pqc-strict`: quantum vulnerable → MEDIUM, weakened → LOW.
- `cnsa2`: quantum vulnerable → HIGH, AES-128/SHA-256 → MEDIUM.

`ZAGWARE_MIN_SEVERITY` applies to CBOM findings exactly as it does to IaC.

**Gate:** CBOM findings do **not** count toward `ZAGWARE_FAIL_ON_NEW` in the beta. Add
`ZAGWARE_CBOM_FAIL_ON` (`none` default | `broken` | `vulnerable`), so teams opt in to blocking on
net-new broken crypto (or any net-new quantum-vulnerable crypto). Revisit the default when CBOM
leaves beta (§9).

---

## 6. Security requirements (non-negotiable)

1. **No key material leaves the engine.** The normaliser reads an explicit allow-list of fields
   from each detector's output and drops everything else, the same discipline as
   `run_secrets_scan()`. CycloneDX `relatedCryptoMaterialProperties.value` (theia puts the base64
   SPKI of every public key there) and any PEM/base64 blob must never reach findings, artifacts,
   comment, telemetry or platform upload. The CycloneDX artifact is **rebuilt** from normalised
   findings, never passed through from the tool. A test seeds a fixture private key and asserts
   its **private-only** bytes appear in no output file (grep the whole `ZAGWARE_OUTPUT_DIR` and
   stdout). Do not grep the whole PEM body: its modulus legitimately equals the public key's
   (spike §1.5).
2. **Tool stdout/stderr is never interpolated into logs** on the failure path (SEC-08 pattern).
   The exit code plus "see report" is enough. Theia's stderr goes to a file in `tmp_dir` that is
   never logged; upstream warns it may print file contents there.
3. **Timeouts:** `ZAGWARE_CBOM_TIMEOUT` (default 300 s, `_env_int`) bounds each detector run per
   branch: theia, `zagware-cryptoscan-go`, and each in-process detector. A timeout raises
   `ScanFailure`. In-process detectors also get `ZAGWARE_CBOM_FILE_TIMEOUT` (default 10 s) per
   file (3.9.1): a file over it is skipped and reported as not inspected, never fatal, and every
   lexer is linear in its input so ordinary files never come close.
4. **Path safety:** every `file_path` is passed through the same sanitisation the secrets
   renderer uses (`_cell`) before it goes in the comment. Symlinks pointing outside the scan
   root are ignored (mirror `test_suppressions_symlink_safety`). Theia **follows file symlinks**
   (spike §1.6), so a pre-walk finds escaping symlinks: in CI clones they are deleted before theia
   runs, and in every mode their occurrences are dropped after the run. They are not passed as
   ignore patterns. v1.1.2 cannot anchor a root-level pattern (`/x.pem` matches nothing), and a
   bare `x.pem` would also hide every same-named file deeper in the tree, which is an evasion vector.
5. **Exclusions:** honour `ZAGWARE_EXCLUDE_PATHS` via the existing `_scan_exclude_paths()`,
   mapped to theia's directory form (`tests/fixtures/`; the bare `tests/fixtures` excludes
   nothing). Default excludes stay as they are, and test fixtures are commonly where demo keys
   live, so document this. Vendored CA bundles (`node_modules/`, `vendor/`, `.venv/`) dominate
   the inventory. The README recommends excluding them.
6. **No repo-controlled scope.** Theia unconditionally honours a `.cbomkitignore` in the scan
   root, so a PR adding `**` there would hide all of its crypto. In CI mode the clones are ours,
   and the file is deleted before theia runs. In local mode it is left in place, a warning is
   logged, and `engines["cbom"]` records it (D9).
7. **Telemetry:** only bucketed counts (`_bucket_count`) and a boolean `cbom_scanned`. Never
   algorithm names per file, never paths.

---

## 7. Phased delivery

Each phase is one PR, one minor version, with CHANGELOG entry, README updates and tests. Each
phase's acceptance criteria are its definition of done.

### Phase 1 (v3.6.0): certificate and TLS-config inventory with CBOMkit-theia

**Scope:** X.509 certificates (and their public keys) and `openssl.cnf`, from the repo tree.
No source-code analysis. No standalone key files and no `java.security` (both moved to
Phase 2): theia inventories keys only through its gitleaks-based `secrets` plugin, which
duplicates betterleaks and is ~95 % of its runtime, and its `javasecurity` plugin does nothing
without an input BOM (spike §1.4). The tool is built from source exactly like KICS, which is
the best supply-chain fit.

Work items:

1. **Dockerfile:** new `theiabuild` stage `FROM golang:${GO_VERSION}@${GO_DIGEST}` with
   `ARG THEIA_VERSION=v1.1.2` and `ARG THEIA_COMMIT=dcd95ac86d1cbe6e867ff3ee059b9ef77bac6a59`
   (D8), fetched from `https://github.com/cbomkit/cbomkit-theia.git` (the canonical repo; `PQCA/`
   redirects) with `git fetch --depth=1 origin ${THEIA_COMMIT}`. Then apply the KICS-style module
   overrides from spike §1.2 (`go get` + `go mod tidy`) and run
   `CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/cbomkit/cbomkit-theia/scanner.Version=${THEIA_VERSION}"`
   → `/out/cbomkit-theia`. Copy into `base-min` at `/usr/local/bin/cbomkit-theia` with
   `--chmod=755`. Comment block in house style (why, measured effect, trade-off).
2. **publish.yml:** a SUP-15-equivalent step verifying that `THEIA_COMMIT` is the commit that
   `refs/tags/${THEIA_VERSION}` resolves to, queried at `api.github.com/repos/cbomkit/cbomkit-theia`
   (the `PQCA/` path 301s, which fails `curl --fail`). Fail closed.
3. **tool-currency.yml:** add theia to the pin list (`binary`, built from source → "Ours"
   signal), so CVEs in its vendored modules are attributed to us. Update README "Keeping the
   tools current" counts ("six third-party scanners").
4. **scanner.py:**
   - Constants: `_CBOM_ENABLED = _env_bool("ZAGWARE_CBOM_ENABLED", False)`,
     `_THEIA_BIN = os.environ.get("_ZAGWARE_THEIA_BIN", "/usr/local/bin/cbomkit-theia")`,
     `_CBOM_TIMEOUT`, `_CBOM_FAIL_ON`, `_CBOM_POLICY`.
   - `_CBOM_ALGO_CLASS` table and `_classify(family, parameter) -> (classical, quantum)`.
   - `_run_theia(path, tmp_dir, label) -> list[dict]`: subprocess with `cwd=path` and
     `cbomkit-theia dir . -p certificates,opensslconf --config <tmp>/theia_<label>.yaml --log-level warn`
     (`problematicca` is dropped: its matcher reads properties theia's certificate plugin never sets).
     The config file is written by us and carries `plugins`, `ignore` (excludes in `dir/` form)
     and `log_level`. Without it, an unwritable `$HOME` makes theia print an error
     line to stdout ahead of the JSON. `THEIA_*` is scrubbed from the env, stdout goes to a temp
     file, stderr goes to a temp file that is never logged, and the output is parsed through an
     allow-list into normalised findings. Theia **always exits 0**, so `ScanFailure` is raised on
     non-zero rc, timeout, empty stdout, non-JSON, or `bomFormat != "CycloneDX"`.
     `components: null` means clean.
   - `run_cbom_scan(path, tmp_dir, label) -> list[dict] | None`: orchestrates detectors (only
     theia in Phase 1), dedupes by `similarity_id`, applies policy, returns findings. The
     detector list is a registry (`_CBOM_DETECTORS = [("theia", _run_theia), ...]`) so later
     phases append and don't rewrite.
   - `build_cbom_document(findings, meta) -> dict`: CycloneDX 1.6 from normalised findings
     (§4, §6.1).
   - `new_cbom_findings(base, head, suppressed)`: mirrors `new_secrets_findings`.
   - `render_cbom_section(base, head, novel, collapsible)`: heading
     `## 🔐 Zagware CBOM — Cryptography Inventory`. Summary table rows by quantum status
     (Vulnerable / Weakened / Resistant) and a "Broken (classical)" row, each with Base / This PR
     / New columns. Novel findings table: `Severity | Asset | Type | File | Line | Status`.
     Footnote linking to the README CBOM section. Three outcomes per QUAL-08.
   - `main()`: CBOM block after Secrets, same `ScanFailure` → `track_scan_failed(..., "cbom_scan")`
     → `return 1` pattern; timings `cbom_base`, `cbom_head`, `platform_upload_cbom`.
     Diff section adds `novel_cbom`, which is recomputed after suppression commands resolve like
     the others. Exit-code logic adds the `_CBOM_FAIL_ON` gate as a separate, pure, unit-tested
     function (pattern: `_secrets_public_gate`).
   - `resolve_suppression_id(...)` and `apply_suppression_commands(...)`: accept `novel_cbom`.
     `collect_suppression_records` / `upload_suppressions_to_platform` carry category `cbom`.
   - `_write_artifacts`: `cbom-base.cdx.json`, `cbom-head.cdx.json` (CycloneDX documents) and
     `cbom-new.json` (normalised novel findings with `similarity_id`).
   - `summary.json` meta: `cbom_base_findings`, `cbom_head_findings`, `cbom_new_findings`,
     `cbom_assets_head` (component count), `cbom_quantum_vulnerable_head`.
   - `upload_cbom_to_platform(...)`: `POST {platform_url}/api/v1/cbom/upload`, payload
     `{repo, branch, scan_type, pr_number, pr_comparison_id, scanner_version, repo_base_url,
     findings, cbom}`, base then head. Non-fatal. (The backend endpoint is a separate task in the
     platform repo. The scanner must tolerate 404 quietly.)
   - `run_local()`: `engines["cbom"]`, counts, findings, `cbom.json` + `cbom.cdx.json` in
     `ZAGWARE_LOCAL_OUTPUT`. Gated by `_CBOM_ENABLED`.
   - Telemetry: `cbom_new` bucket and `cbom_scanned` bool on `track_scan_completed`.
   - Version → `3.6.0`, with a header comment paragraph in the existing style.
5. **NOTICE / OCI labels:** add the CBOMkit-theia entry (vendor PQCA / Linux Foundation, Apache-2.0,
   commit pin, "built from source"). Update the image description label to mention CBOM.
6. **README:** new "Cryptography inventory (CBOM)" section (what's detected per phase, the
   classification table, the policy table, and an explicit "this is an inventory, not proof of
   absence" caveat). Update the config table (all new env vars), the artifact table (11 → 14
   files), the PR comment example, fingerprinting, and the "How it works" diagram/text.
   `examples/*.yml` artifact lists stay directory-based. Verify `test_doc_parity` passes.
7. **CHANGELOG:** 3.6.0 entry. Call out: opt-in, no effect on existing gates, new binary in
   image, image size delta.

Tests (new `tests/test_cbom_*.py`, matching existing naming):

- `test_cbom_classification.py`: table-driven `_classify`, including RSA-1024 → broken, RSA-3072 →
  vulnerable, ML-KEM-768 → resistant, AES-128 → weakened, unknown → unknown.
- `test_cbom_fingerprint.py`: line shift ⇒ same id; different file ⇒ different id; base/head in
  different tmp dirs ⇒ same id; two certs in one file ⇒ distinct ids.
- `test_cbom_normalise.py`: theia JSON fixtures (`tests/fixtures/cbom/theia-output/`, captured in
  the spike) → findings. Unknown fields ignored, malformed component skipped with a warning,
  **key material never copied** (§6.1), `components: null` → `[]`.
- `test_cbom_failure_handling.py`: missing binary / timeout / non-JSON / empty stdout with rc 0 →
  `ScanFailure`, never `[]` (mirror `test_scan_failure_handling.py`). A `.cbomkitignore` in a CI
  clone is removed before the run. An escaping symlink is deleted from a CI clone and filtered in local mode.
- `test_cbom_render.py`: disabled → `""`; clean → ✅; findings → table; `_cell` sanitisation of
  hostile paths (pipes, backticks, HTML).
- `test_cbom_gate.py`: `_CBOM_FAIL_ON` matrix × novel-finding classes.
- `test_cbom_suppression.py`: PR-comment suppress of a CBOM id prefix, plus a file suppression,
  plus expiry (reuse `test_suppression_expiry.py` patterns).
- `test_cbom_cyclonedx.py`: output validates against the CycloneDX 1.6 JSON schema. Add the
  schema validator to `requirements-test.txt` only, never the image.
- `test_cbom_no_key_leak.py` (marker `integration`): run the full local scan over
  `certs-and-config/` and grep all outputs for the fixture key's private-only bytes (§6.1).
- Image smoke: `cbomkit-theia` exists, runs as uid 1000, and scans a real certificate with the
  exact `_run_theia` flags in ci.yml's engine smoke step (pinned by `test_ci_smoke_test.py`).

**Acceptance:** with `ZAGWARE_CBOM_ENABLED=true` on a PR that adds an RSA-1024 cert, the comment
shows one HIGH CBOM finding and the artifacts validate. With the flag unset, output is
byte-identical to v3.5.0 except for the version string. The no-key-leak test passes. The image
CVE gate (promote.yml) has no new actionable critical/high from theia.

### Phase 2 (v3.7.0): source code, Python and Go (Zagware-owned detectors)

Why ours: no embeddable OSS tool covers these well, and both can be done **without new runtime
dependencies**. Python via stdlib `ast` in-process. Go via stdlib `go/ast` in a small tool we
compile in the existing Go build stage.

1. **Rule format** (`ZCB-<LANG>-NNNN`), data-driven, not code. A rule maps a fully-qualified
   symbol (+ optional argument extractor and lookup map) to `(asset_type, primitive, family,
   parameter | parameter_from, mode | mode_from)`. D3 is decided: Python rules are JSON in
   `src/zagware_cbom/rules/python.json`, and Go rules are JSON embedded in the Go tool
   (`tools/cryptoscan-go/rules.json`). Every rule has a positive test, enforced by a coverage
   guard. Knowledge ported from sonar-cryptography (Apache-2.0) is attributed in the rules file
   and in NOTICE.

   **Detection contract** (both detectors; classification stays in `scanner.py`):
   `{asset_type, primitive, family, parameter, mode, oid, file_path, line, rule_id, evidence,
   detector, material_type?}`, with `family` drawn from the fixed vocabulary in
   `_CBOM_ALGO_CLASS`. `scanner._cbom_from_detection` re-validates every field
   (allow-list, path safety, enums) before turning a detection into a finding.
2. **Python detector** `zagware_cbom.python_detector.scan(root, is_excluded)` (package
   `src/zagware_cbom/`, shipped at `/usr/local/lib/zagware` on `PYTHONPATH`): walks `*.py` (respecting excludes), parses with
   `ast` (skip on `SyntaxError` with a debug log, never crash), and resolves import aliases. It
   covers `hashlib`, `hmac`, `ssl`, `secrets`, `cryptography.hazmat.*` (rsa/ec/ed25519/x25519/dsa/
   dh/ciphers/modes/kdf), `cryptography.fernet`, `Crypto.*`/`Cryptodome.*` (pycryptodome),
   `nacl`, `jwt` (algorithm string args), `paramiko` key classes, and `OpenSSL.crypto`. It
   extracts key sizes/curves from literal arguments where present (`rsa.generate_private_key(key_size=1024)`).
   Non-literal → `parameter=""`, and the classifier treats it as family-level.
3. **Go detector** `zagware-cryptoscan-go`: a small Go program in-repo (`tools/cryptoscan-go/`),
   built in the Go stage (`CGO_ENABLED=0`, no third-party modules, stdlib `go/parser` + `go/ast`
   only, so its vuln surface is the Go stdlib we already track). It emits JSON on stdout in the
   §4 finding shape (sans classification). It covers `crypto/*` (incl. `crypto/mlkem` as a
   resistant positive), `golang.org/x/crypto/*`, and `tls.Config{MinVersion, CipherSuites,
   CurvePreferences}` literals.
4. **Key files** (moved from Phase 1, spike §1.4): the same Go tool inventories
   standalone key files with `encoding/pem` + `crypto/x509` (PKCS#1/#8, SEC1, PKIX, OpenSSH private
   and public keys), reporting algorithm and size only and never key bytes. Detector
   `zagware:keys`, rules `ZCB-KEY-0002+`. Certificates stay theia's. `java.security` moves to
   Phase 3 with the rest of the JVM work, because its meaning (which algorithms a JDK *permits*)
   only makes sense next to JCA source detection.
5. All of these register in `_CBOM_DETECTORS`. README gets a per-language coverage table.

Tests: per-rule positive and negative fixtures (`tests/fixtures/cbom/python-app`, `go-app`),
alias resolution (`from hashlib import md5 as h`), literal and non-literal key sizes, and
parse-error resilience.

**Acceptance:** the Python and Go fixtures produce the expected findings with no false negatives
on the rule list. The PR diff only flags newly added calls. The runtime overhead on a 100k-LOC
Python repo is under 15 s.

### Phase 3 (v3.8.0): JVM and JavaScript/TypeScript

Decision point, informed by the Phase 0 spike (§8, D4):

- **Option A: cdxgen in the reachability image** (already has `nodejs`/`npm`): JS/TS source
  crypto plus Java keystores, pinned by package version + integrity hash and installed with
  `--ignore-scripts`. Its output is normalised by `_run_cdxgen_cbom()`. The core image is
  unchanged, and the README says JS/TS CBOM needs `:reachability`. Only valid if it needs no JDK.
- **Option B: Zagware-owned detectors.** JS/TS via a minimal tokenizer-level matcher (no full
  parser: `require('crypto')` / `import ... from 'node:crypto'`, `crypto.createHash('md5')`,
  `createCipheriv('aes-128-ecb')`, `generateKeyPairSync('rsa', {modulusLength})`, `subtle.*`
  algorithm objects, `jsonwebtoken` alg strings, `node-forge`), and Java via the same approach
  over `Cipher.getInstance("…")`, `MessageDigest.getInstance`, `KeyPairGenerator.getInstance` +
  `initialize(n)`, `Signature.getInstance`, `KeyAgreement`, `SSLContext.getInstance`, and
  BouncyCastle class names. Transformation strings carry most of the signal in JCA, so string-
  literal matching gets far further than it would in Python.

**Decided: B** (D4). It keeps the core image free of Node and stays
single-vendor-dependency-free. Optionally add A later as an "enhanced" detector in
`:reachability` if cdxgen proves materially better. Also covers Kotlin (same JCA APIs) and
`java.security` (moved here from Phase 2): `jdk.tls.disabledAlgorithms`,
`jdk.certpath.disabledAlgorithms` and `jdk.tls.legacyAlgorithms` say which algorithms a JDK still
permits, so they are reported as enabled-weak protocol/algorithm assets. The fixture is already
in `tests/fixtures/cbom/certs-and-config/java.security`.

**Implementation.** Both detectors live in the Phase 2 package, in-process and stdlib-only, and
follow the Phase 2 detection contract unchanged:

- `zagware_cbom.clike`: one tokenizer for Java, Kotlin and JS/TS. It is not a parser. It gets
  comments, string literals (Java text blocks, Kotlin raw strings, JS template literals) and JS
  regex literals right, and returns interpolated strings (`` `aes-${n}-cbc` ``, Kotlin
  `"AES/$mode"`) as non-literals, so they are never matched. Small helpers delimit call
  arguments, object literals and arrays.
- `zagware_cbom.common`: the attacker-safe walk (no symlinks, regular files ≤ 1 MiB, `.git`
  skipped) and the output order, now shared by all three in-process detectors.
- `zagware_cbom.jvm_detector` (`zagware:jvm`, rules `rules/jvm.json`, `ZCB-JV-*`): `*.java`,
  `*.kt`, `*.kts`, and `java.security` policy files.
- `zagware_cbom.js_detector` (`zagware:js`, rules `rules/js.json`, `ZCB-JS-*`): `*.js` `*.mjs`
  `*.cjs` `*.jsx` `*.ts` `*.tsx` `*.mts` `*.cts`, skipping `*.d.ts` and `*.min.js`. Module
  bindings (`require`, ES `import`, TS `import = require`) are resolved per file.

Both prefilter on raw bytes, so files that cannot match are never tokenized.

**Acceptance:** fixtures for JCA transformation strings (incl. `AES/ECB/PKCS5Padding` → ECB broken,
`RSA/ECB/OAEPWithSHA-256…` → RSA vulnerable, not ECB), Node `crypto` and WebCrypto.

### Phase 4 (v3.9.0+): breadth and policy

Ordered by expected customer value. Each item is independently shippable.

1. **C#/.NET:** `System.Security.Cryptography` types (`RSA.Create(n)`, `MD5.Create()`,
   `Aes`, `ECDsa`), and `SslProtocols` enum values.
2. **IaC crypto:** extract crypto choices that KICS already parses (Terraform/CloudFormation)
   into CBOM assets: KMS `key_spec` (`RSA_2048`, `ECC_NIST_P256` → quantum vulnerable), ALB/ELB/
   CloudFront `ssl_policy`/`minimum_protocol_version`, ACM `key_algorithm`, Azure Key Vault
   `key_type`, GCP KMS `algorithm`. Implement as a CBOM detector over the IaC files, not as KICS
   queries, so it lands in the inventory.
3. **Rust:** `ring`, `rustls` config, RustCrypto crates (`rsa`, `p256`, `ed25519-dalek`, `md-5`,
   `sha1`), and the `ml-kem` crate as a positive.
4. **C/C++:** OpenSSL EVP/legacy API names (`EVP_md5`, `RSA_generate_key_ex`, `EVP_des_ede3_cbc`,
   `SSL_CTX_set_min_proto_version`), plus libsodium.
5. **PHP / Ruby:** `openssl_*`, `hash('md5')`, `OpenSSL::Cipher.new('des-ede3')`, `Digest::MD5`.
6. **Dependency-derived crypto:** join SCA's Syft SBOM with a curated map of crypto libraries →
   "uses crypto library X" components (low-confidence inventory, no severity). Cheap, because
   Syft already runs.
7. **Policy profiles:** `pqc-strict` and `cnsa2` (§5), plus `.zagware/cbom-policy.yaml` for
   per-repo overrides (family → severity), parsed with the same hardened reader as
   `suppressions.yaml` (size cap, symlink safety, no YAML lib: reuse the existing minimal parser
   or switch to JSON).
8. **Context heuristics:** downgrade MD5/SHA-1 to INFO when the call result flows only into
   names matching cache/etag/checksum/dedupe (Python/Go AST only). Document it as a heuristic.

**Implementation (v3.9.0: all eight items in one release).**

- **Languages (items 1, 3–5):** five more in-process detectors in `src/zagware_cbom`, each with its
  own lexer (`lex_csharp.py`, `lex_rust.py`, `lex_c.py`, `lex_php.py`, `lex_ruby.py`) producing
  `clike.Token` lists so the shared structure helpers apply, rules in `rules/<lang>.json`, and the
  Phase 2 detection contract unchanged. C has no imports, so its rules are gated on the file
  including the library's header.
- **IaC (item 2):** `iac_detector.py` reads Terraform (a small HCL lexer, `lex_hcl.py`) and
  CloudFormation (JSON, and a conservative indentation reader for YAML; no YAML library). Only
  literal attribute values count; `${…}`, `!Ref` and `!Sub` never do. Policy names (ELB, CloudFront,
  OpenSearch) map to their minimum TLS version through tables in `rules/iac.json`.
- **Dependencies (item 6):** `deps_detector.py` reads the Syft SBOM the SCA engine already wrote
  (`sbom_<label>.json` in the run's temp dir; SCA runs first). Matches against `rules/libraries.json`
  become `library` assets: inventory only (no status, no severity), CycloneDX `library`
  components with a purl. No SBOM (SCA off, or no manifests) means no library inventory.
- **Policy (item 7):** `default`, `pqc-strict`, `cnsa2`. `.zagware/cbom-policy.yaml` is read from
  the PR tree (as suppressions are) with the same hardened reader, and applied to both branches.
  It accepts only `overrides: {family: severity|none}`. Anything else is a configuration error,
  because silently dropping a policy is worse than failing. Overrides change severity, never
  status, so `ZAGWARE_CBOM_FAIL_ON` (status-based) is unaffected except by `none`.
- **Context (item 8):** the Python and Go detectors add `"context": "non-security"` to an
  MD5/SHA-1 digest call; the key is absent otherwise. The scanner keeps it only if every
  occurrence in the file carries it, lowers severity to INFO, excludes it from the gate, and lets a
  repo override win. The exact rules are in `docs/cbom/classification.md`.

### Phase 5: platform (separate repo, noted for completeness)

`/api/v1/cbom/upload` ingest; org-wide crypto inventory; a quantum-readiness score per repo
(share of vulnerable assets, trend over time); drift alerts; CycloneDX CBOM export per repo/org
for auditors. This is the paid-tier differentiator. The OSS scanner produces the CBOM, and the
platform makes it an inventory a CISO can report from.

### Phase 6 (v3.10.0): accuracy and noise (scanner only)

Driven by the real-world corpus (`tests/realworld/`, [docs/cbom/validation.md](../cbom/validation.md)):
47 known misses, 4 false positives, and noise (correct but not security-relevant) of 8.3%, 77 of
whose 107 items are WordPress `md5()` cache keys. No new file formats or languages: that is
separate coverage work (nginx, Bicep, Swift, framework configuration).

1. **Non-security hashing heuristic for the tokenizer detectors.** One shared implementation
   over `clike` tokens (`src/zagware_cbom/clike_context.py`), applied to PHP, JavaScript/TypeScript,
   Java/Kotlin and C#. It follows the Python and Go semantics in
   [classification.md](../cbom/classification.md#non-security-hashing-heuristic): sinks, the
   8-hop local-name limit and the credential veto. A digest passed to a function named for a sink
   (`wp_cache_get($key)`) is a sink use.
2. **Signature and key-agreement operations.** RSA and ECDSA sign and verify calls with their
   padding (PKCS#1 v1.5, PSS), and key agreement without an algorithm name of its own
   (`EVP_PKEY_derive`, `subtle.deriveBits`, `ECDH_compute_key`), in the languages where the
   corpus misses them.
3. **Values that are not literals at the call.** Same-file constants in Python; static final
   fields and literal concatenation (`"HmacSHA" + 256`) in Java; algorithm tables (a dict, array or
   object literal of algorithm names) whose entries reach a crypto call in the same file. Never
   across files.
4. **References rather than calls.** Hash and curve classes passed as values (`hashes.SHA256`,
   `ec.SECP256K1`, `OpenSSL::Digest::SHA256`, Go `crypto.SHA256`), and Go `crypto/mlkem` types.
5. **Missing libraries in supported languages.** `filippo.io/hpke` (Go), `aws_lc_rs::kem` (Rust),
   ROTP (Ruby), Laravel's `cipher` setting (PHP), Node `createPrivateKey`/`createSecretKey`.
6. **C: ECDH versus ECDSA.** An EC key used for key agreement (`SSL_CTX_set_tmp_ecdh`,
   `EVP_PKEY_derive`, `ECDH_compute_key`) is reported as ECDH, not ECDSA. This removes 3 of the 4
   false positives.
7. **IaC within supported formats.** ARM resources nested in `Microsoft.Resources/deployments`,
   `languageVersion` 2.0 symbolic-name resources, Terraform `tls_private_key`, and MySQL/PostgreSQL
   SSL enforcement switched off.

Acceptance: the corpus check passes; precision stays at or above 99.5%; every fixed known miss
moves to `must_find`; every new asset is labelled by reading its code; and the harness reports
how much `tp-nonsecurity` noise is still shown above INFO. The demo repository's 52 scenarios
still match.

---

## 8. Decisions to record (ADR-style, decide before or during the phase noted)

| ID | Decision | Options | Recommendation | When |
|---|---|---|---|---|
| D1 | Default on or off | opt-in / default-on | **Decided: opt-in** through 3.x. Default-on (inventory only, no gate) at 4.0 | Phase 1 |
| D2 | Does a CBOM scan failure fail the run? | `return 1` like other engines / degrade with a warning | **Decided:** `return 1` **when enabled**, for consistency with QUAL-01. Users who opt in get the same guarantees | Phase 1 |
| D3 | Stay single-file or introduce a package | grow `scanner.py` / `src/zagware/` package + Dockerfile `COPY` of the dir | Phase 1 stays in `scanner.py`. **Phase 2 moves detectors and rules to `src/zagware_cbom/`** (rules will be hundreds of entries); update Dockerfile, `PYTHONPATH`, and the entrypoint test | Phase 2 |
| D4 | JS/TS + Java approach | cdxgen in `:reachability` / own detectors | **Decided:** own detectors (Option B). The spike confirmed cdxgen needs no JDK, but it needs `libatomic`+`libstdc++`, 76 MB and ~250 MB RSS, and its keystore output is opaque | Phase 3 |
| D5 | Report inventory-only (resistant/acceptable) assets in the PR comment? | no / collapsed count only | **Decided:** collapsed count only. The full list lives in the CBOM artifact | Phase 1 |
| D6 | CBOM artifact naming | `cbom-*.json` / `cbom-*.cdx.json` | **Decided:** `.cdx.json` for CycloneDX docs (tooling recognises it), `cbom-new.json` for findings | Phase 1 |
| D7 | CycloneDX version of our document | 1.6 / 1.7 (what theia and cdxgen emit) | **Decided: 1.6.** We rebuild the document and use nothing 1.7-only. Widest consumer support | Phase 1 |
| D8 | Theia pin | `v1.1.2` + module overrides / wait for an upstream `v1.1.3` tag / untagged main commit | **Decided: `v1.1.2` + overrides**, the only SUP-15-verifiable pin. Request `v1.1.3` upstream and move when tagged (needs 4 overrides instead of 10) | Phase 1 |
| D9 | Pre-existing `.cbomkitignore` | delete in CI clones; local mode: warn / fail closed | **Decided:** delete in CI clones. In local mode, warn and record it in `engines["cbom"]` (the user owns the tree) | Phase 1 |

---

## 9. Out-of-scope risks to track

- **Inventory ≠ coverage.** Static detection misses crypto behind reflection, config-driven
  algorithm names, and native libraries. The README must say so plainly. Overclaiming here is
  the fastest way to lose a security buyer.
- **False positives on hashes** (MD5 for non-security use) will be the #1 complaint. Phase 4.8
  plus suppressions are the answer. Track the suppression rate per rule via the platform.
- **Classification drift.** NIST/NCSC timelines and CNSA 2.0 dates change. Keep the
  classification table in one place, versioned, with a source comment per row.
- **Theia upstream health.** If PQCA stops maintaining it, the Phase 2 detector framework makes
  replacing its cert/key parsing a contained job. Go's `crypto/x509` already does the parsing.

---

## 10. Working this with Claude Code / omp

Run one phase per session and branch. Suggested prompts:

1. *Spike:* "Read `docs/specs/cbom.md` §3. Build CBOMkit-theia at its latest release tag in a
   golang container, run it over new fixtures under `tests/fixtures/cbom/certs-and-config/`, and
   write the answers to every §3 question to `docs/specs/cbom-spike.md`. Do not change
   `scanner.py`."
2. *Phase 1:* "Implement §7 Phase 1 of `docs/specs/cbom.md`, using `docs/specs/cbom-spike.md` for
   theia's real CLI and output shape. Follow the existing patterns cited in §2 exactly (mirror
   `run_secrets_scan`/`render_secrets_section`/`new_secrets_findings`). Write the tests listed
   first and make them pass. Then update README, NOTICE, CHANGELOG, `tool-currency.yml` and
   `publish.yml`. Run the full test suite."
3. *Each later phase:* "Implement §7 Phase N of `docs/specs/cbom.md`. Rules go in the rule
   table, not as code branches. Add positive and negative fixtures for every rule."

Ask it to stop and report back, rather than improvise, if anything in the spike contradicts
this spec (theia emitting key material that can't be stripped, needing CGO, or requiring a Go
version above `GO_VERSION`).
