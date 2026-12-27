# Changelog

All notable changes to Zagware Scanner are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Versions are published as container tags — see the
[pinning guidance](README.md#pinning-to-a-specific-version) for which tag to depend on.

## [Unreleased]

## [3.11.1] — 2026-12-27

### Fixed

- **CBOM: Go's `tls.MLKEM1024` is reported as `ML-KEM` / `1024`, not as a hybrid** (#38). Rule
  `ZCB-GO-0074` labelled every `crypto/tls` group with `MLKEM` in its name `Hybrid-KEM`, including the
  pure ones. Hybrid groups such as `X25519MLKEM768` are unchanged, and so is the classification
  (acceptable, quantum-resistant), so the correction shows in the inventory, not as a new finding.
  - If `.zagware/cbom-policy.yaml` overrides `Hybrid-KEM`, that override no longer covers
    `tls.MLKEM1024`. Add one for `ML-KEM`.

## [3.11.0] — 2026-12-22

Clears every CVE in the image that this repository can act on, moves secrets scanning to
betterleaks v2, and repairs Go reachability in the `:reachability` image.

| Core image, Grype database of 2026-12-22 | 3.10.0 | 3.11.0 |
|---|---:|---:|
| Critical/High | 38 | **8** |
| Actionable here (holds back `:secure`) | 19 | **0** |

The 8 left are 7 inside vendor binaries whose newest suitable release does not carry the fix yet,
and one `glibc` advisory without a fixed Wolfi package. See "Our vulnerability posture" in the README.

### Security

- **Go toolchain 1.26.12** for the KICS, CBOMkit-theia and `zagware-cryptoscan-go` builds
  (GO-2026-7037, GO-2026-7051).
- **KICS overrides:** `golang.org/x/net` v0.64.0 (GO-2026-7051), `go-openapi/swag/yamlutils` v0.28.0
  (GHSA-hwp8-w8pv-xq8f), `hashicorp/go-getter` v1.8.10 (CVE-2026-19585, CVE-2026-88922), `otel`
  v1.47.0 (GHSA-q7gw-24fr-5p69, GHSA-8wmf-6v46-5gfg) and `grpc` v1.84.0. Helm goes to v3.21.4, which
  replaces the unmaintained `x/crypto/openpgp` with a maintained fork.
- **CBOMkit-theia overrides:** `golang.org/x/net` v0.64.0, `golang.org/x/crypto` v0.60.0.
- **Syft v1.58.0, Grype v0.124.0, osv-scanner v2.8.0, betterleaks 2.0.3.**
- **Wolfi, Debian and Go base images re-pinned**, which clears CVE-2026-136270 and CVE-2026-146838 in
  `glibc`.

### Changed

- **Secrets scanning uses betterleaks v2.** No 1.x release carries the `klauspost/compress` fix.
  - Finding ids are unchanged, so existing suppressions keep working.
  - 39 more detection rules and scanning of binary files mean new findings can appear once.
  - Files under `.git/` are still never scanned.
  - A scan that stops before covering the whole tree is now a scanner failure, not a clean result.
- **govulncheck v1.11.0** in the `:reachability` image.
- **KICS stays on v2.1.21 and CBOMkit-theia on v1.1.2**, both with the overrides above. KICS v2.2.x
  still removes a flag the scanner passes and calls the GitHub API on every scan. CBOMkit-theia
  v1.3.0 changes what the CBOM reports, which does not belong in a security release.

### Fixed

- **Go reachability in the `:reachability` image.** govulncheck was built with Go 1.26 while the
  image had moved on to Go 1.27, so it failed on every module, and the failure was uploaded as a
  completed assessment. It is now built with the image's own Go, CI runs it against a vulnerable
  module, and a failed run is logged and recorded as not assessed.
- **Committed PKCS#12 files (`*.p12`, `*.pfx`) are reported.** betterleaks always detected them, but
  the scanner dropped every finding of a rule that matches on the file name alone.

## [3.10.0] — 2026-12-08

CBOM accuracy on real code, measured on the 27-repository corpus in
[docs/cbom/validation.md](docs/cbom/validation.md):

| | 3.9.1 | 3.10.0 |
|---|---:|---:|
| Correct assets | 1,282 | 1,464 |
| False positives | 4 | 1 |
| Known misses | 47 | 20 |
| Not security-relevant, still shown above INFO | 85 | 68 |

CBOM is still an opt-in beta (`ZAGWARE_CBOM_ENABLED`). With it unset, nothing changes. No new file
formats or languages; values are still never followed across files.

### Changed

- **RSA signatures carry their padding.** When the code shows it, an RSA signature is reported as
  RSA-PKCS1V15 or RSA-PSS instead of plain RSA.
  - Sources: Python `padding.PKCS1v15()`/`padding.PSS()`; Go `SignPKCS1v15`/`SignPSS`; Java
    `SHA256withRSA` (PKCS#1 v1.5) and `RSASSA-PSS`/`withRSA/PSS`; WebCrypto `RSASSA-PKCS1-v1_5`
    and `RSA-PSS`; C# `RSASignaturePadding`; Ruby `sign_pss` and `sign` with a digest; JWS `RS*`
    and `PS*` names; phpseclib `RSA::SIGNATURE_PSS`.
  - Classification is unchanged, but the asset id changes, so an existing suppression of such an
    RSA asset stops matching and the finding shows as new once.
- **C: an EC key used for key agreement is ECDH, not ECDSA.** This applies when the file uses the
  key with `SSL_CTX_set_tmp_ecdh`, `EVP_PKEY_derive*`, `ECDH_compute_key` or the mbedtls ECDH
  calls. Same classification, new asset id.
- **WordPress's `$x = apply_filters('hook', DEFAULT)`** counts as `DEFAULT`, unless the file
  defines its own `apply_filters`.

### Added

- **Non-security hashing heuristic for PHP, JavaScript/TypeScript, Java/Kotlin and C#.** One shared
  implementation (`zagware_cbom/clike_context.py`) with the Python and Go semantics. A digest
  passed to a function named for a sink (`wp_cache_get($key)`) is a sink use, and Kotlin and C#
  expression-bodied members count as returns. WordPress noise above INFO: 70 → 54.
- **Same-file values that are not literals at the call:**
  - Python module, class and function constants, and `ClassName.X`;
  - Java `static final` constants and `+` concatenations (`"HmacSHA" + BITS`), and JCA names
    handed to the project's own constructors (ZCB-JV-0026);
  - JavaScript `let`s filled by a `switch`, functions returning algorithm objects, object tables
    indexed by the algorithm, ternaries, and WebCrypto algorithm objects written outside a call
    (ZCB-JS-0040/0041);
  - PHP algorithm tables read row by row, with `switch` arms (php-jwt `$supported_algs`), and
    `crypt()` salts built by a same-file helper.
- **References rather than calls:**
  - Python `hashes.SHA256` classes and EC curve classes passed as values, and the cipher and AEAD
    classes in a dict table (paramiko);
  - Go `crypto.SHA256` constants in struct and call arguments, and `crypto/mlkem` key types;
  - Ruby digest classes passed as values.
- **Key agreement:** WebCrypto `deriveBits`/`deriveKey` with a `public` member, C
  `EVP_PKEY_derive` and `ECDH_compute_key`, and `hpke.DHKEM(curve)`.
- **Libraries and settings:**
  - Go: `filippo.io/hpke`.
  - Rust: `aws_lc_rs::kem` ML-KEM, the post-quantum rustls `NamedGroup`s, and rustls provider
    aliases (`use rustls_aws_lc_rs as provider`).
  - Ruby: ROTP (HMAC-SHA-1 TOTP/HOTP).
  - PHP: Laravel's `cipher` in `config/app.php`, and phpseclib `RSA::SIGNATURE_PSS`/`PKCS1`.
  - JavaScript: Node `createPrivateKey`/`createPublicKey` with `type: 'pkcs1'`/`'sec1'`.
- **C#:** `SignData`/`VerifyData`/`SignHash`/`VerifyHash` on a key whose type the file shows,
  and `RSASignaturePadding`.
- **IaC:**
  - ARM resources nested in `Microsoft.Resources/deployments` and `languageVersion` 2.0 templates;
    ARM resource types now match regardless of case;
  - Front Door `minimumTlsVersion`;
  - Terraform `tls_private_key` (ZCB-IAC-0021);
  - MySQL/PostgreSQL `TLSEnforcementDisabled` as TLS 1.0 (ZCB-IAC-0022).
- **The real-world harness** reports how many not-security-relevant assets are still shown above
  INFO.

### Fixed

- **Ruby:** `def self./(…)` (an operator method) no longer starts a regex that hid the rest of the
  file.
- Docs: the summary table's rule counts and library count.

## [3.9.1] — 2026-12-04

The first published release since 3.5.0. It ships the CBOM engine (3.6.0 to 3.9.0, which were
never released on their own), refreshes every bundled tool, and changes how `:stable` and
`:secure` are promoted so that both can actually exist.

For CBOM, this release adds hardening after a QA run and a real-world validation against 27
open-source repositories (99.7% precision across 1,286 hand-labelled assets; see
[docs/cbom/validation.md](docs/cbom/validation.md)). CBOM is still an opt-in beta
(`ZAGWARE_CBOM_ENABLED`); with it unset, nothing changes.

### Security

- **Bundled tools bumped: Syft v1.57.2, Grype v0.122.1, betterleaks 1.10.1, osv-scanner v2.7.1**,
  and `klauspost/compress` v1.20.2 in the KICS source build.
  - They clear GO-2026-6888 (`brotli`, Critical), which was compiled into Syft, Grype and
    betterleaks and is on CISA's known-exploited list, and GO-2026-6865 (`klauspost/compress`).
  - Image critical/high: 33 → 3, with 0 critical and 0 that this repository can act on. See
    "Our vulnerability posture" in the README.
- **A pull request can no longer hide its own secrets with a `.gitleaks.toml`.**
  - betterleaks 1.9.0 read a `.gitleaks.toml` or `.betterleaks.toml` from the scanned tree, so a
    pull request could add one that allowlists its own leaked credential.
  - Since 1.10.0 that needs `--unsafe-auto-load-config`, which the scanner never passes.
  - If you relied on a repository-level `.gitleaks.toml` to silence false positives, those
    findings appear once. Use `ZAGWARE_EXCLUDE_PATHS` or a suppression instead.
- **A pull request can no longer hang or crash the CBOM scan.**
  - Several detectors rescanned to the end of a file once per unclosed bracket: Java, C#, PHP,
    Ruby word lists and interpolation, YAML flow lists, and PEM headers without an end line.
  - The Python and Go non-security heuristic followed every use of a value without a memo.
  - A few hundred kilobytes took minutes to hours (20,000 unclosed `setEnabledProtocols(` in Java:
    152 s; now 0.2 s). Every lexer and detector is now linear in its input.
- **Per-file time budget** for the in-process detectors, `ZAGWARE_CBOM_FILE_TIMEOUT` (default
  10 s). A file over it is skipped and listed as not inspected, and the scan carries on.
  `ZAGWARE_CBOM_TIMEOUT` now also bounds each in-process detector, not only theia and the Go
  detector.
- **Bounded memory:**
  - a file repeating one call thousands of times keeps one detection per asset;
  - the C and C# detectors no longer hold every candidate file in memory;
  - the C include index is linear in the number of files.
- **A file name that is not valid UTF-8 no longer crashes the whole run** (all engines, no
  comment). Such names are reported with U+FFFD, as the Go detector already did.
- **A backslash or `C:` in a file name** is part of the name on Linux; dropping such files used to
  hide their cryptography.

### Release channels

- **`:stable` and `:secure` are now promoted on separate bars.** Both still need the cooling
  period, a valid signature and a successful Grype scan.
  - `:stable` blocks only on actionable HIGH/CRITICAL findings that are urgent: known exploited
    (CISA KEV), EPSS ≥ 0.1, or a fix available for more than 14 days (or no fix date).
  - `:secure` keeps the previous rule, zero actionable findings, so it may lag `:stable` while a
    pin bump is in flight.
  - Under one shared rule, neither tag had ever been promoted: 15 blocked-promotion issues between
    August and November.
- **Cooling period 7 → 3 days.**
- **One gate for both workflows.** The classification lives in `.github/scripts/grype-gate.sh`,
  which `promote.yml` and `audit.yml` both run.
  - The weekly audit now checks `:stable` and `:secure`, each against its own bar.
  - The promotion attestation records which tags moved, the digest each one replaced, the policy
    values, and the count of urgent findings.
- A blocked `:stable` opens an issue. A `:secure` that is only waiting on a fresh advisory is
  reported in the run summary.

### Added

- **Files not inspected** are shown: the comment lists the files a PR adds that a detector skipped
  (over 1 MiB, unparseable, over the time budget), with the reason. The full lists are in the new
  `cbom-not-inspected.json` artifact, `summary.json` gains `cbom_not_inspected_head` and
  `cbom_not_inspected_new`, and local mode gains `not_inspected.cbom`.
- **Keccak** is its own family (Ethereum's `keccak256`, Go `sha3.NewLegacyKeccak256`, crypto-js
  `SHA3`, PyCryptodome `Crypto.Hash.keccak`, Rust `sha3::Keccak*`, `tiny-keccak`, `js-sha3`,
  `@noble/hashes`), rated like SHA-3. It used to be reported as SHA-3.
- **Elliptic curves under 224 bits** (`sect163k1`, `secp160r1`, `brainpoolP192r1`… as well as
  P-192) are classically broken.
- **Detection:** pyca `cryptography` ML-KEM and binary `SECT*` curves; PyNaCl `pwhash.scrypt` and
  `argon2*.verify`; Go `hmac.New(crypto.SHA256.New, …)` and the same hash argument for PBKDF2 and
  HKDF; CloudFormation CloudFront distributions without a minimum protocol version (TLS 1.0, as in
  Terraform); 53 more crypto libraries in the dependency map (183 in all), including `boring`,
  `mbedtls`, `jws`, `jsencrypt`, `@aws-crypto/*`, `filippo.io/hpke` and `rotp`.
- **Real-world validation harness:** `tools/cbom_realworld.py` scans pinned commits of 27 public
  repositories and checks every reported asset against reviewed labels (`tests/realworld/`), with a
  weekly workflow (`cbom-realworld.yml`).

### Changed

- **Non-security heuristic: credential veto.** An MD5 or SHA-1 digest is never marked non-security
  when its input, or the function around it, has a credential-like name (`password`, `token`,
  `secret`, `session`, `salt`…): `def cache_key(password)` is HIGH again.
- **Python: a hash function stored in an HMAC table is reported as HMAC** (paramiko's
  `{"hmac-sha1": {"class": sha1}}` was a broken SHA-1 hash, HIGH; it is HMAC-SHA-1, MEDIUM), and a
  hash object only asked for its `digest_size` is not a use.
- **Rust: `rustls::version::TLS12`/`TLS13` count only as arguments of `with_protocol_versions`**,
  not wherever they are referenced.
- **Dependencies: the scanned project's own packages are not dependencies.** A crypto library's
  repository (a Maven module's own pom, an npm root or workspace package) no longer lists itself.
  Packages the SBOM lists without a manifest location are kept, with an empty path.
- **`.zagware/cbom-policy.yaml`:** a family listed twice, and a file that is a symlink, over 1 MiB or
  not UTF-8, are configuration errors (they used to be ignored silently). A UTF-8 byte-order mark is
  accepted.
- **Local mode:** an invalid `ZAGWARE_CBOM_FAIL_ON` or `ZAGWARE_CBOM_POLICY` is reported as the
  CBOM engine's error instead of silently falling back to the defaults.
- **CBOM off:** `summary.json` no longer gains `cbom_base`/`cbom_head` timings and the log no
  longer prints CBOM timing lines.
- **Go toolchain 1.26.11** (GO-2026-6859, `net/http`), and the **Wolfi base image re-pinned**
  (OpenSSL 4.0.4, glibc 2.44-r31): together they clear 22 high/critical OS and stdlib findings that
  block promotion under the current advisories.

### Fixed

- **Key files:** an OpenSSH public-key line whose key is cut short (a test fixture naming
  `ssh-ed25519` over a two-byte blob) is no longer reported as a key; one continued on the next
  line of a string literal is reported from its type, without a size.
- Docs: what the gate sees with `ZAGWARE_MIN_SEVERITY`, the heuristic's limits, the `summary.json`
  fields, the library count, and the JavaScript shadowing rule (a parameter named `crypto` is taken
  to be the WebCrypto object; only a file's own declaration or import shadows the global).

## [3.9.0] — not released separately; shipped in 3.9.1

CBOM Phase 4: five more languages, crypto settings in infrastructure as code, crypto libraries
among the dependencies, two stricter policies, per-repository overrides, and a heuristic for MD5 or
SHA-1 used only for ETags, cache keys and checksums. CBOM is still an opt-in beta
(`ZAGWARE_CBOM_ENABLED`). With it unset, nothing changes.

### Added

- **C# and .NET (`zagware:csharp`), 30 rules:** `System.Security.Cryptography` (hashes, HMACs,
  `Aes`/`DES`/`TripleDES`/`RC2` with `.Mode`/`.KeySize` set later on the same variable, parameter or
  field, AEADs, RSA/DSA/EC keys, PBKDF2, HKDF, CSPRNG, .NET 10 ML-KEM/ML-DSA/SLH-DSA), `SslProtocols`
  and `SecurityProtocolType`, JWT `SecurityAlgorithms`, algorithms created by name, and BouncyCastle
  .NET. Types resolve through `using`, `global using` and `<Using>` items, so a project class called
  `MD5` never matches.
- **Rust (`zagware:rust`), 33 rules:** `ring`/`aws-lc-rs`, `rustls`, RustCrypto crates (the
  algorithm often comes from a generic argument such as `ecb::Encryptor<Aes128>`), the `openssl`
  and `native-tls` crates, and `jsonwebtoken`.
- **C, C++ and Objective-C (`zagware:c`), 65 rules:** OpenSSL (EVP by function and by name, legacy
  APIs, key generation, TLS versions, groups and weak cipher lists), libsodium, Mbed TLS, Windows
  CNG and CryptoAPI, Apple CommonCrypto. A library's rules only apply in a file that includes its
  header, directly or through the tree's own headers.
- **PHP (`zagware:php`), 54 rules:** `md5()`/`hash()`, `openssl_*`, `password_hash`, `mcrypt_*`,
  `sodium_*`, cURL and stream TLS versions, php-jwt, lcobucci/jwt and phpseclib. Only code inside
  `<?php` counts.
- **Ruby (`zagware:ruby`), 38 rules:** `Digest::*`, `OpenSSL::Cipher`/`Digest`/`HMAC`/`PKey`/`KDF`,
  TLS version settings, the JWT gem, bcrypt, RbNaCl, and Rails encryptor and digest settings.
- **Infrastructure as code (`zagware:iac`), 20 rules:** Terraform, CloudFormation (YAML and JSON,
  without a YAML library) and ARM. AWS KMS key specs, ACM and Private CA keys, load balancer,
  CloudFront, API Gateway and OpenSearch TLS policies (each by its minimum version; PQ policies
  also report their hybrid groups), Azure Key Vault keys and minimum TLS settings, GCP KMS
  algorithms and SSL policies. Documented provider defaults apply when an attribute is absent
  (an HTTPS listener without `ssl_policy` is `ELBSecurityPolicy-2016-08`, TLS 1.0).
- **Crypto libraries in dependencies (`zagware:deps`):** the SCA engine's Syft SBOM, joined with a
  curated map of 130 packages across eight ecosystems, adds inventory-only `library` assets
  (CycloneDX `library` components with a purl, and a note for unmaintained ones such as PyCrypto
  and crypto-js). They never have a severity. Needs SCA on.
- **Policies:** `ZAGWARE_CBOM_POLICY=pqc-strict` (quantum-vulnerable → MEDIUM, weakened → LOW) and
  `cnsa2` (quantum-vulnerable → HIGH, weakened → MEDIUM).
- **Per-repository overrides:** `.zagware/cbom-policy.yaml` (`overrides: {family: severity|none}`),
  read from the PR branch with the suppressions file's symlink and size guards, applied to both
  branches and stated in the comment. A malformed file fails the CBOM scan instead of being ignored.
- **Non-security hashing heuristic:** in Python and Go, an MD5/SHA-1 digest whose value only feeds
  ETags, cache keys, checksums or dedupe keys, or a `hashlib` call with `usedforsecurity=False`, is
  reported at INFO, marked as a heuristic, and never gates. One security-relevant use in the same
  file keeps the asset at its normal severity.
- **CBOM documentation** in `docs/cbom/`: how a scan works (assets, identity, diffing, gating,
  policy, failure handling, safety), per-language support with assumed defaults and known gaps, the
  full classification table, and a catalogue of all 458 rules and the library map, generated from
  the rules files (`tools/gen_cbom_rules_doc.py`; a test fails when it is stale).

### Changed

- `ZAGWARE_CBOM_FAIL_ON` ignores findings the heuristic marked non-security. It still looks at
  status, not severity, so a policy override only stops a finding gating when it sets `none`.
- The suppressions file's hardened reader is shared with the policy file
  (`_safe_read_repo_file`).
- **Image:** `+0.7 MB` (Python modules and rules only; no new binaries). promote.yml's actionable
  Grype set is unchanged from 3.8.0.

## [3.8.0] — not released separately; shipped in 3.9.1

CBOM Phase 3: the cryptography inventory now reads **Java, Kotlin, JavaScript and TypeScript**
source and **`java.security`** policy files. As in Phase 2, the detectors are written and owned
here and add no runtime dependencies. CBOM is still an opt-in beta (`ZAGWARE_CBOM_ENABLED`). With
it unset, nothing changes.

### Added

- **JVM detector (`zagware:jvm`), 25 rules.** For `*.java`, `*.kt` and `*.kts`, with class names
  resolved through the file's imports:
  - JCA `getInstance` names for `Cipher`, `MessageDigest`, `Mac`, `Signature`, `KeyPairGenerator`,
    `KeyGenerator`, `KeyAgreement`, `SecretKeyFactory`, `KeyFactory`, `KEM`, `SSLContext` and
    `SecureRandom`.
  - Cipher transformations are parsed: `AES/ECB/PKCS5Padding` is AES in ECB mode (broken); a bare
    `"AES"` is the provider's ECB default; `RSA/ECB/OAEPWith…` is RSA with no mode.
  - Key sizes come from `initialize(n)`/`init(n)` on the generator's variable, from Kotlin
    `.apply { initialize(n) }`, and from `RSAKeyGenParameterSpec`/`ECGenParameterSpec`.
  - `SHA1withRSA`-style signature names report the key algorithm and the digest separately.
  - Also covered: enabled-protocol lists, `jdk.tls.*`/`https.protocols` system properties, and
    BouncyCastle lightweight classes (in files importing `org.bouncycastle`).
- **`java.security` (`zagware:jvm`).** Reports what the JDK still permits: weak protocols and
  algorithms missing from `jdk.tls.disabledAlgorithms` or `jdk.certpath.disabledAlgorithms`, and
  weak `jdk.tls.legacyAlgorithms`. A property absent from the file reports nothing, since the file
  may be a partial override.
- **JS/TS detector (`zagware:js`), 38 rules.** For `*.js` `*.mjs` `*.cjs` `*.jsx` `*.ts` `*.tsx`
  `*.mts` `*.cts` (not `*.d.ts` or `*.min.js`), with `require`, ES `import` and TS
  `import = require` bindings resolved:
  - Node `crypto`: hashes, HMAC, `createCipheriv` OpenSSL names (`aes-128-ecb`, `des-ede3-cbc`…),
    `generateKeyPair(Sync)` with `modulusLength`/`namedCurve`, sign/verify, PBKDF2, scrypt, HKDF,
    ECDH, DH and random.
  - TLS options: `minVersion`/`maxVersion`/`secureProtocol`.
  - WebCrypto `subtle.*` algorithm objects (name, `modulusLength`, `namedCurve`, `length`, `hash`).
  - `jsonwebtoken` and `jose` algorithms (including `none`), `node-forge`, `crypto-js`,
    `bcrypt`/`bcryptjs`.
- **One tokenizer for both** (`zagware_cbom.clike`), not a parser. Comments are skipped; JS regex
  literals, template literals, Java text blocks and Kotlin raw strings are handled; and an
  interpolated string (`` `aes-${n}-cbc` ``, Kotlin `"AES/$mode"`) is never taken for a literal.
  Both detectors skip files that mention no crypto API before tokenizing them. Worst case, with
  every file tokenized: ~3.4 s per 100k LOC for Java/Kotlin and ~5.5 s for JS/TS. The spec target
  is < 15 s.
- **Rules are data:** `src/zagware_cbom/rules/jvm.json` and `rules/js.json`. Every rule id has a
  positive test, and every family and parameter a rule can emit is checked against the
  classification table.

### Changed

- The in-process detectors share one attacker-safe tree walk (`zagware_cbom.common`: no symlinks,
  regular files ≤ 1 MiB, `.git` skipped). The Python detector's behaviour is unchanged.
- **Image:** `+0.2 MB` (Python modules and rules only; no new binaries). promote.yml's actionable
  Grype set is unchanged from 3.7.0.

## [3.7.0] — not released separately; shipped in 3.9.1

CBOM Phase 2: the cryptography inventory now reads **Python and Go source** and **standalone key
files**, using detectors written and owned here with no new runtime dependencies. CBOM is still
an opt-in beta (`ZAGWARE_CBOM_ENABLED`). With it unset, nothing changes.

### Added

- **Python detector (`zagware:python`).** Stdlib `ast`, in-process, with import aliases resolved
  per scope. It has 73 rules covering:
  - `hashlib`, `hmac`, `ssl`, `secrets`;
  - pyca `cryptography`: keys, ciphers and modes, AEADs, hashes, KDFs, Fernet;
  - PyCryptodome (`Crypto.*` and `Cryptodome.*`), PyNaCl;
  - PyJWT and python-jose, including `alg: none`;
  - paramiko, pyOpenSSL, `bcrypt` and python-rsa.

  Key sizes, curves, digests and modes come from literal arguments. A file with a syntax error
  is skipped, never fatal. On the Python 3.14 standard library (~1M LOC) it takes ~4.5 s: only
  files that mention a crypto module are parsed, and parsing every file takes ~29 s. The spec
  target is < 15 s per 100k LOC.
- **Go detector (`zagware:go`) and key-file detector (`zagware:keys`).** These are
  `zagware-cryptoscan-go`, a 3.2 MB stdlib-only Go program built in the image (`go.mod` has no
  requirements, and the build runs with `GOPROXY=off`). It has 74 Go rules covering:
  - `crypto/*`, including ML-KEM, ML-DSA and HPKE;
  - `golang.org/x/crypto/*`;
  - `tls.Config` `MinVersion`/`MaxVersion` (never in comparisons), RC4/3DES `CipherSuites` and
    `CurvePreferences`.

  It also has 8 key rules for PEM keys of every common kind, `openssh-key-v1` and OpenSSH public
  key lines. These report algorithm and size only, never key bytes. `go vet` and the Go test
  suite gate the image build. CI runs the fixture tests in the pinned golang image.
- **Rules are data:** `src/zagware_cbom/rules/python.json` and `tools/cryptoscan-go/rules.json`.
  Every rule id has a positive test, enforced by a coverage guard in each suite.
- **New classification rows:** ChaCha20, Salsa20, XSalsa20-Poly1305, Twofish, BLAKE2, PBKDF2,
  HKDF, scrypt, Argon2, bcrypt and CSPRNG (inventory-only, or `weakened` by size); CAST5 and
  RIPEMD-160 (deprecated); unsigned JWTs, `JWT-none` (broken). CycloneDX algorithm components now
  carry `mode`.

### Changed

- **DSA is now `deprecated` (MEDIUM) at 2048 bits and above**, following FIPS 186-5, which
  withdrew approval of DSA for new signatures. Below 2048 bits it stays `broken`.
- **A CBOM finding's identity includes the cipher mode**, so `AES-256-GCM` and `AES-256-ECB` in one
  file are two findings. Findings gain a `mode` field.
- **Image:** `+3.3 MB` (the Go binary plus the `zagware_cbom` package at
  `/usr/local/lib/zagware`, on `PYTHONPATH`). Grype finds no CVEs in the new binary, and
  promote.yml's actionable set is unchanged from 3.6.0.
- `java.security` inventory moved from Phase 2 to Phase 3 (JVM), where it belongs next to JCA
  source detection.

## [3.6.0] — not released separately; shipped in 3.9.1

A fifth engine, **CBOM**: a cryptography inventory (CycloneDX 1.6 Cryptography Bill of
Materials) for each branch, with net-new risky cryptography reported in the PR comment. It is an
**opt-in beta**. With `ZAGWARE_CBOM_ENABLED` unset, the comment, artifacts, summary and exit code
are unchanged, apart from the version string. Design: `docs/specs/cbom.md`; measurements behind
every choice below: `docs/specs/cbom-spike.md`.

### Added

- **CBOM engine (`ZAGWARE_CBOM_ENABLED=true`).** [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia)
  inventories X.509 certificates and `openssl.cnf` in both branches. Every asset is classified
  by classical status (broken / deprecated / acceptable) and quantum status (vulnerable /
  weakened / resistant), and gets a severity from those (broken HIGH, deprecated MEDIUM,
  quantum-vulnerable LOW, weakened INFO). The comment gains a "🔐 Zagware CBOM" section that
  lists only what the PR adds. Findings diff by fingerprint, suppress with
  `/zagware suppress` or `.zagware/suppressions.yaml`, honour `ZAGWARE_MIN_SEVERITY`, and upload to
  `/api/v1/cbom/upload` (a platform without that endpoint returns 404, which is logged quietly).
  Phase 1 does not yet cover source code, standalone key files or `java.security`.
- **`ZAGWARE_CBOM_FAIL_ON`** (`none` | `broken` | `vulnerable`). CBOM findings **never** count
  toward `ZAGWARE_FAIL_ON_NEW` in the beta. This is the only way they block a merge.
  `ZAGWARE_CBOM_POLICY` (only `default` so far) and `ZAGWARE_CBOM_TIMEOUT` (300 s) complete the
  configuration. An invalid gate or policy value stops the run rather than leaving the gate open.
- **Three artifacts when CBOM runs:** `cbom-base.cdx.json` and `cbom-head.cdx.json` (the full
  CycloneDX inventories) and `cbom-new.json` (net-new findings with `similarity_id`). `summary.json`
  gains CBOM counts. Local scans gain `engines/counts/findings.cbom`, `cbom.json` and
  `cbom.cdx.json`. Telemetry gains `cbom_scanned` and a bucketed `cbom_new_findings_bucket`.

### Security

- **No key material leaves the engine.** Theia's output embeds public-key bytes. The scanner reads
  it through an allow-list and rebuilds the CycloneDX document from normalised findings, so no
  key bytes reach the comment, artifacts, platform or telemetry. Theia's console output is never
  logged, because upstream warns it can print scanned file contents.
- **A pull request cannot narrow its own CBOM scan.** Theia unconditionally honours a
  `.cbomkitignore` in the scanned root, so a PR adding `**` there would have hidden all of its
  crypto. The scanner deletes that file from its own clones, and symlinks escaping the repository,
  which theia follows. The CBOM scan runs after every other engine, so no other engine sees the
  difference.
- **Theia exits 0 even when its scan fails**, so an empty or unparseable output is treated as a
  scanner failure (exit 1), never as "no cryptography found".

### Changed

- **New binary in both images: `cbomkit-theia` v1.1.2**, built from source at the commit its tag
  resolves to (publish.yml verifies this, fail-closed). Upstream publishes no binaries. Eleven
  vendored modules are raised at build time. That takes govulncheck from 57 findings to 1, and the
  `moby/go-archive` raise (GHSA-hfg8-hc9c-6c3h) clears the one High that Grype found and govulncheck
  did not. The one left, GO-2026-6859 (`net/http`, Medium, fixed in go1.26.11), comes from
  `GO_VERSION` and is shared with KICS and govulncheck. Run against the built image, promote.yml's
  own gate logic gives **0 critical/high attributed to `cbomkit-theia`**. The gate's 5 actionable
  findings are the same 5 as 3.5.0's: `kics` GO-2026-6865 and Wolfi glibc CVE-2026-84243. The image
  grows by **27.9 MB** (the theia layer), and the core image is now ~512 MB. tool-currency.yml
  watches the new pin and attributes its CVEs to us, like KICS.

## [3.5.0] — 2026-11-04

Every bundled vendor binary moved to its current release, three vulnerable
modules overridden in the KICS source build, and every base re-pinned. `:stable`
and `:secure` still do not exist. Eleven blocked-promotion issues were filed
between 2026-08-14 and 2026-11-01, and the 2026-11-03 run was blocked by **40**
actionable critical/high. Scanner code is unchanged.

Measured on a local build of this tree with Grype's 2026-11-04 database, using
promote.yml's own gate logic:

| | 3.4.0 `:latest` (2026-11-03 run) | 3.5.0 |
|---|---|---|
| Critical/High | 108 | **30** |
| With an upstream fix | 104 | **25** |
| Actionable by us (the promotion gate) | 40 | **0** |

The remaining 25 fixable are Go `stdlib` inside betterleaks (go1.25.12, 14) and
osv-scanner (go1.27.0, 11), both on their newest release. The 5 unfixable are
three `containerd` v1 advisories in KICS, GO-2026-4887 (`docker/docker`) in
Grype and CVE-2026-119586 in Wolfi's `sqlite-libs`.

### Security

- **Syft v1.51.0 → v1.56.0, Grype v0.117.0 → v0.121.1.** Both are now built
  with go1.27.3 and vendor x/net v0.61.0, x/crypto v0.58.0, grpc v1.84.0,
  go-jose v4.1.6 and containerd/v2 v2.4.2: clears GO-2026-6603/6610/6611/6612/
  6617, GO-2026-6354/6355, GHSA-2v4p-qf9q-27wj, GHSA-vp52-pcj8-j9qc,
  GHSA-mgcc-cww5-fp2q and GHSA-p7v4-vr35-mj6f in both binaries, and every
  `stdlib` finding they carried.
- **osv-scanner v2.5.1 → v2.7.0** (x/net v0.61.0, grpc v1.84.0).
- **betterleaks 1.8.1 → 1.9.0.**
- **KICS source build overrides `golang.org/x/net` v0.56.0 → v0.61.0,
  `google.golang.org/grpc` v1.82.1 → v1.83.2 and `go-jose/v4` v4.1.4 → v4.1.6**
  with `go get` before compiling (MVS raises x/crypto, x/sys, x/text and x/tools
  with them). Every module is verified against sum.golang.org.
- **Wolfi, Debian and `golang:1.26.10` digests re-pinned.** The Go tag was
  rebuilt upstream onto a newer Debian base, so its index digest moved.
- **The runtime image now runs `apk upgrade` before `apk add`.** The packages
  that ship inside the pinned `wolfi-base` digest (glibc, libcrypto3/libssl3,
  busybox, zlib) were never upgraded by the weekly refresh, only the packages
  added on top of it, so a fix to any of them waited for a manual re-pin.

### Changed

- **betterleaks 1.9.0 adds 46 detection rules**, so secrets findings that no
  rule matched before can appear once as net-new. Empty reports are now `[]`
  rather than `null`; the scanner already treats both as zero findings.
- **KICS stays on v2.1.21 rather than v2.2.0**, a decision rather than an
  oversight. v2.2.0 removes `--disable-full-descriptions`, which scanner.py
  passes, so every IaC scan would fail on an unknown flag. It also adds an
  unconditional request to the GitHub releases API on every scan, with a 20s
  timeout and no flag to disable it: new egress from every consumer's CI.
  The module overrides above deliver the same fixes v2.2.0 would have.
- **govulncheck stays on v1.1.4** (upstream: v1.9.0). It ships only in the
  opt-in reachability image, which the promotion gate does not scan.
  tool-currency.yml now reports it.

### CI and release workflows

- **publish.yml verifies Syft and Grype through their Sigstore bundles.**
  Anchore stopped publishing the detached `checksums.txt.pem`/`.sig` pair. The
  old step would have hit a 404 and failed this release before building. Every
  verification download now uses `curl -f`, so a missing asset fails at the
  download instead of one step later as a cosign parse error.
- **Build provenance uses `actions/attest`**, not
  `actions/attest-build-provenance`. Since v4 the latter is only a wrapper, and
  upstream directs new use to `actions/attest`, which promote.yml already pins.
- **docker/setup-buildx-action v4.2.0 → v4.4.1, build-push-action v7.3.0 →
  v7.4.0, login-action v4.6.0 → v4.7.0.** Every other action was already on
  its latest release.
- **promote.yml keeps exactly one open blocked-promotion issue.** Deduplication
  was per digest, and every weekly refresh produces a new digest, so eleven
  issues (#4, #9–#16, #18, #19) accumulated, all but the newest describing an
  image that was no longer the candidate. A new block now closes the older
  issues as superseded, and a successful promotion closes all of them. The
  issue is created with `await`. Without it the create call was
  fire-and-forget, and an API error never surfaced. Step outputs reach the
  script as env vars instead of being spliced into its source.
- **promote.yml's `version` dispatch input is removed.** Nothing read it, so a
  manual run looked like it could promote an arbitrary version when it could
  not. Overlapping runs are serialised with a concurrency group.
- **audit.yml awaits its issue creation** and paginates the duplicate check.
- **tool-currency.yml's base-pin check now actually checks the Docker Hub
  pins.** `docker manifest inspect` failed every week on Debian and Go with
  "manifest verification failed for digest", so both were reported unresolved
  and never verified. The check is now a registry `HEAD`, which Docker Hub
  does not meter, and its status code is the answer: 200 present, 404 gone,
  anything else unknown.
- **tool-currency.yml no longer tells us to build KICS from source.** KICS is
  already built from source, so the "no linux/amd64 asset" escalation was
  permanent noise. Source-built tools with fixable findings now get their own
  section, which names the remedy (a module override or a `GO_VERSION` bump).
  govulncheck is watched via proxy.golang.org: its GitHub mirror still marks a
  stale v1.1.4 release as latest. The tag fallback now picks the highest
  version with `sort -V` instead of the API's first entry.
- **Scheduled runs moved off the top of the hour** (promote 06:17, audit Mon
  06:37, tool-currency Mon 07:47). GitHub delays `:00` schedules under load,
  and the daily `0 6` promote cron routinely started 4–7 hours late.
- **Every job has a `timeout-minutes`**, instead of the 6-hour default. PR CI
  cancels superseded runs.
- **CI runs actionlint** (v1.7.12, SHA256-pinned) with shellcheck over every
  workflow.
- **Dependabot proposes GitHub Actions bumps** weekly, with a 7-day cooldown to
  match `COOLING_DAYS`. Actions stay pinned to a SHA with a `# vX.Y.Z` comment.

## [3.4.0] — 2026-10-23

Go 1.26.10 for the source-built binaries and freshly pinned bases, in response
to the eMudhra intermediate CA key compromise (CVE-2026-111943), plus the
promotion-gate and weekly-refresh work merged since 3.3.0. Scanner code is
unchanged; the image contents move, so `__version__` bumps to 3.4.0.

### Changed

- **The promotion cooling period now runs on the release, not the candidate
  digest.** The two halves of the gate were fighting each other: the remedy for
  a blocking CVE is a rebuild, a rebuild mints a new digest, and the clock was
  measured from that digest's creation — so fixing a CVE reset the soak to zero
  and began a fresh 7-day wait, during which the next advisory could land and
  reset it again.

  Measured, not assumed: findings that block this gate arrived on **8 distinct
  days in the 83** from 2026-05-22 (λ ≈ 0.096/day), so a clean 7-day window had
  probability e^-0.67 ≈ **0.51**. A coin flip per attempt, every loss
  restarting the clock, and no guarantee of ever converging.

  `promote.yml` now reads `org.opencontainers.image.version` off the candidate
  digest — a label baked in at build time, so it cannot be re-pointed
  afterwards — and measures the age of that GitHub Release. This keeps SUP-18's
  invariant that the age must belong to the image being promoted: the binding
  runs from the candidate outward, never from a tag inward.

  The trade, recorded so it is a decision: `:stable` can point at a digest that
  was never itself `:latest` in anyone's pipeline. The delta is Wolfi package
  versions only — same commit, same tool pins, same scanner code — and CI's
  smoke test runs against the rebuild. A genuinely new release still soaks the
  full 7 days. `COOLING_DAYS` stays 7.

- **A vendored module in a vendor binary only blocks promotion when a newer
  release of that tool exists.** Both gates now probe upstream before deciding
  a finding is ours to fix. Without it the gate blocked on findings with no
  remedy in existence — the same unsatisfiable-gate bug one level in.

  GO-2026-5970 (`golang.org/x/text`) published 2026-07-14; no betterleaks
  release carried the fixed x/text until 1.8.1 on 2026-08-18, through 1.7.3,
  1.7.4 and 1.8.0. The previous rule would have held `:stable` shut for **35
  days** over something this repository could do nothing about.

  Go `stdlib` in a vendor binary stays exempt even when a newer release exists,
  because a newer release does not imply a newer toolchain — see the correction
  below.

### Added

- **Weekly base refresh** (`publish.yml`, Sundays 05:00 UTC). Rebuilds the
  current release, unchanged, on whatever the pinned base and apk repositories
  serve that day, and republishes it as `:latest` plus an immutable
  `:<version>-<date>`. Because the release has already soaked, the refreshed
  digest is promotable immediately, so OS CVEs close within a week without ever
  restarting the cooling clock.

  `:<version>` is never republished — it is documented as immutable per release
  and consumers pin it.

  Constrained rather than trusted, because this path has no human reviewer: it
  rebuilds only the newest release, only from a `vX.Y.Z` tag, and only if that
  tag's commit is an ancestor of `origin/main` — tags are outside branch
  protection, so a moved tag is refused rather than built. It cannot create a
  release and cannot touch `:stable` or `:secure`.

  **Environment configuration** (done, recorded here because it lives in repo
  settings rather than in this tree): the scheduled run uses a `refresh`
  environment instead of `release`, so it does not need weekly manual
  approval. `refresh` has no required reviewer, no wait timer, and a
  deployment branch policy allowing `main` only — scheduled runs can fire
  only on the default branch anyway, so the policy costs nothing and stops a
  pushed branch carrying an edited workflow from reaching the unreviewed
  environment. `release` is untouched: still `required_reviewers`
  (@zagware/maintainers, SUP-09) and deliberately still has no branch policy,
  because it is entered from tag pushes and a branch-only policy there would
  reject every real publish. A test fails if the environment expression ever
  keys on anything but `schedule`.

### Fixed

- **`{{.Manifest.Digest}}` could silently yield a non-digest.** A buildx that
  does not know that field ignores the template and prints the whole
  human-readable inspect block instead of failing, so the digest variable
  became a multi-line blob that sailed past the `-z` guard and flowed onward as
  if it were a digest. Observed on buildx v0.22.0 while running the shipped
  step against the live registry; the runner's newer buildx accepts the field,
  which is what made it a trap rather than a visible failure. Both workflows
  now use `{{json .Manifest}}` piped through `jq`, and promote.yml rejects
  anything that is not `sha256:<64 hex>`.

### Corrected

- **v3.3.0 claimed the vendor `stdlib` findings would "clear on the vendor's
  next release anyway".** They did not. Syft **v1.51.1** shipped 2026-08-27,
  fourteen days after Go 1.26.6 closed six of those advisories, still built
  with `go1.26.3` and still carrying all seven — Anchore pins its build
  toolchain. The decision not to source-build is unchanged, but the expectation
  is: these will sit for months, not weeks. That is precisely why they must not
  gate a release, and why the currency workflow reports them weekly so a wait
  that becomes a stall is visible rather than assumed away.

### Security

- **Go toolchain 1.26.7 → 1.26.10 for the KICS and govulncheck builds.**
  1.26.10 makes `crypto/x509` reject chains containing the eight compromised
  eMudhra intermediate keys (CVE-2026-111943, go.dev/issue/82345); binaries
  built with older toolchains accept certificates forged with those keys.
- **Wolfi and Debian base digests re-pinned** (2026-10-23), picking up the
  `ca-certificates` updates that drop the emSign / `AAA Certificate Services`
  roots the compromised intermediates chain to.

## [3.3.0] — 2026-08-25

Tool currency and a promotion gate that can actually pass. Image critical/high
drops 50 -> 28 and the subset this repository can act on drops 19 -> 0, which
is the condition `:stable` has been waiting on since the promotion workflow was
written. Scanner code is unchanged; the image contents move, so `__version__`
bumps to 3.3.0.

### Security

- **Bundled tool pins updated; image CRITICAL/HIGH 50 → 28, actionable 19 → 0.**
  Measured 2026-08-25 against `sha256:b510b834…` and against each upstream
  release artifact individually, with Grype's database of the same date.
  - **Wolfi base re-pinned** — closes 8 OS findings (`busybox` ×4,
    `libcrypto3`/`libssl3` ×4). `cgr.dev/chainguard/wolfi-base:latest` scans
    clean; the old pin had simply aged.
  - **Go toolchain 1.26.5 → 1.26.7** — clears all 5 `stdlib` CRITICAL/HIGH in
    the source-built KICS binary. The advisories (GO-2026-5026, -5972, -5942,
    -6088, -6090) are fixed in 1.26.6, released 2026-08-13. KICS's two
    remaining findings are `containerd` advisories patched only in the
    `containerd/v2` module line, which KICS does not use — no fix exists for us.
  - **osv-scanner v2.4.0 → v2.5.1** — 11 → 6. The largest single win, and the
    only bumped tool whose *module* CVEs were all clearable: `go-git`,
    `x/text`, `grpc` and `docker/docker` all drop out. It was also the only
    bundled binary the currency workflow never watched, which is how its pin
    sat 68 days and two releases behind unnoticed.
  - **betterleaks 1.7.2 → 1.8.1** — 7 → 5 (`x/text` 0.38.0 → 0.39.0, one
    `stdlib`).
  - **Syft v1.50.0 → v1.51.0** and **Grype v0.116.1 → v0.117.0** — 8 → 7 and
    9 → 8 respectively, both clearing `go-git` GHSA-hc8v-wwc9-vgxm. Routine
    currency rather than CVE-driven: both are still built with go1.26.3, which
    predates the Go 1.26.6 patch by three days.
  - **Not done: source-building Syft, Grype, betterleaks or osv-scanner.** It
    would take the remaining 25 `stdlib` findings to zero and cost four
    verified vendor cosign signatures for a number. Upstream is alive, signing,
    and releasing on a two-week cadence; their next builds pick up Go 1.26.6+
    without us giving anything up.

### Changed

- **The promotion gate now blocks on *actionable* CRITICAL/HIGH findings, not
  every fixable one.** 3.2.0's changelog claimed the gate already fired on
  fixable findings only; `audit.yml` did, `promote.yml` never did — it counted
  every match at HIGH or above. Both are now consistent, and both use a
  narrower rule than "fixable".

  The reason is arithmetic. 32 of the 50 CRITICAL/HIGH in the published image
  were Go `stdlib` advisories inside vendor-built binaries. Grype marks them
  fixed because Go published the patch, but applying it means Anchore, Google
  or betterleaks rebuilding — no pin we own moves them. Bumping every tool to
  its newest release still leaves 25. A gate demanding zero was unsatisfiable
  by construction and had blocked **every** scheduled promotion since it was
  written: `:stable` did not exist, so the documentation directed users to
  `:latest`, which has no CVE gate at all. The safest-looking gate produced the
  least safe recommendation.

  Blocking now means: OS packages (we re-pin the base), anything in `kics` (we
  compile it), and vendored *modules* in vendor binaries (a version bump clears
  them). Go `stdlib` in a vendor binary, and anything with no published fix,
  are reported and do not block. Passing the gate now requires an action that
  exists — and performing it takes this image from 19 blocking findings to 0.

  Nothing is hidden: totals appear in the run summary, in the signed promotion
  attestation (`cveScan.highOrCriticalCount` / `.fixableCount` /
  `.actionableCount`), and per owning binary in the weekly currency issue.

  The cooling period was never involved. The candidate digest was 18 days old
  against a 7-day requirement; every run cleared the age gate and failed the
  CVE gate. `COOLING_DAYS` stays 7.

### Fixed

- **Currency workflow reported unreachable registries as dead pins.** On
  2026-08-24 it declared both Docker Hub base pins `UNPULLABLE` and told a
  maintainer "the next build will fail"; an authenticated registry HEAD showed
  both digests present and serving. The runner had hit Docker Hub's anonymous
  pull limit — which is why the Chainguard pin passed in the same run. A failed
  lookup is now reported as unchecked, distinct from a digest the registry
  confirms is gone. Same fabricated-answer class SUP-01 removed from the CVE
  gates.
- **osv-scanner is now tracked by the currency workflow** and credited in
  `NOTICE`, alongside `govulncheck`. Both ship in published images and neither
  was attributed.
- **`golang:1.26.5` was a bare literal in three places** — two `FROM` lines and
  the currency workflow's pullability check — none tied to `GO_DIGEST` by any
  test, so a re-pin could leave the tag and the digest disagreeing silently.
  The tag is now `ARG GO_VERSION`, resolved from the same single source as
  every other pin.
- **`NOTICE` described the runtime base as `debian:bookworm-slim`.** The
  runtime image has been Wolfi since v3.1.0; Debian is a build-only stage whose
  filesystem reaches neither published image.
- **Two comments claimed verification that does not happen.** `Dockerfile`
  stated that `publish.yml` verifies osv-scanner's SLSA provenance
  (`multiple.intoto.jsonl`) "the osv equivalent of the Syft/Grype cosign step".
  It does not — it compares the pinned checksum against the release's
  `osv-scanner_SHA256SUMS`, which closes transcription error, not substitution.
  The comment now says what the step does; verifying the provenance remains an
  open gap.

### Notes for consumers

- **betterleaks 1.8.0 split `generic-api-key`** into `generic-api-key`,
  `generic-password` and `generic-credential-uri`. Fingerprints are
  `file:rule_id:line`, so a `.zagware/suppressions.yaml` entry pinned to an old
  `generic-api-key` password or credential-URI finding stops matching, and that
  finding returns once as net-new. PR diffs are unaffected — base and head are
  scanned with the same image. Re-suppress from the new `similarity_id` in the
  PR comment hint.
- Expect legitimate finding-count churn from the SBOM and matcher fixes in this
  set: Syft v1.51.0 stops emitting phantom `<name>@unknown` npm packages and
  fixes legacy-JAR PURLs, Grype v0.117.0 honours `match.rust.using-cpes`, and
  osv-scanner v2.5.x adds several Linux ecosystems and fixes RHEL epoch
  matching.

## [3.2.0] — 2026-08-06

Advisory SCA reachability enrichment. Language-native tools now layer a
reachability verdict, dependency scope, and evidence traces onto Grype findings
and upload them to the platform alongside the usual results. This release also
folds in the release-process and CI changes previously staged as unreleased; the
image contents move, so `__version__` bumps to 3.2.0.

### Changed

- **Promotion cooling period 14 days → 7.** The window exists so a regression can
  surface in real pipelines before an image becomes `:stable`; at two weeks it
  mostly delayed *security fixes* reaching the channel recommended for
  production. Every regression actually shipped has surfaced within hours to a
  day or two. The value is now a single `COOLING_DAYS` in `promote.yml` — it had
  been the literal `14` in six places, three of them operator-facing error
  strings, which is how a gate and its own error message drift apart.
- **The promotion gate and the weekly audit now fire on *fixable* CRITICAL/HIGH
  findings**, not the raw count. Two `containerd` advisories inside KICS have no
  upstream patch in existence, so a raw-count gate would have filed an identical
  issue every week forever for something nobody can action. Totals are still
  reported everywhere; they just no longer block a release.

### Added
- **SCA reachability enrichment (advisory).** Where a supported manifest and the
  matching tool are both present, the scanner enriches each Grype finding with a
  reachability verdict, dependency scope, and evidence traces, uploaded via the
  new fields on `POST /api/v1/sca/upload` plus a per-scan `enrichment` map:
  - **govulncheck** — Go call-graph reachability (`reachable` / `not_reachable`)
    with call-path traces.
  - **npm audit** — dependency scope (runtime vs dev); reachability left
    `unknown` (it is not call analysis).
  - **osv-scanner** — cross-ecosystem; only claims a reachability verdict where
    OSV call analysis is present (needs the Go toolchain), otherwise it records
    an advisory version-match pass and leaves findings as plain Grype.

  Additive and best-effort: each tool is gated on its binary and the ecosystem's
  manifest, runs under `ZAGWARE_ENRICH_TIMEOUT`, and never blocks or fails a scan.
  `unknown` is never treated as `not_reachable`. Disable with
  `ZAGWARE_SCA_REACHABILITY=false`.
- **Two published images, both cosign-signed + SLSA-attested.** The default
  `:latest` (`--target core`) stays the minimal, fully-attested image, gaining
  only the `osv-scanner` static binary — SHA256-pinned and checksum-matched
  against upstream in `publish.yml`, exactly like Syft/Grype/Betterleaks; it
  carries **no compiler or Node runtime**. Call-graph reachability needs a Go
  toolchain and `npm` needs Node at scan time, so those live in a separate opt-in
  `:reachability` tag (`--target reachability`) that layers `go`/`nodejs`/`npm`
  (apk, Chainguard-signed) plus `govulncheck` (built from pinned source via the
  Go checksum DB). Consumers choose the surface they trust; the core's posture is
  unchanged.

- **`tool-currency.yml`** — a weekly watch over the four bundled scanners and
  three base images, maintaining one continuously-updated issue. It never edits
  a pin; it reports. Three signals: *behind* (newer upstream release), *escalate*
  (fixable CVEs **and** upstream quiet for 90 days or no longer shipping
  `linux/amd64` binaries), and *unpullable pin* (a pinned base digest that no
  longer resolves — a live risk, since Chainguard garbage-collects old digests).
  The escalation signal is the one that caught us out: Checkmarx stopped
  publishing KICS binaries after v2.1.20 and nothing alerted.
- README section **"Keeping the tools current"**, documenting the currency
  signals, the criteria under which we build a tool from source, and the trade
  that decision makes — a source build gains control of the Go toolchain but
  gives up the vendor's cosign release signature, which is why KICS qualifies
  and Syft, Grype, and betterleaks do not.
- README section **"Our vulnerability posture"**, publishing the actual CVE
  numbers and the fixable/unfixable split rather than claiming zero.

### Fixed

- The `install-grype` composite action still pinned Grype **v0.112.0** after the
  Dockerfile moved to v0.116.1, so every CVE-gating workflow was scanning with a
  four-releases-old scanner while the image shipped a current one. SUP-08 had
  flagged the duplication but nothing enforced it; a test now asserts the two
  agree.
- **Every pinned GitHub Action bumped off the deprecated `node20` runtime.**
  All nine were annotated as deprecated by the runner. Each was verified before
  bumping — the target SHA resolved from its release tag, its `runs.using`
  confirmed as `node24` (or `composite`), and every input and output we consume
  checked against the new definition:

  | Action | From | To |
  |---|---|---|
  | `actions/checkout` | v4.4.0 | v7.0.1 |
  | `actions/github-script` | v7.1.0 | v9.0.0 |
  | `actions/attest` | v2.4.0 | v4.2.2 |
  | `actions/attest-build-provenance` | v2.x | v4.1.1 |
  | `docker/build-push-action` | v6.19.2 | v7.3.0 |
  | `docker/login-action` | v3.7.0 | v4.6.0 |
  | `docker/metadata-action` | v5.10.0 | v6.2.0 |
  | `docker/setup-buildx-action` | v3.12.0 | v4.2.0 |
  | `sigstore/cosign-installer` | v3.x | v4.1.2 |

  All are major bumps. The `docker/*` majors are runtime-only. `github-script`
  v9 drops `require('@actions/github')` — our only `require` is `require('fs')`,
  a Node builtin, so it is unaffected. `checkout` v7 blocks fork checkouts on
  `pull_request_target` and `workflow_run`; no workflow here uses either
  trigger, and the change is hardening regardless.

  These actions require Actions Runner **v2.327.1+**. GitHub-hosted runners are
  fine. This affects building this repo only — consumers invoke the scanner as
  a container action, which has no Node runtime.
- Action pins now carry a `# vX.Y.Z` comment, and a test requires it. The SHA is
  the security property but is unreadable; nothing in the file said whether a
  pin was current or three majors behind, which is exactly how all nine aged
  onto a deprecated runtime unnoticed. A second test asserts an action is not
  pinned at two different SHAs in different workflows.

## [3.1.0] — 2026-07-31

Container CVE reduction. **Critical/high drops from 153 to 8** and total matches
from 455 to 21, with no change to scan behaviour: identical IaC output on the
same fixture (157 queries, 338 findings).

| | 3.0.2 | 3.1.0 |
|---|---|---|
| total matches | 455 | **21** |
| critical | 36 | **2** |
| high | 117 | **6** |
| OS-level critical/high | 105 | **0** |
| image size | 511 MB | 418 MB |

### Changed

- **Runtime base is now Chainguard Wolfi** instead of `debian:bookworm-slim`.
  Not a preference — of the 105 critical/high CVEs Debian contributed, *zero*
  were fixable: 70 were marked "won't fix" and 35 had no fix at all, so no
  amount of patching could have closed them. 44 came from `perl`, present only
  because Debian's `git` depends on it; Wolfi's git does not. 24 more came from
  Python 3.11; Wolfi ships 3.13. The OS contribution is now zero.
- **KICS is built from source** at a pinned commit rather than downloaded.
  Checkmarx published no release binary after v2.1.20 — v2.1.21 is a tag with
  no assets — so the previous approach meant freezing on an ageing artifact.
  Building with Go 1.26.5 took KICS from 23 critical/high to 2. It is also the
  stronger supply-chain position: TeamPCP compromised Checkmarx's *release
  pipeline*, which is now entirely outside our trust path. The same commit
  supplies the binary and the Rego query rules, so they can no longer drift.
- **Grype v0.112.0 → v0.116.1**, four minor releases forward. It had been
  reporting 22 critical/high against itself; now 3.
- Python in the image moves 3.11 → 3.13, and git 2.39 → 2.55.

### Known remaining

All 8 remaining critical/high live inside third-party scanner binaries, not in
anything this project controls at the OS level:

- 2 critical `containerd` advisories inside KICS with **no upstream fix**.
- 6 high in Grype, Syft, and betterleaks — `docker/docker`, `golang.org/x/text`,
  and Go stdlib from the toolchain Anchore built their releases with. These
  clear when those projects publish rebuilt binaries.

### Note for operators

Chainguard's free tier publishes only `:latest` and garbage-collects older
digests, so the pinned Wolfi digest can eventually become unpullable. Re-pin on
a regular cadence — a rolling base wants that anyway — or mirror the digest into
your own registry if reproducible rebuilds of old tags are a hard requirement.

## [3.0.2] — 2026-07-31

Fixes secrets scanning, which was broken for every user in 3.0.0 and 3.0.1.

### Fixed

- **The secrets scan failed on every run.** betterleaks exited 1 without
  writing a report, and the scan aborted with "could not read betterleaks
  output". The generated allowlist config put its path regexes in TOML *basic*
  strings, so `re.escape('.git')` produced `"^\.git/"` — and TOML only
  recognises a fixed set of backslash escapes, making `\.` invalid:

      FTL unable to load config, err: toml: invalid escaped character U+002E

  Regexes now go into TOML *literal* strings, which process no escapes. Because
  `.git` is always appended to the exclude list, this affected everyone, not
  only those setting `ZAGWARE_EXCLUDE_PATHS`. It stayed hidden until 3.0.1
  because the SCA failure aborted the scan first.
- The generated config is now parsed before it is handed to betterleaks. If it
  is ever malformed again the scan **degrades to an unscoped scan** — which
  over-reports rather than silently skipping paths — instead of failing
  outright. This matters because betterleaks' console output is deliberately
  withheld (SEC-08), so a config error is otherwise indistinguishable from a
  crash.
- `ZAGWARE_EXCLUDE_PATHS` values containing dots, spaces, backslashes, or
  apostrophes can no longer produce an invalid config.

### Added

- Local working-tree scan mode for the VS Code extension —
  `ZAGWARE_LOCAL_SCAN`, `ZAGWARE_LOCAL_PATH`, `ZAGWARE_LOCAL_OUTPUT`, now
  documented under **Configuration → Local scanning**. Off by default; the CI
  pull-request flow is unchanged.

## [3.0.1] — 2026-07-31

Fixes SCA being broken on GitHub Actions in 3.0.0. Anyone on 3.0.0 or `latest`
should upgrade; there is no workaround short of disabling SCA.

### Fixed

- **SCA failed on every GitHub Actions run.** Grype exited 1 within a second of
  starting, and the scan aborted with "Grype failed — this is NOT 'no
  findings'". Syft and Grype resolve their cache from `$XDG_CACHE_HOME`,
  falling back to `$HOME/.cache`; the Actions docker-action runtime overrides
  `HOME` to a runner-owned `/github/home` that the non-root user introduced in
  3.0.0 (SUP-06) cannot write, so Grype could not create its vulnerability
  database. The cache is now pinned to a path that is always writable,
  independent of whatever `HOME` a caller injects. Root cause was reproduced
  against the published 3.0.0 image and the fix verified under the same
  conditions.
- **The failure was undiagnosable.** `--quiet` suppressed 100% of Grype's
  output — the DB error wrote literally zero bytes to stdout and stderr — so
  the log read `Grype exited 1: ` with nothing after the colon. Both Syft and
  Grype now run unsilenced (output is captured, not printed; measured cost on a
  clean run is ~105 bytes), and the reported detail is the *tail* of that
  output, where the fatal error is, rather than the head, which held only a
  schema warning.
- **`Unexpected KICS exit code 60` on any repository with a CRITICAL finding.**
  KICS returns the exit code of the highest severity it found. The accepted set
  was `(0, 30, 40, 50)` under a stale comment predating CRITICAL getting its
  own code. Verified against the bundled binary — INFO=20, LOW=30, MEDIUM=40,
  HIGH=50, CRITICAL=60 — and widened accordingly. Genuine engine errors (1,
  126, 130) still warn.

## [3.0.0] — 2026-07-30

Remediation of a full security and quality audit: **90 findings** (2 critical, 18 high,
38 medium, 29 low, 3 nits) across the scanner, its documentation, and its supply chain.
Every finding is closed.

The major bump is for the three behavioural contracts below — the audit itself was
remediation, not new features.

### Breaking

- **Exit code `2` now means "the scanner crashed".** Previously any failure exited `1`,
  making a broken tool indistinguishable from a pull request that legitimately has
  findings. `0` = clean, `1` = a policy gate fired or a scan failed, `2` = the scanner
  itself crashed. Pipelines that branch on the exact value `1` need updating; pipelines
  that treat any non-zero as failure are unaffected.
- **Scan artifacts are written as compact JSON.** The findings dumps scale with the
  dependency and finding count of an attacker-supplied tree, and `indent=2` roughly
  doubled the serialised copy held in memory. Every documented `jq` path still works;
  anything parsing these files line-by-line does not. `summary.json` keeps its
  indentation.
- **SCA and Secrets sections distinguish three outcomes, not two.** "Scanning is
  disabled", "no manifests were found", and "scanned and clean" previously collapsed
  into one silent empty section, so a Go monorepo using only `go.mod` produced the same
  output as a repo with scanning switched off.

### Security

- Redirects no longer carry the `Authorization` header across hosts. `urllib` follows
  30x by default and CPython's redirect handler strips only content headers, so a
  redirect to an attacker-controlled host received the bearer token intact.
- The platform URL is validated as `https://` before any upload; an `http://` URL would
  have put the token on the wire in cleartext.
- CI credentials are kept out of `git` argv and `.git/config`, supplied out-of-band via
  `http.extraHeader` instead.
- Every value interpolated into the PR comment is escaped — file names, resource names,
  and issue types all originate in the pull request under review.
- `betterleaks` runs with `--redact` and its stdout is no longer logged; the console
  output retained matched secret material and was written into the job log.
- `suppressed_by` supplied by the scanned repository is no longer presented as verified
  attribution. Repo-supplied values are surfaced as unverified claims.
- Telemetry sends `$geoip_disable`; the "not reversible" claim about hashed repo names
  is corrected to "pseudonymous" in the README.
- `git` is bounded by a 300 s timeout — it was the only subprocess wrapper without one.
- `--` terminates option parsing on every clone, fetch, and checkout, so a ref taken
  from the environment can never be read as a flag.
- `ZAGWARE_OUTPUT_DIR` and `ZAGWARE_SUPPRESSIONS_FILE` reject absolute and traversing
  values, falling back to their documented defaults.
- Suppression counts are bucketed before transmission like every other telemetry count.
- Grype writes its report via `--file` rather than being captured through stdout.

### Fixed

- A KICS timeout or a missing KICS binary is now an explicit scanner failure rather than
  being reported as "no findings". Configurable via `ZAGWARE_SCAN_TIMEOUT` (default
  `600` seconds, per branch).
- Fork pull requests are scanned by preferring the merge ref (`refs/pull/N/head`) and
  checking out `FETCH_HEAD`.
- Non-pull-request pipelines behave consistently across GitHub, GitLab, Bitbucket, and
  Azure DevOps. Azure previously substituted the literal `main` for a missing target
  branch, producing a permanently green build that diffed `main` against itself.
- `ZAGWARE_EXCLUDE_PATHS` is honoured by the SCA and Secrets scanners, not just KICS,
  and `.git` is always excluded regardless of its value.
- Real commit SHAs are sent to the platform instead of placeholder values.
- Already-suppressed findings are no longer reported as unrecognised suppression ids;
  ambiguous prefixes are reported as ambiguous.
- A failed suppression push is surfaced in the PR comment. Previously the only trace was
  one `ERROR` line in the job log, and the suppression silently never applied.
- The suppressions YAML parser reports how many entries it parsed against how many it
  saw, so a half-parsed file is visible rather than silently ignored.
- A CVSS base score of `0.0` survives both parsing and rendering; the falsy check
  discarded it and rendered an unscored em-dash.
- Malformed API responses raise an error naming the platform and the received type.
  These were bare `assert isinstance(...)` calls, which vanish under `python -O`.
- The SCA manifest gate covers the ecosystems Syft already supports — Go without a
  vendored `go.sum`, Kotlin-DSL Gradle, Elixir, Dart, and .NET project files. Those
  repositories previously got zero dependency scanning with zero indication.
- PR comment truncation cuts on a line boundary and closes any open `<details>`. A blind
  character slice landed mid-table-row and left the truncation note inside a collapsed
  section where no reviewer would see it.
- Both exit-gate reasons are logged. A public repository with a new secret *and* new IaC
  findings reported only the secret, so fixing it produced a second surprise red build.
- A partial KICS report degrades the affected row instead of failing the run with a
  `KeyError`.
- `.zagware/suppressions.yaml` no longer directs users to `summary.json` for
  `similarity_id`, which never contained one.

### Added

- `iac-new.json` scan artifact — net-new IaC findings. Its SCA and Secrets counterparts
  already existed, leaving the one category whose ids the comment tells users to look up
  without a net-new file. Artifact count is now eleven.
- `ZAGWARE_SCAN_TIMEOUT` — per-branch KICS wall-clock budget.
- Documentation for six environment variables the scanner read but never documented:
  `ZAGWARE_ASSUME_PRIVATE`, `ZAGWARE_SUPPRESS_ALLOWED_ASSOCIATIONS`, and the
  `ZAGWARE_SCANNER_BIN` / `ZAGWARE_SYFT_BIN` / `ZAGWARE_GRYPE_BIN` /
  `ZAGWARE_SECRETS_BIN` overrides.
- This changelog.

### Changed

- Boolean environment variables share one parser, so `off`, `false`, `0`, `no`, and
  `disabled` are accepted consistently. Five mutually incompatible conventions coexisted.
- Syft upgraded from v1.19.0 to v1.50.0.
- Supply chain hardening: pinned action digests, KICS rules provenance, and audit
  rollback in the publish workflow.
- Test suite grown from 287 to 546 tests.

### Removed

- The documented Trivy scan in the promotion gate, which did not exist anywhere in the
  repository.
- The git-blame suppression attribution fallback, which credited whoever last touched a
  line rather than whoever added the suppression.

## [2.8.2] — 2026-07-29

### Fixed
- Secrets `similarity_id` was the raw file path rather than a hash.

## [2.8.1] — 2026-07-29

### Fixed
- PR comment formatting — icon/title alignment, footer placement, and Setext heading
  corruption.

## [2.8.0] — 2026-07-28

### Added
- Secrets detection via betterleaks — the third scan engine, alongside IaC and SCA.

## [2.7.0] — 2026-07-28

### Added
- Platform-side audit trail for suppressions: who, when, and why.

## [2.6.1] — 2026-07-28

### Fixed
- `/zagware suppress` hints are shown only on GitHub, the only platform that supports
  interactive suppression.

## [2.6.0] — 2026-07-28

### Added
- PostHog usage telemetry — opt-out, with a hashed identity by default.

### Fixed
- Azure DevOps setup documentation, including the missing `BUILD_REPOSITORY_NAME`.

## [2.5.1] — 2026-07-28

### Fixed
- GitHub Actions reserves `GITHUB_*` environment names and silently ignores
  workflow-declared overrides for them; `ZAGWARE_BASE_REF` / `ZAGWARE_HEAD_REF` are used
  instead.

## [2.5.0] — 2026-07-28

### Fixed
- Interactive suppression now works end to end.
- Azure DevOps falls back to a new PR thread when the existing comment cannot be PATCHed
  (403 — owned by a different identity).

## [2.4.0] — 2026-07-28

### Added
- Interactive suppression, CI workflow, and GitHub Releases.

### Fixed
- Restored the emoji variable dropped from the SCA section during the collapsible edit.
- Added a missing `import re`, which caused a `NameError`.
- `contents: write` permission for GitHub Releases.

## [2.3.0] — 2026-07-28

### Changed
- Container hardening, release workflows, and README accuracy.

## [2.2.0] — 2026-07-28

### Fixed
- KICS exit codes 30/40 are severity levels, not crashes, and are accepted as such.
- Security, crash, suppression, and severity-filter fixes.

## [2.1.0] — 2026-07-27

### Added
- Scan artifacts and per-phase timings.

## [2.0.9] — 2026-07-27

### Fixed
- `render_sca_section` crashed on a `None` `base_sca` / `head_sca` (`TypeError: len(None)`).

## [2.0.8] — 2026-07-27

### Fixed
- Corrected Syft and Grype binary paths to `/usr/bin` — dpkg installs there, not
  `/usr/local/bin`.

## [2.0.7] — 2026-07-27

### Fixed
- Syft stderr is logged on failure, and output is accepted on a non-zero exit code.

## [2.0.6] — 2026-07-27

### Fixed
- SCA results are uploaded even at zero findings; the upload was gated on a truthy list.

## [2.0.5] — 2026-07-26

### Added
- Hardened supply chain: GHCR publication, checksums, cosign signing, SBOM, and SLSA
  provenance.

## [2.0.4] — 2026-07-24

### Fixed
- Stripped the `v` prefix in the `.deb` filename
  (`SYFT_VERSION=v1.19.0` → `syft_1.19.0*.deb`).

## [2.0.3] — 2026-07-24

### Fixed
- Syft and Grype install via `.deb` to avoid pre-signed redirect chain failures.

## [2.0.2] — 2026-07-24

### Fixed
- Direct binary downloads for Syft and Grype; added `tar` to dependencies.

## [2.0.1] — 2026-07-24

### Added
- `repo_base_url` included in platform uploads.

### Changed
- README rewritten for the unified scanner (IaC + SCA).

## [2.0.0] — 2026-07-24

### Added
- Grype SCA scanning alongside KICS IaC scanning, unified into a single scanner.

[3.11.1]: https://github.com/zagware/zagware-scanner/releases/tag/v3.11.1
[3.11.0]: https://github.com/zagware/zagware-scanner/releases/tag/v3.11.0
[3.10.0]: https://github.com/zagware/zagware-scanner/releases/tag/v3.10.0
[3.9.1]: https://github.com/zagware/zagware-scanner/releases/tag/v3.9.1
[3.5.0]: https://github.com/zagware/zagware-scanner/releases/tag/v3.5.0
[3.4.0]: https://github.com/zagware/zagware-scanner/releases/tag/v3.4.0
[3.3.0]: https://github.com/zagware/zagware-scanner/releases/tag/v3.3.0
[3.2.0]: https://github.com/zagware/zagware-scanner/releases/tag/v3.2.0
[3.1.0]: https://github.com/zagware/zagware-scanner/releases/tag/v3.1.0
[3.0.2]: https://github.com/zagware/zagware-scanner/releases/tag/v3.0.2
[3.0.1]: https://github.com/zagware/zagware-scanner/releases/tag/v3.0.1
[3.0.0]: https://github.com/zagware/zagware-scanner/releases/tag/v3.0.0
[2.8.2]: https://github.com/zagware/zagware-scanner/releases/tag/v2.8.2
[2.8.1]: https://github.com/zagware/zagware-scanner/releases/tag/v2.8.1
[2.8.0]: https://github.com/zagware/zagware-scanner/releases/tag/v2.8.0
[2.7.0]: https://github.com/zagware/zagware-scanner/releases/tag/v2.7.0
[2.6.1]: https://github.com/zagware/zagware-scanner/releases/tag/v2.6.1
[2.6.0]: https://github.com/zagware/zagware-scanner/releases/tag/v2.6.0
[2.5.1]: https://github.com/zagware/zagware-scanner/releases/tag/v2.5.1
[2.5.0]: https://github.com/zagware/zagware-scanner/releases/tag/v2.5.0
[2.4.0]: https://github.com/zagware/zagware-scanner/releases/tag/v2.4.0
[2.3.0]: https://github.com/zagware/zagware-scanner/releases/tag/v2.3.0
[2.2.0]: https://github.com/zagware/zagware-scanner/releases/tag/v2.2.0
[2.1.0]: https://github.com/zagware/zagware-scanner/releases/tag/v2.1.0
[2.0.9]: https://github.com/zagware/zagware-scanner/releases/tag/v2.0.9
[2.0.8]: https://github.com/zagware/zagware-scanner/releases/tag/v2.0.8
[2.0.7]: https://github.com/zagware/zagware-scanner/releases/tag/v2.0.7
[2.0.6]: https://github.com/zagware/zagware-scanner/releases/tag/v2.0.6
[2.0.5]: https://github.com/zagware/zagware-scanner/releases/tag/v2.0.5
[2.0.4]: https://github.com/zagware/zagware-scanner/releases/tag/v2.0.4
[2.0.3]: https://github.com/zagware/zagware-scanner/releases/tag/v2.0.3
[2.0.2]: https://github.com/zagware/zagware-scanner/releases/tag/v2.0.2
[2.0.1]: https://github.com/zagware/zagware-scanner/releases/tag/v2.0.1
[2.0.0]: https://github.com/zagware/zagware-scanner/releases/tag/v2.0.0
