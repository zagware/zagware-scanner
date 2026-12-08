# CBOM real-world validation

How accurate is the CBOM engine on code it was not written against? This page answers that with
27 public repositories, pinned to a commit, in which **every** asset the scanner reports has been
read at its file and line and labelled by hand. The labels, the corpus and the tool that checks
them are in the repository, so the numbers below can be reproduced and are re-checked weekly.

This page measures accuracy on other people's code. For the scanner's behaviour on pull requests
(the comment, the diff, the gate, suppressions), see the open PRs in
[zagware/cbom-demo](https://github.com/zagware/cbom-demo/pulls), one per scenario, each with its
expected result.

## Results (3.10.0)

| | 3.9.1 | 3.10.0 |
|---|---:|---:|
| Repositories | 27 (24 with cryptography, 3 negative controls) | 27 |
| Assets reported | 1,286 | **1,465** (1,329 findings, the rest inventory only) |
| Correct | 1,282 | **1,464**: 1,357 security-relevant and 107 real but not security-relevant |
| Wrong (false positives) | 4 (0.3%) | **1 (0.07%)** |
| Precision | 99.7% | **99.9%** |
| Known misses (real cryptography not reported) | 47 | **20**, listed per repository in the labels files |
| Not security-relevant, still shown above INFO | 85 of 107 | **68** of 107 |

The last row is the noise a reviewer still sees: correct but not security-relevant assets that
the [non-security heuristic](classification.md#non-security-hashing-heuristic) did not lower to
INFO. 54 of the 68 are WordPress `md5()` values whose variable is reassigned or passed to a
function that is not named for a cache (`get_transient($cache_key)`), which the heuristic does not
follow by design.

| Repository | Language / format | Assets | Correct | Not security-relevant | Wrong | Scan time |
|---|---|---:|---:|---:|---:|---:|
| [pyjwt](https://github.com/jpadilla/pyjwt) | Python | 37 | 37 | 0 | 0 | 0.3 s |
| [paramiko](https://github.com/paramiko/paramiko) | Python | 100 | 96 | 3 | 1 | 0.5 s |
| [golang-jwt](https://github.com/golang-jwt/jwt) | Go | 34 | 34 | 0 | 0 | 0.2 s |
| [age](https://github.com/FiloSottile/age) | Go | 63 | 59 | 4 | 0 | 0.2 s |
| [java-jwt](https://github.com/auth0/java-jwt) | Java | 30 | 28 | 2 | 0 | 0.3 s |
| [jjwt](https://github.com/jwtk/jjwt) | Java | 45 | 45 | 0 | 0 | 0.6 s |
| [node-jsonwebtoken](https://github.com/auth0/node-jsonwebtoken) | JavaScript | 20 | 20 | 0 | 0 | 0.2 s |
| [jose](https://github.com/panva/jose) | TypeScript | 63 | 61 | 2 | 0 | 0.5 s |
| [badssl.com](https://github.com/chromium/badssl.com) | certificates, keys | 54 | 54 | 0 | 0 | 0.4 s |
| [jwt-dotnet](https://github.com/jwt-dotnet/jwt) | C# | 32 | 32 | 0 | 0 | 0.3 s |
| [jellyfin](https://github.com/jellyfin/jellyfin) | C# | 14 | 8 | 6 | 0 | 1.6 s |
| [rustls](https://github.com/rustls/rustls) | Rust | 255 | 255 | 0 | 0 | 1.4 s |
| [jsonwebtoken](https://github.com/Keats/jsonwebtoken) | Rust | 70 | 70 | 0 | 0 | 0.3 s |
| [haproxy](https://github.com/haproxy/haproxy) | C | 190 | 188 | 2 | 0 | 3.4 s |
| [minisign](https://github.com/jedisct1/minisign) | C | 6 | 6 | 0 | 0 | 0.2 s |
| [WordPress](https://github.com/WordPress/WordPress) | PHP | 134 | 57 | 77 | 0 | 12.6 s |
| [php-jwt](https://github.com/firebase/php-jwt) | PHP | 43 | 42 | 1 | 0 | 0.3 s |
| [pterodactyl](https://github.com/pterodactyl/panel) | PHP | 25 | 19 | 6 | 0 | 1.5 s |
| [ruby-jwt](https://github.com/jwt/ruby-jwt) | Ruby | 65 | 64 | 1 | 0 | 0.4 s |
| [lobsters](https://github.com/lobsters/lobsters) | Ruby | 14 | 11 | 3 | 0 | 0.5 s |
| [aws-cloudformation-templates](https://github.com/aws-cloudformation/aws-cloudformation-templates) | CloudFormation | 43 | 43 | 0 | 0 | 0.6 s |
| [Azure/terraform](https://github.com/Azure/terraform) | Terraform | 14 | 14 | 0 | 0 | 0.8 s |
| [terragoat](https://github.com/bridgecrewio/terragoat) | Terraform | 3 | 3 | 0 | 0 | 0.2 s |
| [azure-quickstart-templates](https://github.com/Azure/azure-quickstart-templates) | ARM | 111 | 111 | 0 | 0 | 10.2 s |
| [markupsafe](https://github.com/pallets/markupsafe), [chalk](https://github.com/chalk/chalk), [cobra](https://github.com/spf13/cobra) | negative controls | 0 | – | – | – | 0.2 s each |

Times are for the CBOM detectors on a developer laptop, including theia and the Go detector.
Library assets come from a real Syft SBOM where the repository has a lock file.

## What the labels mean

- **Correct:** the code really uses that algorithm, protocol, key or library, with those
  parameters, at that place, and the status and severity are right for it.
- **Not security-relevant:** a real use, correctly reported, that a reviewer would not act on:
  WordPress's `md5()` cache keys and checksums (77 of the 107), test fixtures, ETags. These are the
  engine's main noise. The [non-security heuristic](classification.md#non-security-hashing-heuristic)
  lowers some of them to INFO.
- **Wrong:** not cryptography, or the wrong family, parameter, mode, version or severity.
- **Known miss:** real cryptography the scanner does not report, found by reading the code and
  searching it. Recorded so a fix shows up as a change.

## The remaining false positive

| Repository | Asset | Why it is wrong |
|---|---|---|
| paramiko (1) | `SHA-1` in `tests/test_packetizer.py` | `sha1` is passed to `set_outbound_cipher` as the MAC digest, so the real use is HMAC-SHA-1-96 (deprecated) rather than a bare SHA-1 hash (broken). The detector cannot know what an unknown function does with a hash. |

## What 3.10.0 changed

27 of the 47 known misses are fixed, 3 false positives removed, and 182 more correct assets
reported:

- **Signature padding:** RSA signatures are reported as RSA-PKCS1V15 or RSA-PSS when the code
  shows which (pyjwt, golang-jwt, ruby-jwt, jwt-dotnet, php-jwt, java-jwt, jose).
- **Same-file tables and constants:** JWT libraries' algorithm tables (php-jwt `$supported_algs`,
  jose's WebCrypto algorithm objects, java-jwt's JCA names handed to constructors, ruby-jwt's digest
  classes), Python module and class constants, Go `crypto.SHA256` in struct literals.
- **Key agreement:** haproxy's EC keys used for ECDH are reported as ECDH, which removes its three
  false positives; `EVP_PKEY_derive`, WebCrypto `deriveBits`/`deriveKey` and HPKE `DHKEM` are now
  key agreement.
- **Libraries and settings:** `filippo.io/hpke`, `aws_lc_rs::kem` and rustls provider aliases,
  `crypto/mlkem` key types, ROTP, Laravel's `cipher`, WordPress's phpass bcrypt salt.
- **IaC:** ARM resources inside nested deployments and `languageVersion` 2.0 templates, Front Door
  TLS settings, Terraform `tls_private_key`, and MySQL/PostgreSQL TLS enforcement switched off.
- **Noise:** the non-security heuristic now covers PHP, JavaScript/TypeScript, Java/Kotlin and C#
  (WordPress noise above INFO: 70 → 54).

## What validation changed in 3.9.1

The first run found 6 false positives (precision 98.4% on the first 12 repositories). The fixes:

- **Python:** paramiko's SSH MAC table (`{"hmac-sha1": {"class": sha1}}`) is reported as HMAC-SHA-1
  rather than a broken SHA-1, and a hash object only asked for its `digest_size` is not a use. A
  first attempt, reporting no bare hash reference at all, lost 15 correct findings (pyjwt's
  `SHA256 = hashlib.sha256`, paramiko's `hash_algo = sha256`): the harness caught the regression.
- **Dependencies:** a library's own repository no longer lists itself (jjwt's Maven modules, jose's
  npm root package).
- **Key files:** a truncated OpenSSH line in a test fixture (ruby-jwt) is not a key, while one
  continued over a line break in a string literal (paramiko) still is.
- **Coverage gaps it surfaced, now closed:** cryptography's ML-KEM, the `jws`, `filippo.io/hpke`,
  `nistec`, `edwards25519` and `rotp` libraries, and CloudFront's TLS 1.0 default in
  CloudFormation (12 real templates in aws-cloudformation-templates use the default
  `*.cloudfront.net` certificate, which accepts TLS 1.0).

## What it misses

The 20 known misses fall into a few groups, all documented in
[language-support.md](language-support.md):

- **Values that cross files.** jjwt passes its algorithm names as constructor arguments from
  registry classes to a generic `JcaTemplate`; jose sends algorithm objects to `subtle.sign` in
  another file; node-jsonwebtoken takes the algorithm from caller options. Values are never
  followed across files.
- **Values computed at runtime:** a WebCrypto name read from the key (`publicKey.algorithm.name`),
  a curve chosen through a macro of another file (haproxy), a hand-rolled `pow(g, x, p)`
  Diffie-Hellman (paramiko), a WordPress variable assigned in two functions.
- **Formats that are not read:** nginx `ssl_protocols`, `DH PARAMETERS` files, Bicep, an ARM
  template over the 1 MiB file limit, code generated by Rust macros, rustls's own version
  definitions.
- **Not cryptographic assets:** plaintext allowed by a database setting (a configuration finding,
  which KICS reports), and dependencies of repositories without a lock file.

## Reproducing it

```bash
_ZAGWARE_THEIA_BIN=… _ZAGWARE_CRYPTOSCAN_GO_BIN=… python3 tools/cbom_realworld.py --check
```

The tool fetches each repository at its pinned commit, scans it with the scanner from the
checkout, and fails if any asset is unlabelled, a labelled correct finding disappears, a
must-find usage is not reported, or the false-positive rate passes 5%. The
`cbom-realworld.yml` workflow runs it weekly inside the built image. How to add a repository and
label it is in [tests/realworld/README.md](../../tests/realworld/README.md).
