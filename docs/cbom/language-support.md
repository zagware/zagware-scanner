# CBOM language and file support

What each CBOM detector reads, how it connects a call to a crypto API, which values it can
extract, what it assumes, and what it misses. Every rule is listed in [rules.md](rules.md), and
what happens to a detection afterwards is in [classification.md](classification.md).

## Summary

| Source | Files | Detector | How code is read | API names resolved through | Rules |
|---|---|---|---|---|---|
| Certificates | `.pem` `.crt` `.cer` `.der` `.p7b`… and PEM blocks in any file | `theia:certificates` | X.509 parsing (CBOMkit-theia) | n/a | 1 |
| OpenSSL config | `openssl.cnf` | `theia:opensslconf` | Config parsing (CBOMkit-theia) | n/a | 3 |
| Python | `*.py` | `zagware:python` | Full syntax tree (stdlib `ast`) | Imports and aliases, per scope | 82 |
| Go | `*.go` | `zagware:go` | Full syntax tree (`go/parser`) | Imports, including renamed imports | 79 |
| Key files | any file | `zagware:keys` | PEM and OpenSSH formats (`encoding/pem`, `crypto/x509`) | n/a | 8 |
| Java, Kotlin | `*.java` `*.kt` `*.kts` | `zagware:jvm` | Tokens (`zagware_cbom.clike`) | Imports (explicit, wildcard, Kotlin `as`) or fully-qualified names | 26 |
| JDK policy | `java.security`, `*.security` | `zagware:jvm` | `java.util.Properties` syntax | n/a | 3 |
| JavaScript, TypeScript | `*.js` `*.mjs` `*.cjs` `*.jsx` `*.ts` `*.tsx` `*.mts` `*.cts` | `zagware:js` | Tokens (`zagware_cbom.clike`) | `require`, ES `import`, TS `import = require`, known globals | 43 |
| C#, .NET | `*.cs` (not `*.Designer.cs`, `*.g.cs`) | `zagware:csharp` | Tokens (`lex_csharp`) | `using` (plain, alias, `static`, `global`), `<Using>` in `*.csproj`, enclosing namespaces | 32 |
| Rust | `*.rs` | `zagware:rust` | Tokens (`lex_rust`) | `use` trees, `extern crate`, crate paths in place | 35 |
| C, C++, Objective-C | `*.c` `*.h` `*.cc` `*.cpp` `*.cxx` `*.c++` `*.hh` `*.hpp` `*.hxx` `*.inl` `*.m` `*.mm` | `zagware:c` | Tokens (`lex_c`) | The library's header included by the file, directly or through the tree's own headers | 67 |
| PHP | `*.php` `*.phtml` `*.inc` (code inside `<?php` only) | `zagware:php` | Tokens (`lex_php`) | Global functions (case-insensitive), `use` / `use function` / `use const`, namespaces | 58 |
| Ruby | `*.rb` `*.rake` `*.gemspec`, `Rakefile`, `Gemfile` | `zagware:ruby` | Tokens (`lex_ruby`) | Constant paths from the root (`OpenSSL::Cipher`), same-file aliases and `include` | 42 |
| Terraform, CloudFormation, ARM | `*.tf` `*.tf.json`, CloudFormation and ARM templates (`*.json` `*.yaml` `*.yml` `*.template`) | `zagware:iac` | HCL tokens, JSON, a CloudFormation YAML subset (`iac_tree`) | Resource type and attribute path | 22 |
| Dependencies | the SCA engine's Syft SBOM | `zagware:deps` | SBOM packages (purls) | A curated map of 183 packages | 1 |

## What every detector has in common

- **Literals only.** A key size, curve, digest, mode or version is read when it is written as a
  literal at the call (`1024`, `"P-256"`, `'aes-128-ecb'`). Every detector also follows a name
  bound once in the same file to a literal (`const ALG = "AES/GCM/NoPadding"`, `#define BITS 1024`,
  `static const`, a Rust `const`, a PHP `define()`, a Ruby constant, a Python module, class or
  local name assigned once).
- **Unknown values degrade, never guess.** A non-literal size leaves the parameter empty and the
  asset is classified at family level (`RSA`, `AES-GCM`). A non-literal *algorithm name*, a string
  concatenation, or an interpolated string (`` `aes-${bits}-cbc` ``, Kotlin `"AES/$mode"`) is not
  reported at all, because the family itself is unknown. The exceptions are values the file
  itself pins down: Java `+` concatenations of literals and same-file constants, and the
  same-file algorithm tables described per language below (Python, JavaScript/TypeScript, PHP).
  Values never cross files.
- **Comments are not code**, and strings are only values. `// Cipher.getInstance("DES")` and a
  regex literal containing `createHash('md5')` report nothing.
- **Pre-filtering.** Every detector skips a file whose bytes mention none of its module or API
  names before parsing or tokenizing it. That is why scans of large trees stay fast.
- **Parse failures are per file.** A file that does not parse is skipped, never fatal, and listed
  as not inspected (`parse-error`). So is a file over 1 MiB (`too-large`).
- **Bounded work per file.** An in-process detector gets `ZAGWARE_CBOM_FILE_TIMEOUT` (10 s) per
  file; a file over it is skipped and listed as not inspected (`time-budget`), and the scan goes
  on. Every lexer and detector is linear in its input, including unbalanced brackets, so ordinary
  files take milliseconds. A file that repeats the same call thousands of times keeps one
  detection per asset.
- **Tests count.** Crypto in test code, fixtures and examples is reported like any other code.
  Exclude those directories with `ZAGWARE_EXCLUDE_PATHS`, or suppress the findings.

Measured worst cases on an otherwise idle machine, with every file containing crypto calls so
nothing is pre-filtered. On a busy CI runner expect several times longer; real repositories are
usually faster per line, because most files are pre-filtered (bc-java, 1.5M lines, scans in about
23 s):

| Detector | Corpus | Time |
|---|---|---|
| `zagware:python` | Python 3.14 standard library, ~1M LOC | ~4.5 s (only crypto-mentioning files parsed); ~29 s if every file is parsed |
| `zagware:jvm` | 500 Java/Kotlin files, 85k LOC | 2.9 s (~3.4 s per 100k LOC) |
| `zagware:js` | 498 JS/TS files, 100k LOC | 5.5 s |
| `zagware:csharp` | 100k LOC | 3.7 s |
| `zagware:rust` | 500 files, 97k LOC | 3.9 s |
| `zagware:c` | 100k LOC | 3.3 s |
| `zagware:php` | 500 files, 108k LOC | 3.7 s |
| `zagware:ruby` | 500 files, 106k LOC | 3.5 s |
| `zagware:iac` | 487 files, 100k lines (Terraform, CloudFormation YAML/JSON) | 0.85 s |

---

## Certificates and `openssl.cnf` (CBOMkit-theia)

**Certificates.** Every X.509 certificate theia finds becomes one `certificate` asset per
location, with its public-key algorithm and size (RSA bits) or curve, its signature algorithm,
subject, issuer and validity dates. The certificate is classified by its public key for quantum
status. For classical status it takes the **worse** of its key and its signature digest, so an
RSA-2048 certificate signed with SHA-1 is broken.

**`openssl.cnf`.** The scanner reads theia's file properties for:

| Setting | Becomes |
|---|---|
| `MinProtocol`, `MaxProtocol` | A `protocol` asset (`TLS 1.0`, `TLS 1.2`, `SSL 3`…) |
| `default_md` | A hash asset |
| `Groups` (or `Curves`) | **Not yet.** The pinned theia (v1.1.2) does not report it. See below |

The scanner is ready for `Groups`: when theia reports it, each group becomes an asset
(`ML-KEM-768`, a hybrid KEM such as `X25519MLKEM768`, `ECDH-P-256`, `X25519`, `DH-2048` for
`ffdhe2048`). The groups then decide the quantum status of a TLS 1.2/1.3 asset in the same file:
resistant if any group is ML-KEM or a hybrid KEM, vulnerable otherwise. Upstream theia added the
property after v1.1.2, so with the current pin a TLS 1.2/1.3 setting's quantum status is
`unknown`. Cipher-suite strings are not classified, because theia expands `DEFAULT` into dozens
of suites.

**Not covered:** keystores (JKS, PKCS#12), certificate chains as trust decisions, private keys
inside theia's output (the `zagware:keys` detector handles key files instead).

---

## Python (`zagware:python`)

**How it reads code.** Each `*.py` file is parsed with the standard library's `ast` (never
imported or executed). Imports are resolved per scope: `import hashlib as h`,
`from cryptography.hazmat.primitives import hashes`, `from Crypto.Cipher import AES as A`, and star
imports of known modules. A matched name is rewritten to its fully-qualified form before the rules
are applied, so aliases never hide a call. A function passed by reference counts too: as an HMAC
digest (`hmac.new(k, m, hashlib.sha1)`, `digestmod=hashlib.md5`) it is HMAC-SHA-1, and anywhere
else (`hash_algo = sha256`, a default argument, an unknown call's argument) it is the hash itself.
A reference that is a value in a table under a key naming HMAC (paramiko's
`{"hmac-sha1": {"class": sha1}}`) is reported as HMAC with that digest, not as a bare hash. A hash
object that never hashes anything and is only asked for its size or name
(`os.urandom(sha1().digest_size)`) is not a use, and neither is a class named in a type check
(`isinstance(c, ec.SECP256R1)`), a comparison or an annotation. Arguments are read by position or
keyword, also through a same-file constant: a name assigned exactly once (`KEY_SIZE = 2048`,
`curve = ec.SECP384R1()`, `H = hashlib.sha256`) or a class attribute read through its class
(`RSAAlgorithm.SHA256`). `self.X` and `cls.X` are never followed (a subclass may override them).
`*args` and `**kwargs` make the argument unreadable, so its value is left unknown.

**Coverage.**

| Library | Detected | Values read |
|---|---|---|
| `hashlib` | Named constructors (called or referenced), `new(name)`, `pbkdf2_hmac`, `scrypt`, `file_digest` | Digest name |
| `hmac` | `new`, `HMAC`, `digest` | `digestmod` (name, constructor or module) |
| `ssl` | `PROTOCOL_*` constants that pin a version, `TLSVersion.*` members | Version |
| `secrets` | Every random-value function (CSPRNG inventory) | — |
| pyca `cryptography` | RSA/DSA/DH key generation, EC keys and curves (including the binary `SECT*` curves), ECDH, ECDSA, Ed25519/Ed448, X25519/X448, ML-KEM-768/1024 (`mlkem.MLKEM768PrivateKey.generate`…), `Cipher(algorithm, mode)`, cipher algorithm classes, AEADs (`AESGCM`, `AESCCM`, `AESOCB3`, `AESSIV`, `AESGCMSIV`, `ChaCha20Poly1305`), hashes (called or passed as a class: `SHA256 = hashes.SHA256`), HMAC, PBKDF2HMAC, HKDF, Scrypt, Argon2id, Fernet. RSA padding: `padding.PSS(...)` is an RSA-PSS signature, `padding.OAEP(...)` RSA encryption, and `padding.PKCS1v15()` passed to `key.sign`/`verify` an RSA-PKCS1V15 signature (to `encrypt`/`decrypt` RSA encryption). A curve class passed as an argument (`ECAlgorithm(SHA256, SECP256K1)`) is ECDSA on that curve; cipher and AEAD classes stored in a dict literal (`{"class": algorithms.AES, "mode": modes.CTR}`) are reported with the mode class next to them | `key_size`, curve objects, algorithm and mode objects, `bit_length` |
| PyCryptodome (`Crypto.*`, `Cryptodome.*`) | Block and stream ciphers and their `MODE_*`, hashes (including `Crypto.Hash.keccak`, reported as Keccak), HMAC, RSA/DSA/ECC keys, PBKDF2, scrypt, HKDF, bcrypt, `get_random_bytes` | Mode constant, key bits, curve name, `digest_bits` |
| PyNaCl | `SecretBox`, `Aead`, public-key `Box`/`SealedBox`, signing keys, `pwhash` (`argon2i`, `argon2id`, `scrypt` and `scryptsalsa208sha256`: `kdf`, `str`, `verify`), `nacl.hash`, `nacl.utils.random` | — |
| PyJWT, python-jose | `encode` (algorithm) and `decode` (each entry of `algorithms`, including `none`) | Algorithm strings |
| paramiko | RSA, DSS, ECDSA and Ed25519 key classes | `bits`, `curve` |
| pyOpenSSL | `PKey().generate_key`, `sign`/`verify` digests, `X509().sign`, `SSL.*_METHOD` and `*_VERSION` constants | Key type and bits, digest name |
| `bcrypt`, python-rsa | `hashpw`/`checkpw`/`kdf`; `rsa.newkeys` | `nbits` |

**Assumed defaults** (the library's documented behaviour when the argument is omitted):

| Call | Assumed |
|---|---|
| `jwt.encode(...)` (PyJWT, python-jose) without `algorithm` | HS256 |
| PyCryptodome `HMAC.new(key)` without `digestmod` | MD5 |
| PyCryptodome `PBKDF2` without `hmac_hash_module` | SHA-1 |
| paramiko `DSSKey.generate()` without `bits` | 1024 |
| `Fernet` | AES-128-CBC (reported as the cipher) |

**Reported as.** An EC key from `ec.generate_private_key` may serve ECDSA or ECDH. It is reported
as ECDSA, which classifies identically. PyNaCl's XChaCha20-Poly1305 is reported as
ChaCha20-Poly1305.

**Not covered.** PyCryptodome cipher key sizes (they come from the key bytes), and key sizes in a
cipher table (`"key-size": 16`). `ECC.import_key` (curve unknown). A custom `prf` passed to
PyCryptodome's PBKDF2. Crypto reached through `getattr`, `importlib`, or a variable holding a
module. RSA key sizes at `sign`/`verify` (the key is a parameter), a `PKCS1v15()` stored in a
variable before use (encryption or signature cannot be told), constants from other files, and
hand-written modular arithmetic (`pow(g, x, p)` Diffie-Hellman).

---

## Go (`zagware:go`)

**How it reads code.** `zagware-cryptoscan-go`, a stdlib-only Go program built in the image, parses
each `*.go` file with `go/parser` (never type-checked or compiled). Imports are resolved by path,
so renamed imports (`import cr "crypto/rand"`) work. A name-based scope model follows a variable
bound once to a value (`key := make([]byte, 32)`, `var k [16]byte`) to recover key lengths, and
connects a block cipher to the mode built from it in the same function.

**Coverage.**

| Package | Detected | Values read |
|---|---|---|
| `crypto/md5`, `sha1`, `sha256`, `sha512`, `sha3` | Constructors and `Sum*`; `sha3.NewLegacyKeccak256/512` as Keccak | Digest size from the function |
| `crypto/des`, `rc4`, `aes` | Cipher constructors | AES key size from a known key length |
| `crypto/cipher` | GCM, CBC, CTR, CFB, OFB over a block cipher created in the same function | Family and key size from that cipher |
| `crypto/rsa` | Key generation, PKCS#1 v1.5 and PSS signatures (mode `pkcs1v15` / `pss`, from the function name), OAEP/PKCS#1 encryption | Modulus bits for `GenerateKey` |
| `crypto/ecdsa`, `crypto/elliptic` | Key generation, signatures, `elliptic.P*` curves | Curve |
| `crypto/ecdh` | `P256`, `P384`, `P521`, `X25519` | Curve |
| `crypto/ed25519`, `crypto/dsa` | Keys and signatures | DSA size from the `dsa.L*N*` constant |
| `crypto/hmac`, `crypto/pbkdf2`, `crypto/hkdf` | HMAC, PBKDF2, HKDF | The hash argument: a constructor (`sha256.New`) or a `crypto.Hash` value's constructor (`crypto.SHA256.New`) |
| `crypto` | A `crypto.Hash` constant passed as a value: a call argument (`rsa.SignPSS(r, k, crypto.SHA256, …)`) or a composite-literal element (`&SigningMethodHMAC{"HS256", crypto.SHA256}`, a map literal's values) | The digest |
| `crypto/mlkem`, `crypto/mldsa`, `crypto/hpke`, `filippo.io/hpke` | ML-KEM-768/1024 constructors and the `EncapsulationKey768`/`DecapsulationKey768` (and 1024) types wherever they are named (parameters, fields, variables), ML-DSA parameter sets, HPKE KEMs (pure, hybrid, and `DHKEM(curve)` as ECDH or X25519), AEADs and KDFs | Parameter set, DHKEM curve |
| `crypto/rand` | `Read`, `Int`, `Prime`, `Text`, `Reader` (CSPRNG inventory) | — |
| `crypto/tls` | `tls.Config{MinVersion, MaxVersion, CipherSuites, CurvePreferences}`, and the same fields assigned later (`cfg.MinVersion = tls.VersionTLS10`) | `tls.Version*` constants in those fields only, never in comparisons; RC4 and 3DES suites; classical, pure ML-KEM and hybrid ML-KEM groups |
| `golang.org/x/crypto` | md4, ripemd160, blowfish, cast5, twofish, salsa20, chacha20, chacha20poly1305, curve25519, bcrypt, scrypt, argon2, pbkdf2, hkdf, blake2b/2s, sha3 (legacy Keccak as Keccak), nacl box/secretbox/sign, ed25519 | As for the stdlib equivalents |

**Not covered.** Crypto behind interfaces, function values or reflection. Values computed at run
time. A `crypto.Hash` constant in a comparison, a `switch` case, a map key or a plain assignment
(`h := crypto.SHA256`), or used through a struct field (`m.Hash`). The hybrid KEM behind
`hpke.NewHybridPublicKey(pq, t)`, which depends on the key types. A `DHKEM` whose curve is not a
`crypto/ecdh` call or symbol in the same function. `crypto/mldsa` is Go 1.27+ and the rules are
ready for it, but the pinned toolchain (Go 1.26) does not ship it.

**Known false positive.** Matching is name-based: a local variable that shadows an imported crypto
package name (`md5 := ...; md5.New()`) is still matched.

---

## Key files (`zagware:keys`)

The same Go program checks **every** file (not only `*.go`) for key material, and reports one
`related-crypto-material` asset per key: algorithm, size or curve, and whether it is a private or
public key. Key bytes, comments and fingerprints are never emitted.

| Format | Reported |
|---|---|
| PEM `PRIVATE KEY` (PKCS#8, unencrypted) | Algorithm from its AlgorithmIdentifier, size or curve |
| PEM `RSA PRIVATE KEY` (PKCS#1), `EC PRIVATE KEY` (SEC 1), `DSA PRIVATE KEY` | RSA modulus bits, EC curve, DSA prime bits |
| `openssh-key-v1` private keys | Algorithm from the unencrypted public-key header, so passphrase-protected keys are still identified |
| PEM `PUBLIC KEY` (PKIX), `RSA PUBLIC KEY` (PKCS#1) | Algorithm and size or curve |
| OpenSSH public key lines (`authorized_keys`, `*.pub`, `known_hosts`) | `ssh-rsa`, `ssh-dss`, `ssh-ed25519`, `ssh-ed448`, `ecdsa-sha2-nistp256/384/521`, and the `sk-` security-key variants |

An OpenSSH line must carry the whole key: a line that names a type but whose key is cut short (a
test fixture's `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGb9`) is not a key. A key continued on the
next line of a string literal (`…hr8Q\`) is reported from its type alone, without an RSA or DSA
size. Encrypted PEM keys (`ENCRYPTED PRIVATE KEY`, `Proc-Type: 4,ENCRYPTED`) are skipped: their
DER is ciphertext. `CERTIFICATE` blocks are left to theia. Committing a private key is also a
secret, which the Secrets engine (betterleaks) reports separately. Not covered: `DH PARAMETERS`
blocks (`dhparam.pem`), and TLS settings in web-server configuration (nginx `ssl_protocols`,
`ssl_ciphers`; Apache `SSLProtocol`).

---

## Java and Kotlin (`zagware:jvm`)

**How it reads code.** Each file is tokenized by `zagware_cbom.clike`, which understands
comments (Kotlin block comments nest), string literals, Java text blocks, Kotlin raw strings and
Kotlin string templates. A class name only matches if the file imports it (explicitly, through a
wildcard such as `import javax.crypto.*`, or with a Kotlin `import … as` alias), or if it is
written fully qualified in place. So `Cipher.getInstance("DES")` in a file without the import is
not reported, and neither is an unrelated `Calendar.getInstance()`. Kotlin constructor calls
(no `new`) are recognised.

**JCA: `getInstance` names.**

| Class | Reported | Notes |
|---|---|---|
| `Cipher` | Family, key size and mode from the transformation `ALG[/MODE[/PADDING]]` | See below |
| `MessageDigest` | The digest | |
| `Mac` | HMAC with the digest (`HmacSHA256` → HMAC SHA-256) | |
| `Signature` | The key algorithm **and** the digest, as two assets | `SHA1withRSA` → RSA-PKCS1V15 + SHA-1; `RSASSA-PSS`, `SHA256withRSA/PSS` and `…withRSAandMGF1` → RSA-PSS. Bare schemes: `Ed25519`, `ML-DSA-65` |
| `KeyPairGenerator` | The key algorithm, sized from `initialize(n)` or a parameter spec | See key sizes |
| `KeyGenerator` | The symmetric algorithm, sized from `init(n)` | |
| `KeyAgreement` | DH, ECDH, XDH, X25519, X448 | |
| `SecretKeyFactory` | `PBKDF2WithHmac*` (PBKDF2 with the HMAC digest), DES, DESede | `PBEWith*` as below |
| `KeyFactory` | The key algorithm, size unknown | |
| `KEM` | ML-KEM (JDK 24+) | |
| `SSLContext` | A pinned protocol version | `TLS`, `DTLS` and `Default` pin nothing and are not reported |
| `SecureRandom` | CSPRNG inventory: `new SecureRandom()`, `getInstance(…)`, `getInstanceStrong()` | |

**Cipher transformations.** Matching is case-insensitive and ignores punctuation.

| Transformation | Reported as | Classified |
|---|---|---|
| `AES/ECB/PKCS5Padding` | AES, mode `ecb` | broken (ECB) |
| `AES` (no mode) | AES, mode `ecb`: SunJCE's default for `"AES"` is `AES/ECB/PKCS5Padding` | broken |
| `AES_256/GCM/NoPadding` | AES-256-GCM | acceptable, quantum-resistant |
| `AES/GCM/NoPadding` | AES-GCM, size unknown (the key size is not in the call) | acceptable, quantum unknown |
| `RSA/ECB/OAEPWithSHA-256AndMGF1Padding` | RSA, **no mode**: the `ECB` in an RSA transformation means nothing | acceptable, quantum-vulnerable |
| `DESede/CBC/PKCS5Padding` | 3DES-CBC | broken |
| `PBEWithMD5AndDES` | Two assets: DES-CBC and MD5 | broken |
| `PBEWithHmacSHA256AndAES_256` | Two assets: AES-256-CBC and PBKDF2 (HMAC SHA-256) | acceptable |

Also recognised: `DES`, `RC2`, `RC4`/`ARCFOUR`, `Blowfish`, `CAST5`, `Twofish`, `ChaCha20`,
`ChaCha20-Poly1305`, the `AESWrap`/`DESedeWrap` key-wrap names, and the modes CBC, CFB, OFB, CTR,
CTS, PCBC, XTS, KW, KWP, GCM, CCM, EAX, OCB and GCM-SIV (authenticated modes make the primitive
`ae`).

**Key sizes.** The size is attached to the `getInstance` line when it can be found:

- `kpg.initialize(1024)` or `kg.init(256)` on the variable the generator was assigned to, later
  in the same file;
- `initialize(new RSAKeyGenParameterSpec(3072, …))` or `initialize(new ECGenParameterSpec("secp384r1"))`;
- Kotlin scope functions on the call: `KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }`
  (also `also`, `run`, and `let` with the implicit `it`).

A parameter spec that no `initialize` consumes is reported on its own. An EC curve is reported as
ECDSA (same classification as ECDH). `secp256r1` and `prime256v1` are both `P-256`.

**Protocols.** `setEnabledProtocols(new String[]{…})`, `setProtocols(…)`, Kotlin
`enabledProtocols = arrayOf(…)`, and `System.setProperty` of `jdk.tls.client.protocols`,
`jdk.tls.server.protocols` or `https.protocols` report one protocol asset per listed version.

**BouncyCastle** (only in files importing `org.bouncycastle`): lightweight-API digests (`SHA1Digest`,
`MD5Digest`, `SHA3Digest(256)`…), engines (`AESEngine`, `DESedeEngine`, `RC4Engine`,
`BlowfishEngine`, `ChaCha7539Engine`…), with the mode taken from a wrapper built directly around
the engine (`new CBCBlockCipher(new AESEngine())`, `GCMBlockCipher.newInstance(AESEngine.newInstance())`).
Also public-key and post-quantum generators, signers, agreements and KEMs (RSA, DSA, ECDSA, DH,
ECDH, Ed25519/Ed448, X25519/X448, ElGamal, ML-KEM/Kyber, ML-DSA/Dilithium, SLH-DSA/SPHINCS+), and
`HMac`, `PKCS5S2ParametersGenerator` (PBKDF2), `HKDFBytesGenerator`, `Argon2BytesGenerator`,
`SCrypt` and `BCrypt`. A digest passed into `HMac`, HKDF or PBKDF2 becomes their parameter and is
not reported again.

**Values that are not literals at the call.** A `static final` field or local assigned once to a
literal, another such constant, or a `+` concatenation of those (`"HmacSHA" + BITS`) is followed,
in any declaration order. A JCA name handed to a constructor of the project's own classes (`new
RSAAlgorithm("RS256", "SHA256withRSA", …)`, `this(…)`, `super(…)`, a capitalised Kotlin call) is
reported where it is written (rule ZCB-JV-0026), because it reaches `getInstance` in another file.
Only whole names count there: `<DIGEST>with<KEYALG>` with both halves known, `Hmac<DIGEST>`,
`ALG/MODE/PADDING`, and the distinctive `RSASSA-PSS` and `AESWrap*`. Plain names such as `"RSA"`
or `"AES"` are too common in other strings and are not reported from constructors.

**Non-security hashing.** A `MessageDigest.getInstance("MD5" | "SHA-1")` digest used only as a
cache key, ETag, checksum or dedupe key is marked as likely non-security use (see
[classification.md](classification.md#non-security-hashing-heuristic)).

**Assumed defaults.** A block cipher with no mode is ECB (as above). `PKCS5S2ParametersGenerator()`
uses SHA-1. `XDH` generates X25519. `<DIGEST>withRSA` is PKCS#1 v1.5.

**Not covered.** Camellia, SEED, ARIA, SM4, ECIES, DHKEM and Keccak engines (no family in the
classification vocabulary). The OAEP digest (`OAEPWithSHA-1…` would otherwise read as a broken
SHA-1, which it is not in OAEP). Key sizes in BouncyCastle `*GenerationParameters`.
`Security.setProperty` overrides of the JDK policy. OkHttp's `TlsVersion`, Spring Security and
other frameworks' configuration. A Kotlin `.let { g -> g.initialize(…) }` with a named lambda
parameter. `XDH` with `initialize(448)` is still reported as X25519.

---

## JDK security policy (`java.security`)

Files named `java.security`, or ending in `.security`, are read as `java.util.Properties` (line
continuations, `#`/`!` comments, `=`/`:` separators). They say what a JDK **permits**, so the
detector reports weak entries that are *missing* from a disabled list:

| Property | Reported when **not** listed |
|---|---|
| `jdk.tls.disabledAlgorithms` | `SSLv3`, `TLSv1`, `TLSv1.1`, `DTLSv1.0` (protocols); `RC4`, `DES`, `3DES_EDE_CBC`, `MD5withRSA` (as MD5) |
| `jdk.certpath.disabledAlgorithms` | `MD2`, `MD5`, `SHA1` (as certificate digests) |
| `jdk.tls.legacyAlgorithms` | Weak entries listed here that `jdk.tls.disabledAlgorithms` does not disable, since the JDK still negotiates them as a last resort |

- An entry with constraints counts as listed: `SHA1 jdkCA & usage TLSServer` disables SHA1 for the
  check.
- **A property absent from the file reports nothing.** The file may be a partial override
  (`-Djava.security.properties=…`), and the JDK's own defaults then apply.
- Each asset is reported on the property's first line.

Example: the JDK 8 style policy
`jdk.tls.disabledAlgorithms=SSLv3, RC4, DES, MD5withRSA, DH keySize < 1024, EC keySize < 224, 3DES_EDE_CBC, anon, NULL`
reports TLS 1.0, TLS 1.1 and DTLS 1.0 as permitted (all HIGH).

---

## JavaScript and TypeScript (`zagware:js`)

**How it reads code.** Each file is tokenized by `zagware_cbom.clike` in JS mode, which also reads
TypeScript, JSX and TSX: it understands comments, template literals (interpolated ones are never
literals), and regex literals versus division. Type annotations, generics (`jwtVerify<Payload>(…)`)
and `as const` do not get in the way. `*.d.ts` declaration files and minified `*.min.js` /
`*.min.mjs` / `*.min.cjs` files are skipped.

**Bindings.** Each file's module bindings are resolved before matching:

| Form | Example |
|---|---|
| CommonJS | `const crypto = require('node:crypto')`, `const { createHash, subtle: s } = require('crypto')`, `require('crypto').createHash(…)` |
| ES modules | `import crypto from 'crypto'`, `import * as c from 'node:crypto'`, `import { createHash as h } from 'crypto'`, `import jwt, { verify } from 'jsonwebtoken'`, dynamic `import('crypto')` |
| TypeScript | `import crypto = require('crypto')`; type-only imports bind nothing |
| Globals | `crypto`, `window.crypto`, `globalThis.crypto`, `self.crypto`, `global.crypto`, unless the file declares or imports that name itself (`const crypto = makeCrypto()`; bindings are per file, not per function). A function parameter named `crypto` does not count: it is nearly always a WebCrypto object passed in, so `crypto.subtle.digest('SHA-1', …)` on it is reported. `crypto.subtle` and `crypto.webcrypto.subtle` are WebCrypto |
| Keccak and SHA-3 packages | `js-sha3`, `@noble/hashes/sha3`, `ethereum-cryptography/keccak`, `ethers.keccak256`: `keccak*` as Keccak, `sha3_*` as SHA-3. crypto-js `SHA3` is Keccak too (512 bits unless `outputLength` says otherwise) |
| Subpath modules | `crypto-js/md5`, `crypto-js/hmac-sha1`, `crypto-js/sha256`… as their CryptoJS function |

A call on a receiver that is not a crypto binding (`foo.createHash('md5')`, `theme.subtle.digest`)
is not reported. Builder chains such as `new SignJWT(…).setIssuedAt().setProtectedHeader({ alg })`
are followed through methods that return their receiver.

**Coverage.**

| Library | Detected | Values read |
|---|---|---|
| Node `crypto` | `createHash`/`hash`, `createHmac`, `createCipheriv`/`createDecipheriv` (and the deprecated `createCipher`), `generateKeyPair(Sync)`, `generateKey(Sync)`, `createSign`/`createVerify`/`sign`/`verify`, `pbkdf2(Sync)`, `scrypt(Sync)`, `hkdf(Sync)`, `createECDH`, `createDiffieHellman`, `getDiffieHellman`/`createDiffieHellmanGroup`, and `randomBytes`/`randomInt`/`randomUUID`/`randomFill`/`getRandomValues` (CSPRNG) | OpenSSL digest and cipher names (`aes-128-ecb`, `aes256`, `des-ede3-cbc`, `bf-cbc`, `chacha20-poly1305`, `id-aes128-GCM`…); `modulusLength`, `namedCurve`, `primeLength`, `group`, `hashAlgorithm`; AES `length`; MODP group sizes |
| TLS (`tls`, `https`, `http2`) | `minVersion`/`maxVersion: 'TLSv1'`…, `secureProtocol: 'TLSv1_method'`…, and assignments to `tls.DEFAULT_MIN_VERSION`/`DEFAULT_MAX_VERSION` | Version strings |
| WebCrypto `subtle` | `digest`, `generateKey`, `importKey`, `encrypt`, `decrypt`, `sign`, `verify`, `deriveKey`, `deriveBits`, `wrapKey`, `unwrapKey`, with the algorithm as a string or object | `name` (RSA-OAEP, RSASSA-PKCS1-v1_5 as RSA-PKCS1V15, RSA-PSS, ECDSA, ECDH, Ed25519, Ed448, X25519, X448, AES-GCM/CBC/CTR/KW, HMAC, PBKDF2, HKDF), `modulusLength`, `namedCurve`, `length`, `hash` (as a string or `{ name }`). `deriveBits`/`deriveKey` with a `public` member is ECDH (X25519/X448 when the name says so) |
| `jsonwebtoken` | `sign` (`algorithm`), `verify` (each entry of `algorithms`, including `none`) | Algorithm strings |
| `jose` | `SignJWT`/`CompactSign`/`FlattenedSign` `.setProtectedHeader({ alg })`, `jwtVerify`/`compactVerify`/`flattenedVerify`/`generalVerify` `algorithms`, `generateKeyPair`/`generateSecret` | `alg`, `modulusLength`, `crv` |
| `node-forge` | `forge.md.*.create()`, `forge.hmac.create().start(md, …)`, `forge.cipher.createCipher`/`createDecipher`, `forge.pki.rsa.generateKeyPair`, Ed25519 keys, `forge.random.getBytes`, `forge.pkcs5.pbkdf2` | Digest and cipher names, `bits` |
| `crypto-js` | `CryptoJS.MD5`/`SHA1`/`SHA256`/`SHA3`/`RIPEMD160`…, `Hmac*`, `AES`/`DES`/`TripleDES`/`RC4`/`Blowfish` `.encrypt`/`.decrypt`, `PBKDF2` | `mode: CryptoJS.mode.ECB` (default CBC), `hasher`, SHA3 `outputLength` |
| `bcrypt`, `bcryptjs` | `hash`, `hashSync`, `genSalt`, `genSaltSync`, `compare`, `compareSync` | — |
| Node key objects | `createPrivateKey`/`createPublicKey({ key, format, type })` with `type: 'pkcs1'` (RSA) or `'sec1'` (EC) | A bare key, `spki`/`pkcs8` and `createSecretKey` carry no algorithm and are not reported |

**Algorithm tables.** WebCrypto algorithm objects written outside a `subtle.*` call (`{ name:
'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }` in a `switch`, an object table or a function's return) are
reported where they are written (ZCB-JS-0040, with their `hash` as ZCB-JS-0041). Such an object
needs a WebCrypto `name` and at least one algorithm parameter member, so other objects with a
`name` are never read. Within a file, a `let` filled by a `switch`, a function returning algorithm
objects or names, an object table indexed by the algorithm, and a ternary of literals all reach
the call that uses them, which reports each possible value. Values never cross files.

**Non-security hashing.** A `createHash('md5' | 'sha1')` or `crypto.hash('md5' | 'sha1', …)`
digest used only as a cache key, ETag, checksum or dedupe key is marked as likely non-security use
(see [classification.md](classification.md#non-security-hashing-heuristic)).

TLS option keys are only reported in files that load `tls`, `https` or `http2`, or call
`createSecureContext`, `createServer`, `createSecureServer`, `connect` or `Agent`, and only when
the value is a TLS version (so `{ minVersion: '1.2.3' }` in a semver config is ignored).

**Assumed defaults.**

| Call | Assumed |
|---|---|
| `jwt.sign(…)` (jsonwebtoken) without `algorithm` | HS256 |
| `jose.generateKeyPair('RS256')` without `modulusLength` | 2048 |
| `forge.pkcs5.pbkdf2(…)` without `md` | SHA-1 |
| crypto-js ciphers without `mode` | CBC |
| crypto-js `PBKDF2` without `hasher` | unknown: the default changed from SHA-1 to SHA-256 in crypto-js 4.2 |
| `generateKeyPair('ec', …)` | ECDSA (same classification as ECDH) |

**Not covered.** Rabbit, Camellia, ARIA, SEED, IDEA and SM4 (no family in the vocabulary).
crypto-js `EvpKDF`, `algo.X.createEncryptor` and `algo.HMAC.create`. The old `forge.aes.*` and
`forge.rc2.*` APIs. JWE key-management and content-encryption algorithms (only JWS `alg`). Node's
`mgf1HashAlgorithm` and DSA `divisorLength` options. The `argon2` npm package. Algorithm objects
built from runtime values (`{ name: key.algorithm.name }` is only ECDH when it has a `public`
member). Browser crypto libraries other than those listed (e.g. `tweetnacl`, `@noble/*`, `sjcl`).

Committed bundles (`dist/`, `build/`, vendored `*.js`) are scanned like source unless they are
minified with a `.min.*` name. Exclude them with `ZAGWARE_EXCLUDE_PATHS` if they add noise.

---

## C# and .NET (`zagware:csharp`)

**How it reads code.** `*.cs` files are tokenized by `lex_csharp` (verbatim `@""`, interpolated
`$""`, raw `"""…"""` strings, char literals; `#` preprocessor lines skipped). Generated files
(`*.Designer.cs`, `*.g.cs`, `*.g.i.cs`) are skipped. A type only matches when its namespace is
imported (`using`, `using static`, `using X = …`, a `global using` anywhere in the tree, a `<Using>`
item in a `*.csproj` or `Directory.Build.props`, or an enclosing namespace), or when it is written
fully qualified. A type the file declares itself (a project class called `MD5`) shadows the import.

**Coverage.**

| Area | Detected | Values read |
|---|---|---|
| Hashes | `MD5`/`SHA1`/`SHA256`/`SHA384`/`SHA512`/`SHA3_*`/`Shake*`/`RIPEMD160` `.Create()`, `.HashData()`, `new *CryptoServiceProvider`/`*Managed` | Digest from the class |
| HMAC | `new HMACMD5`/`HMACSHA1`/`HMACSHA256`…, static `HashData` | Digest from the class |
| Symmetric | `Aes`/`DES`/`TripleDES`/`RC2`/`Rijndael` `.Create()`, `new *CryptoServiceProvider`/`*Managed`/`*Cng`; `AesGcm`, `AesCcm`, `ChaCha20Poly1305` | `.Mode = CipherMode.ECB` and `.KeySize = 128` on the same variable (or a parameter or field of that type), `EncryptEcb`/`EncryptCbc`… one-shot calls, object initializers. Default mode CBC |
| Public key | `RSA`/`DSA` `.Create(bits)`, `new RSACryptoServiceProvider(bits)`, `RSACng`, `RSAOpenSsl`; `ECDsa`/`ECDiffieHellman` `.Create(ECCurve.NamedCurves.nistP384)` | Key size, `.KeySize =`, named curve |
| KDFs, random | `Rfc2898DeriveBytes` (SHA-1 unless a `HashAlgorithmName` is given), `Rfc2898DeriveBytes.Pbkdf2`, `PasswordDeriveBytes`, `HKDF`; `RandomNumberGenerator`, `RNGCryptoServiceProvider` | `HashAlgorithmName` argument |
| Post-quantum (.NET 10) | `MLKem`, `MLDsa`, `SlhDsa` `.GenerateKey(…)` / `.Import*(…)` | Parameter set |
| TLS | `SslProtocols.Ssl2/Ssl3/Tls/Tls11/Tls12/Tls13`, `SecurityProtocolType.*` wherever referenced (each flag of an `\|` combination) | Version |
| Digest names | `HashAlgorithmName.MD5`/`SHA1`… passed to `SignData`, `VerifyData`…; `IncrementalHash.CreateHash`/`CreateHMAC`, `CryptographicOperations.HashData`/`HmacData`, `HKDF.*` | Digest |
| Signatures | `RSASignaturePadding.Pkcs1`/`.Pss` passed to a call (an RSA signature with its padding: `RSA-PKCS1V15`, `RSA-PSS`); `SignData`/`VerifyData`/`SignHash`/`VerifyHash` on an `RSA`, `DSA` or `ECDsa` key whose type the same file shows: a field, property, parameter or local of that type, a cast `((ECDsa)k)`, `cert.GetECDsaPrivateKey()` (in place or through `var`), or a member inherited from a single key-typed generic base (`class X : CertificateAlgorithm<ECDsa>`) | Key family; padding from the padding argument (`RSACryptoServiceProvider`: PKCS#1 v1.5, see below) |
| Algorithms by name | `CryptoConfig.CreateFromName("…")`, `HashAlgorithm.Create("…")`, `SymmetricAlgorithm.Create("…")`, `HMAC.Create("…")`, legacy `SetHashAlgorithm("SHA1")` | The literal name |
| JWT | `SecurityAlgorithms.*` (signing and encryption credentials), `ValidAlgorithms` containing `"none"` | Algorithm |
| BouncyCastle .NET | Digests, engines (mode from a wrapper such as `GcmBlockCipher`), signers, generators, PQC, `HMac`, KDFs; `CipherUtilities.GetCipher("…")` and `SignerUtilities.GetSigner("…")` names | As in the JVM detector |

**Assumed defaults.** `RSACryptoServiceProvider()` without a size: 1024-bit (likewise `DSACryptoServiceProvider()`). `Rfc2898DeriveBytes` and `PasswordDeriveBytes` without a digest: SHA-1. A `SymmetricAlgorithm` with no mode set: CBC. `SignData`/`VerifyData`/`SignHash`/`VerifyHash` on a key proven to be `RSACryptoServiceProvider` (declared, or cast as `((RSACryptoServiceProvider)k)`): PKCS#1 v1.5, the only signature padding that class supports. A plain `RSA` key without a padding argument gets no padding.

**Non-security hashing.** An MD5 or SHA-1 digest from `MD5.Create()`/`SHA1.Create()`, `.HashData()`,
`new *CryptoServiceProvider()` or `IncrementalHash.CreateHash(HashAlgorithmName.MD5)` is marked
likely non-security (shown at INFO) when its value only reaches cache-key, ETag, checksum or dedupe
sinks (`response.ETag = …`, `_cache.Set(key, …)`, `string GetCacheKey(…) => …`), following
`ComputeHash`, `Convert.ToHexString`/`ToBase64String` and local names, with the credential veto
([classification.md](classification.md#non-security-hashing-heuristic)). An MD5 turned into a
`Guid` identifier or file name is not a sink and keeps its severity.

**Not covered.** Algorithm names that are not literals, the OAEP digest, `SymmetricAlgorithm`
variables whose concrete type is not visible, and `X509Certificate2` loading (certificates are
theia's). A `SignData` on a receiver whose type is not in the file (a property of another object,
a method's return value, a type declared in another file) is not reported unless an
`RSASignaturePadding` argument proves RSA; the key size at a sign call is not visible.

---

## Rust (`zagware:rust`)

**How it reads code.** `*.rs` files are tokenized by `lex_rust` (nested comments, raw strings
`r#"…"#`, byte strings, char literals versus lifetimes, number suffixes). Paths resolve through
`use` trees (nested braces, `self`, `as`, globs), `extern crate … as`, and crate names written in
place, with crate-name hyphens as underscores (`md-5` → `md5`). A `reexports` map rewrites
re-exported paths (`aws_lc_rs` → `ring`, rustls provider modules both built in
(`rustls::crypto::ring::…`) and as the `rustls-ring` / `rustls-aws-lc-rs` crates, so
`use rustls_aws_lc_rs as provider; provider::cipher_suite::…` resolves, `aes_gcm::aes` → `aes`). Local
`struct`/`enum`/`type`/`mod` names shadow glob imports; `crate::`, `self::` and `super::` paths
never match. `target/` is not special: exclude it with `ZAGWARE_EXCLUDE_PATHS` if it is committed.

**Coverage.**

| Crate | Detected | Values read |
|---|---|---|
| `ring` (and `aws-lc-rs`) | `digest::*` (incl. `SHA1_FOR_LEGACY_USE_ONLY`), `hmac::*`, `aead::*`, `agreement::*`, `signature::*`, `pbkdf2::*`, `hkdf::*`, `rand::SystemRandom`; `aws_lc_rs::kem::ML_KEM_512/768/1024` | From the constant; `RSA_PKCS1_<min>_8192_*` reports the minimum modulus |
| `rustls` | `version::TLS12`/`TLS13` only as arguments of `with_protocol_versions` / `builder_with_protocol_versions` (directly, or through a local `const`, `static` or `let` slice passed whole), cipher suites, key-exchange groups incl. `X25519MLKEM768` and `MLKEM768`/`MLKEM1024`, and the post-quantum `NamedGroup` variants (`NamedGroup::X25519MLKEM768`, `secp256r1MLKEM768`, `MLKEM768`…) | Version, group |
| RustCrypto | `md5`/`md-5`, `sha1`, `sha2`, `sha3` (`Keccak*` as Keccak), `tiny-keccak`, `blake2`, `ripemd`, `hmac`, `aes`, `aes-gcm`, `chacha20poly1305`, `des`, `rc4`, `blowfish`, `ecb`/`cbc`/`ctr`/`cfb`/`ofb` wrappers, `rsa`, `p256`/`p384`/`p521`/`k256`, `ed25519-dalek`, `x25519-dalek`, `pbkdf2`, `argon2`, `scrypt`, `bcrypt`, `ml-kem`, `ml-dsa` | Generic arguments carry the algorithm (`Hmac<Sha1>`, `ecb::Encryptor<Aes128>`, `pbkdf2_hmac::<Sha256>`); RSA bits from literals or `const` |
| `openssl` | `MessageDigest::md5()`…, `symm::Cipher::des_ede3_cbc()`…, `Rsa::generate(bits)`, `SslVersion::*` in `set_min_proto_version`/`set_max_proto_version` | Bits, version |
| `native-tls` | `Protocol::*` in `min_protocol_version`/`max_protocol_version` | Version |
| `jsonwebtoken` | `Algorithm::*`, `Header::default()` and `Validation::default()` (HS256) | Algorithm |
| Random | `rand::rngs::OsRng`, `thread_rng`/`rng`, `getrandom` (CSPRNG) | — |

**Not covered.** Camellia, SM4, ChaCha8/12, BLAKE3 and other algorithms outside the vocabulary;
openssl cipher-list strings; traits and generic parameters (`D: Digest`); macro expansion (a provider
module generated by a macro); re-exports through the project's own modules (`use crate::prelude::*`,
`use super::provider`); rustls's own definitions of `TLS12`/`TLS13` and of its groups and suites
inside the provider crates (crate-local paths); classical `NamedGroup` variants (wire-codec values);
the `boring`, `sodiumoxide`, `orion` and `mbedtls` crates' APIs (they are in the
[dependency inventory](#dependencies-zagwaredeps) instead).

---

## C, C++ and Objective-C (`zagware:c`)

**How it reads code.** Files are tokenized by `lex_c` (comments, prefixed and raw `R"d(…)d"`
strings, char literals, digit separators). The preprocessor is not run: `#include` lines are
recorded, and an object-like `#define NAME literal` is kept as a constant. `#if 0` blocks are read
as code.

**Library gating.** C has no imports, so each library's rules only apply in a file that includes
one of its headers, directly or through headers of the scanned tree that include it (a project
header that includes `<openssl/ssl.h>` counts):

| Library | Headers |
|---|---|
| OpenSSL, LibreSSL, BoringSSL, wolfSSL's OpenSSL layer | `openssl/…`, `wolfssl/openssl/…` |
| libsodium | `sodium.h`, `sodium/…` |
| Mbed TLS 2.x/3.x | `mbedtls/…` |
| Windows CNG | `bcrypt.h`, `ncrypt.h` |
| Windows CryptoAPI | `wincrypt.h`, `windows.h` |
| Apple CommonCrypto, Security framework | `CommonCrypto/…`, `Security/…` |

A name must be called to count: a declaration (`int MD5(…);`), a member access (`obj.MD5(…)`,
`p->MD5(…)`) or another namespace (`ns::MD5(…)`) is not a match.

**Coverage.**

| Library | Detected | Values read |
|---|---|---|
| OpenSSL | EVP digests and ciphers by function (`EVP_md5()`, `EVP_des_ede3_cbc()`, `EVP_aes_128_ecb()`…, table- and pattern-driven) and by name (`EVP_get_digestbyname`, `EVP_get_cipherbyname`, `EVP_MD_fetch`, `EVP_CIPHER_fetch`); legacy `MD5()`, `SHA1()`, `DES_*`, `RC4_*`, `BF_*`; `RSA_generate_key(_ex)`, `EVP_PKEY_CTX_set_rsa_keygen_bits`, `EVP_RSA_gen`, `EVP_PKEY_Q_keygen`; `EC_KEY_new_by_curve_name(NID_…)`, `EVP_EC_gen`; `DH_generate_parameters_ex`; Ed25519/X25519 key ids; ML-KEM/ML-DSA by name (OpenSSL 3.5); `PKCS5_PBKDF2_HMAC`, `HMAC(EVP_…)`; `RAND_bytes`; key agreement: `ECDH_compute_key`, and `EVP_PKEY_derive` with the file's one key-agreement family (ECDH, DH, X25519 or X448) | Bits, NID or curve name, the `EVP_MD` argument |
| OpenSSL TLS | `SSLv3_method`, `TLSv1_method`… (and client/server variants), `SSL_CTX_set_min/max_proto_version` with `TLS1_VERSION`…, `SSL_CTX_set1_groups_list("X25519MLKEM768:…")`, RC4/3DES/NULL/EXPORT tokens in `SSL_CTX_set_cipher_list` | Version, groups |
| libsodium | `crypto_secretbox_*`, `crypto_box_*`, `crypto_sign_*`, AEADs, `crypto_pwhash*`, `crypto_generichash*`, `crypto_hash_sha*`, `crypto_auth*`, `crypto_kx_*`, `crypto_kdf_hkdf_*`, `crypto_stream*`, `randombytes_*` | From the function |
| Mbed TLS | Digest and cipher modules, `mbedtls_md_info_from_type`/`_string`, `mbedtls_cipher_info_from_type`, HMAC, HKDF, PBKDF2, `mbedtls_rsa_gen_key`, EC keys and ECDH by curve, `mbedtls_ssl_conf_min/max_tls_version` (3.x) and `_version` (2.x), DRBGs | Bits, curve, mode, version |
| Windows CNG, CryptoAPI | `BCryptOpenAlgorithmProvider(…, BCRYPT_*_ALGORITHM, …)`, `CryptCreateHash`/`CryptGenKey`/`CryptDeriveKey(…, CALG_*, …)`, `BCryptGenRandom`, `CryptGenRandom` | The algorithm constant |
| Apple CommonCrypto, Security | `CC_MD5`/`CC_SHA1`…, `CCCrypt`/`CCCryptorCreate*`, `CCKeyDerivationPBKDF`, `CCHmac`, `SecRandomCopyBytes`, `CCRandomGenerateBytes` | Algorithm, mode, PRF |

**EC keys: ECDSA or ECDH.** An EC key (`EC_KEY_new_by_curve_name`, `EC_GROUP_new_by_curve_name`,
`EVP_EC_gen`, an `"EC"` / `EVP_PKEY_EC` key type, Mbed TLS EC keys) is reported as ECDSA, unless it is
used for key agreement: a key-agreement call (`SSL_CTX_set_tmp_ecdh`, `EVP_PKEY_derive`,
`ECDH_compute_key`, `mbedtls_ecdh_compute_shared`…) in the same function, or anywhere in a file
that makes no signature call (`X509_sign`, `EVP_DigestSign*`, `EVP_PKEY_sign`, `ECDSA_sign`…). Then
it is ECDH.

**Not covered.** Algorithms chosen through function pointers or tables built at run time, macros
that expand to crypto calls, conditional compilation, and values defined in another file (a
default curve `#define`d in a project header).

---

## PHP (`zagware:php`)

**How it reads code.** Only code between `<?php` / `<?=` and `?>` is tokenized by `lex_php`;
inline HTML is not code, and a `*.inc` file without `<?php` has none. Interpolating strings and
heredocs are templates; nowdocs and single-quoted strings are literals. Global functions match
case-insensitively, with or without a leading `\`, through `use function` aliases and from inside a
namespace, unless the same file declares a function of that name. Classes resolve through `use`
(grouped and aliased) and the current namespace. A `$variable` assigned once in the file to a
literal counts as that literal, unless the file uses `$$`, `extract()` or `parse_str()`. A
WordPress `$x = apply_filters('hook', DEFAULT)` counts as `DEFAULT`, unless the file defines its own
`apply_filters`.

**Algorithm tables.** A class property or constant declared once as an array literal and never
written (`static::$supported_algs = ['RS256' => ['openssl', 'SHA256'], …]`) is followed when a
function reads a row into a variable (`list($function, $algorithm) = static::$supported_algs[$alg]`)
and passes it to a crypto call. Inside a `switch` on a sibling of that `list(…)` (`case 'openssl':`),
only the rows with that value reach the call. The digest is reported from the row values; for
`openssl_sign`/`openssl_verify`, the rows' JWS keys (`RS256`, `ES384`…) also name the signature
algorithm (ZCB-PHP-0058). A `crypt()` salt built by a same-file helper that starts from a literal
(`$out = '$2a$'; … return $out;`) counts as that prefix.

**Coverage.**

| Area | Detected | Values read |
|---|---|---|
| Hashes | `md5()`, `sha1()`, `md5_file`, `sha1_file`; `hash()`, `hash_init()`, `hash_file()`, `hash_hmac()`, `hash_hmac_file()`, `hash_pbkdf2()` | Algorithm names (`md5`, `sha1`, `sha256`, `sha3-256`, `ripemd160`…) |
| OpenSSL | `openssl_encrypt`/`openssl_decrypt` (OpenSSL cipher names), `openssl_pkey_new([...])`, `openssl_sign`/`openssl_verify`, `openssl_digest`, `openssl_pbkdf2`, `openssl_seal`/`openssl_open`, `openssl_pkcs7_encrypt`/`openssl_cms_encrypt`, `digest_alg`/`encrypt_key_cipher` config keys | `private_key_bits`, `private_key_type`, `curve_name`, `OPENSSL_ALGO_*` |
| Passwords, random | `password_hash` (`PASSWORD_BCRYPT`, `PASSWORD_ARGON2I`/`ID`, `PASSWORD_DEFAULT`), `crypt()` (salt prefix), `random_bytes`, `random_int`, `openssl_random_pseudo_bytes`, `Random\Engine\Secure` | Algorithm constant |
| Legacy | `mcrypt_*` with `MCRYPT_DES`/`3DES`/`RIJNDAEL_128` and `MCRYPT_MODE_*` | Cipher and mode |
| libsodium | `sodium_crypto_secretbox`/`box`/`sign`/`aead_*`/`pwhash`/`generichash`… | From the function |
| TLS | `'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT`…, `stream_socket_enable_crypto`, `CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_0`…, version-pinned transports (`tlsv1.0://`) | Version |
| Libraries | firebase/php-jwt (`JWT::encode`/`decode`, `Key`), lcobucci/jwt signers and `forUnsecuredSigner` (JWT-none), phpseclib3 (`RSA::createKey`, `DES`, `TripleDES`, `AES`, `EC`, `DSA`, `DH`, `Hash`, `RSA::SIGNATURE_PSS`/`SIGNATURE_PKCS1`), Defuse php-encryption | Bits, mode, algorithm. JWS `RS*` is RSA-PKCS1V15 and `PS*` RSA-PSS |
| Laravel | `'cipher' => 'AES-256-CBC'` in the array `config/app.php` returns, next to `'key'` | The OpenSSL cipher name |

**Non-security hashing.** An `md5`, `sha1`, `md5_file`, `sha1_file`, `hash`, `hash_file`,
`hash_init` or `openssl_digest` MD5/SHA-1 digest used only as a cache key, ETag, checksum or dedupe
key (including as an argument of a sink-named function such as `wp_cache_get`) is marked as likely
non-security use (see [classification.md](classification.md#non-security-hashing-heuristic)).

**Assumed defaults.** `openssl_sign`/`openssl_verify`/`openssl_pbkdf2` without a digest: SHA-1.
`openssl_pkey_new` without a type: RSA (size unknown: it comes from the runtime `openssl.cnf`).
`password_hash(…, PASSWORD_DEFAULT)`: bcrypt. `openssl_seal` without a cipher: RC4 (PHP 7). php-jwt
without an algorithm: HS256. phpseclib3 `RSA::createKey()`: 2048.

**Not covered.** Whirlpool, CRC, Tiger, FNV, xxHash, SipHash and other algorithms outside the
vocabulary; `STREAM_CRYPTO_METHOD_TLS_*`/`ANY_*` and `ssl://`/`tls://` (they negotiate, so pin
nothing); phpseclib 1/2; object properties and other classes' constants as values; short `<?` tags.

---

## Ruby (`zagware:ruby`)

**How it reads code.** `lex_ruby` handles `#` comments, `=begin`/`=end`, single and double quotes
(`#{}` interpolation makes a template, but the code inside it is still scanned, so
`"…#{Digest::MD5.hexdigest(e)}"` is detected), `%q`/`%Q`/`%w`/`%i` literals, heredocs, symbols
(`:TLSv1` reads as a value) and regex literals. Constant paths match only from their root
(`OpenSSL::Cipher`, `::Digest::MD5`); `MyDigest::MD5` never does. No `require` is needed (Rails
autoloads). Same-file aliases (`C = OpenSSL::Cipher`), `include OpenSSL` and constants assigned
once to a literal are followed. Calls without parentheses work. A key's type is proven within the
file by `key.is_a?(OpenSSL::PKey::RSA)` (also `kind_of?`/`instance_of?`) or `key = OpenSSL::PKey::RSA.new(...)`;
a name proven to be two types is left alone.

**Coverage.**

| Area | Detected | Values read |
|---|---|---|
| Digests | `Digest::MD5`/`SHA1`/`SHA256`/`SHA384`/`SHA512`/`RMD160`, `Digest::SHA2.new(bits)`, `OpenSSL::Digest::*`, `OpenSSL::Digest.new('SHA1')`; a digest class passed whole as a parenthesised argument or keyword value (`register(OpenSSL::Digest::SHA256)`), never to a type check. Next to a JWS alg literal naming an HMAC (ruby-jwt's `new('HS256', OpenSSL::Digest::SHA256)`) it is HMAC with that digest | Name, bits |
| HMAC, ciphers | `OpenSSL::HMAC.digest`/`hexdigest`/`new`; `OpenSSL::Cipher.new('des-ede3-cbc')` (OpenSSL names), `OpenSSL::Cipher::AES`/`AES128`…/`DES`/`BF`/`CAST5`/`RC2`/`RC4` classes (the name is rebuilt as the gem does: `DES.new(:EDE3)` is 3DES ECB) | Name, bits, mode |
| Public keys | `OpenSSL::PKey::RSA`/`DSA`/`DH` `.new(bits)`/`.generate(bits)`, `PKey::EC.generate('prime256v1')`, `EC::Group`, `PKey.generate_key('ED25519')`; `sign`/`verify` with an `OpenSSL::Digest` (or a digest name) on a key proven to be RSA, EC or DSA (an RSA, ECDSA or DSA signature); `sign_pss`/`verify_pss` with `salt_length:` and `mgf1_hash:` (RSA-PSS) | Bits, curve |
| KDFs, random | `OpenSSL::PKCS5.pbkdf2_hmac`, `OpenSSL::KDF.pbkdf2_hmac`/`hkdf`/`scrypt`; `SecureRandom.*`, `OpenSSL::Random`, `RbNaCl::Random`, `ROTP::Base32.random` | Digest name |
| Gems | bcrypt (`BCrypt::Password.create`, Rails `has_secure_password`), RbNaCl (boxes, signing keys, AEADs, password hashing), scrypt, argon2, ed25519, x25519, ROTP (`ROTP::TOTP`/`HOTP.new`: HMAC-SHA-1 unless `digest:` names another) | `digest:` |
| JWT | `JWT.encode` (default HS256), `JWT.decode` with `algorithm:` / `algorithms:` | Algorithm, including `none` |
| TLS | `ssl_version =`, `min_version =`, `max_version =` on any receiver, the same as hash keys (`Net::HTTP.start(…, ssl_version: :TLSv1)`), `SSLContext.new(:TLSv1)`; only in files using OpenSSL or an HTTP client | Version |
| Rails | `MessageEncryptor` `cipher:`, `MessageVerifier` `digest:` (SHA1 by default), `KeyGenerator` `hash_digest_class:`, `config.active_support.hash_digest_class =` (a hash) and `key_generator_hash_digest_class =` (PBKDF2 with that digest) | Cipher, digest |

**Assumed defaults.** `ROTP::TOTP`/`HOTP` without `digest:`: SHA-1. RSA `sign`/`verify` without an
options argument: PKCS#1 v1.5 padding (OpenSSL's RSA default), reported as RSA-PKCS1V15; with
options (`rsa_padding_mode:`) the padding is not read and the signature is plain RSA.

**Not covered.** `JWT.decode(t, nil, false)` (reading a token's header without verification is a
common, legitimate pattern), generic `version:` keys, `OP_NO_TLSv1` option flags, IDEA/RC5/Camellia,
`OpenSSL::PKey.read`, following a cipher object through later method calls, `sign`/`verify` on a
key whose type the file does not prove (a parameter checked elsewhere), the value of
`rsa_padding_mode:`, and digest classes in a hash or array literal outside a call.

---

## Infrastructure as code (`zagware:iac`)

**How it reads files.** Terraform (`*.tf` with `lex_hcl`, `*.tf.json`), CloudFormation (YAML and
JSON, recognised by `AWSTemplateFormatVersion` or `Type: AWS::…` resources) and ARM templates
(nested child resources; resources inside the inline `properties.template` of
`Microsoft.Resources/deployments`, recursively up to a fixed depth; `languageVersion` 2.0 templates
whose `resources` is an object keyed by symbolic name, skipping `existing` references) are read into
one document tree (`iac_tree`). ARM resource types match case-insensitively (`Microsoft.Cache/Redis`).
No YAML library is
used: the YAML reader covers the subset CloudFormation templates use. Only **literal** attribute
values count: `${var.x}`, `!Ref`, `!Sub`, `{"Ref": …}`, heredocs, anchors and tags never do, and no
default is assumed under a block that is itself non-literal (`ViewerCertificate: !If […]`).
Terraform `dynamic` blocks count. Evidence is `<resource type>.<attribute path>`.

**Coverage.**

| Provider | Resources and settings | Becomes |
|---|---|---|
| AWS KMS | `aws_kms_key` `customer_master_key_spec`/`key_spec`, `AWS::KMS::Key` `KeySpec` | `SYMMETRIC_DEFAULT` → AES-256-GCM; `RSA_2048`… → RSA; `ECC_NIST_P256`… → ECDSA; `HMAC_*`; `ML_DSA_*` |
| AWS ACM, Private CA | `key_algorithm` / `KeyAlgorithm`, Private CA key and signing algorithms | RSA size, EC curve, digest |
| AWS load balancers | `aws_lb_listener`/`aws_alb_listener` `ssl_policy`, `AWS::ElasticLoadBalancingV2::Listener` `SslPolicy`, Classic ELB policies | The policy's **minimum** TLS version (49 policies); PQ policies also add their hybrid groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) |
| AWS CloudFront, API Gateway, OpenSearch | `minimum_protocol_version`, origin protocols, `security_policy`, `tls_security_policy` | TLS version |
| Azure | Key Vault and Managed HSM keys (`key_type`, `key_size`, `curve`), `min_tls_version`/`minimum_tls_version` on storage, app services, SQL, Redis, PostgreSQL/MySQL, Cosmos DB, Application Gateway SSL policies, Front Door custom domains (Terraform `azurerm_cdn_frontdoor_custom_domain`, ARM `Microsoft.Cdn/profiles/customDomains` `tlsSettings.minimumTlsVersion`, classic `Microsoft.Network/frontDoors/frontendEndpoints/customHttpsConfiguration` `minimumTlsVersion`) | RSA size, curve, TLS version; MySQL/PostgreSQL single server `TLSEnforcementDisabled` → TLS 1.0 (no minimum enforced) |
| Terraform `hashicorp/tls` | `tls_private_key` `algorithm` with `rsa_bits` / `ecdsa_curve` | A private key (`related-crypto-material`, `private-key`): RSA size, ECDSA curve, Ed25519 |
| GCP | `google_kms_crypto_key` `version_template.algorithm` (family, size or curve, plus the digest when the name carries one), `google_compute_ssl_policy` `min_tls_version`, Private CA keys | As named |

**Assumed defaults** (only when the attribute is absent; a non-literal value assumes nothing):

| Resource | Assumed |
|---|---|
| `aws_kms_key` / `AWS::KMS::Key` for encryption | `SYMMETRIC_DEFAULT` (AES-256-GCM) |
| ACM requested certificate | `RSA_2048` |
| HTTPS/TLS listener without `ssl_policy` | `ELBSecurityPolicy-2016-08` (TLS 1.0) |
| CloudFront without a minimum protocol version: Terraform `viewer_certificate`, CloudFormation `ViewerCertificate` (or none at all, which means the default `*.cloudfront.net` certificate) | `TLSv1` (TLS 1.0): the Terraform default, and what AWS applies to the default certificate whatever the setting |
| `google_kms_crypto_key` for encryption | `GOOGLE_SYMMETRIC_ENCRYPTION` (AES-256-GCM) |
| `google_compute_ssl_policy` | `TLS_1_0` |
| Azure EC key without a curve | P-256 |
| `tls_private_key` without `rsa_bits` / `ecdsa_curve` | RSA 2048 / ECDSA P-224 (the provider defaults) |

**Not covered.** Bicep (it needs its own parser), Terraform modules (a `module` block's inputs are
not followed into the module, so `terraform-aws-modules/alb` creates listeners this detector never
sees), Helm charts and Kubernetes manifests (ingress TLS annotations), SM2 and other algorithms
outside the vocabulary, OAEP digests, cipher-suite lists, RDS CA identifiers, and CloudFront's
built-in post-quantum key exchange (offered on every policy, so it is not a configuration choice).
Linked deployments (`templateLink`) and templates over the 1 MiB file limit (`finops-hub`) are not
read. SSL enforcement switched off (`ssl_enforcement_enabled = false`, `sslEnforcement: Disabled`)
means unencrypted connections are accepted: that is a configuration finding, not a cryptographic
asset, so only the TLS part (`TLSEnforcementDisabled` → TLS 1.0) is inventoried.
KICS still reports the misconfigurations; this detector puts the same choices into the
cryptography inventory.

---

## Dependencies (`zagware:deps`)

The SCA engine's Syft run leaves an SBOM for each branch. The dependency detector joins it with a
curated map of packages that implement cryptography (`rules/libraries.json`, listed in
[rules.md](rules.md#crypto-libraries-in-dependencies-zagwaredeps-zcb-dep-0001)) across PyPI, npm,
Maven, Go modules, crates.io, RubyGems, Packagist and NuGet. Each match becomes a `library` asset
(name, version, purl, manifest path, and a note for unmaintained or superseded libraries such as
PyCrypto or crypto-js). A package the SBOM lists without a manifest location is kept, with an
empty path.

- **Only what Syft catalogues.** Syft reads lockfiles and resolved manifests: `requirements.txt`,
  `poetry.lock`, `package-lock.json`/`yarn.lock`/`pnpm-lock.yaml`, `go.mod`, `Cargo.lock`, `pom.xml`,
  `Gemfile.lock`, `composer.lock`, `packages.lock.json`. A `pyproject.toml` without a lock file, or a
  `.csproj` whose `PackageReference`s were never restored to `packages.lock.json`, yields no packages
  and so no library assets.
- **Inventory only.** Depending on a crypto library does not say which algorithms the code uses,
  so library assets have no status and no severity. They are never findings and never gate. The
  comment counts them; the CycloneDX document lists them as `library` components with a purl.
- **Needs SCA.** With `ZAGWARE_SCA_ENABLED=false`, or a tree without manifests, there is no SBOM and
  no library inventory. An SBOM that exists but cannot be read fails the CBOM scan.
- Vulnerabilities in these libraries are the SCA engine's job (Grype); this detector only inventories.
