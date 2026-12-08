# csharp-app: C#/.NET CBOM detector fixture

Input for `tests/test_cbom_csharp_detector.py` (Phase 4 detector, `zagware:csharp`). No real key
material. `GlobalUsings.cs` and the `<Using>` items in `App.csproj` import namespaces for every file.

Expected detections (file, line, rule, family/parameter/mode):

| File | Line | Rule | Detection |
|---|---|---|---|
| `src/Legacy/LegacyCrypto.cs` | 14 | ZCB-CS-0001 | MD5 (`MD5.Create`) |
| `src/Legacy/LegacyCrypto.cs` | 20 | ZCB-CS-0003 | AES 128 ecb (`Aes.Create`, then `Mode = CipherMode.ECB` and `KeySize = 128`) |
| `src/Legacy/LegacyCrypto.cs` | 27 | ZCB-CS-0005 | RSA 1024 (`RSA.Create`) |
| `src/Legacy/LegacyCrypto.cs` | 30 | ZCB-CS-0011 | SHA-1 (`HashAlgorithmName.SHA1`) |
| `src/Legacy/LegacyCrypto.cs` | 30 | ZCB-CS-0031 | RSA pkcs1v15 (`RSASignaturePadding.Pkcs1`) |
| `src/Legacy/LegacyCrypto.cs` | 34 | ZCB-CS-0007 | PBKDF2 SHA-1 (`new Rfc2898DeriveBytes`, the SHA-1 default) |
| `src/Legacy/LegacyCrypto.cs` | 38 | ZCB-CS-0002 | HMAC SHA-1 (`new HMACSHA1`) |
| `src/Legacy/LegacyCrypto.cs` | 42 | ZCB-CS-0017 | TLS 1.0 and TLS 1.2 (`SecurityProtocolType.Tls | Tls12`) |
| `src/Legacy/Settings.cs` | 7 | ZCB-CS-0017 | TLS 1.1 and TLS 1.2 (`SslProtocols.Tls11 | Tls12`) |
| `src/Legacy/Settings.cs` | 9 | ZCB-CS-0001 | SHA-1 (`SHA1.HashData`) |
| `src/Modern/Modern.cs` | 12 | ZCB-CS-0006 | ECDSA P-384 (`ECDsa.Create`) |
| `src/Modern/Modern.cs` | 14 | ZCB-CS-0015 | ML-KEM 768 (`MLKem.GenerateKey`) |
| `src/Modern/Modern.cs` | 18 | ZCB-CS-0004 | AES gcm (`new AesGcm`) |
| `src/Modern/Modern.cs` | 25 | ZCB-CS-0018 | ECDSA P-384 (`SecurityAlgorithms.EcdsaSha384`) |
| `src/Modern/Modern.cs` | 25 | ZCB-CS-0020 | JWT-none (`ValidAlgorithms` containing `"none"`) |
| `src/Modern/Modern.cs` | 30 | ZCB-CS-0028 | AES gcm (BouncyCastle `AesEngine` inside `GcmBlockCipher`) |
| `src/Modern/Modern.cs` | 31 | ZCB-CS-0030 | HMAC SHA-256 (BouncyCastle `HMac(new Sha256Digest())`) |
| `src/Modern/Modern.cs` | 32 | ZCB-CS-0028 | 3DES ecb (BouncyCastle `DesEdeEngine`, no mode wrapper) |
| `src/Modern/Modern.cs` | 35 | ZCB-CS-0014 | CSPRNG (`RandomNumberGenerator.GetInt32`) |

Not detected on purpose: `src/Modern/OwnMd5.cs` declares its own `MD5` class, which shadows the
imported one, and `src/Legacy/Form1.Designer.cs` is generated code.
