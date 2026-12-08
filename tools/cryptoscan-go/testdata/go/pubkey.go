// Detector corpus: parsed by the tests, never compiled.
package testdata

import (
	"crypto"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rsa"
	"io"

	"golang.org/x/crypto/curve25519"
	xed25519 "golang.org/x/crypto/ed25519"
	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/nacl/sign"
)

const legacyBits = 1024

func rsaKeys(r io.Reader, bits int, priv *rsa.PrivateKey, pub *rsa.PublicKey, d []byte) {
	rsa.GenerateKey(r, 2048)       // want ZCB-GO-0025|RSA|2048|
	rsa.GenerateKey(r, legacyBits) // want ZCB-GO-0025|RSA|1024|
	rsa.GenerateKey(r, bits)       // want ZCB-GO-0025|RSA||
	n := 3072
	rsa.GenerateKey(r, n)                        // want ZCB-GO-0025|RSA|3072|
	rsa.GenerateMultiPrimeKey(r, 3, 4096)        // want ZCB-GO-0026|RSA|4096|
	rsa.SignPKCS1v15(r, priv, crypto.SHA256, d)  // want ZCB-GO-0027|RSA||pkcs1v15 ZCB-GO-0078|SHA-2|256|
	rsa.SignPSS(r, priv, crypto.SHA256, d, nil)  // want ZCB-GO-0079|RSA||pss ZCB-GO-0078|SHA-2|256|
	rsa.VerifyPKCS1v15(pub, crypto.SHA256, d, d) // want ZCB-GO-0027|RSA||pkcs1v15 ZCB-GO-0078|SHA-2|256|
	rsa.VerifyPSS(pub, crypto.SHA256, d, d, nil) // want ZCB-GO-0079|RSA||pss ZCB-GO-0078|SHA-2|256|
	rsa.EncryptOAEP(nil, r, pub, d, nil)         // want ZCB-GO-0028|RSA||
	rsa.EncryptOAEPWithOptions(r, pub, d, nil)   // want ZCB-GO-0028|RSA||
	rsa.DecryptOAEP(nil, r, priv, d, nil)        // want ZCB-GO-0028|RSA||
	rsa.EncryptPKCS1v15(r, pub, d)               // want ZCB-GO-0028|RSA||
	rsa.DecryptPKCS1v15(r, priv, d)              // want ZCB-GO-0028|RSA||
	rsa.DecryptPKCS1v15SessionKey(r, priv, d, d) // want ZCB-GO-0028|RSA||
}

func ecKeys(r io.Reader, c elliptic.Curve, priv *ecdsa.PrivateKey, pub *ecdsa.PublicKey, d []byte) {
	ecdsa.GenerateKey(elliptic.P224(), r) // want ZCB-GO-0029|ECDSA|P-224|
	ecdsa.GenerateKey(elliptic.P256(), r) // want ZCB-GO-0029|ECDSA|P-256|
	ecdsa.GenerateKey(elliptic.P384(), r) // want ZCB-GO-0029|ECDSA|P-384|
	ecdsa.GenerateKey(elliptic.P521(), r) // want ZCB-GO-0029|ECDSA|P-521|
	ecdsa.GenerateKey(c, r)               // want ZCB-GO-0029|ECDSA||
	curve := elliptic.P384()              // want ZCB-GO-0031|ECDSA|P-384|
	ecdsa.GenerateKey(curve, r)           // want ZCB-GO-0029|ECDSA|P-384|
	elliptic.P224()                       // want ZCB-GO-0031|ECDSA|P-224|
	elliptic.P256()                       // want ZCB-GO-0031|ECDSA|P-256|
	elliptic.P521()                       // want ZCB-GO-0031|ECDSA|P-521|
	ecdsa.Sign(r, priv, d)                // want ZCB-GO-0030|ECDSA||
	ecdsa.SignASN1(r, priv, d)            // want ZCB-GO-0030|ECDSA||
	ecdsa.Verify(pub, d, nil, nil)        // want ZCB-GO-0030|ECDSA||
	ecdsa.VerifyASN1(pub, d, d)           // want ZCB-GO-0030|ECDSA||
	ecdh.P256().GenerateKey(r)            // want ZCB-GO-0032|ECDH|P-256|
	ecdh.P384()                           // want ZCB-GO-0032|ECDH|P-384|
	ecdh.P521()                           // want ZCB-GO-0032|ECDH|P-521|
	ecdh.X25519()                         // want ZCB-GO-0033|X25519||
	hpke.DHKEM(ecdh.X25519())             // want ZCB-GO-0075|X25519||
	hpke.DHKEM(ecdh.P256())               // want ZCB-GO-0075|ECDH|P-256|
	hpke.DHKEM(ecdh.P384())               // want ZCB-GO-0075|ECDH|P-384|
	hpke.DHKEM(ecdh.P521())               // want ZCB-GO-0075|ECDH|P-521|
	dh := ecdh.P256()                     // want ZCB-GO-0032|ECDH|P-256|
	hpke.DHKEM(dh)                        // want ZCB-GO-0075|ECDH|P-256|
	hpke.DHKEM(curveOf(r))
}

func edKeys(r io.Reader, pk ed25519.PublicKey, sk ed25519.PrivateKey, m []byte) {
	ed25519.GenerateKey(r)                   // want ZCB-GO-0034|EdDSA|Ed25519|
	ed25519.NewKeyFromSeed(m)                // want ZCB-GO-0034|EdDSA|Ed25519|
	ed25519.Sign(sk, m)                      // want ZCB-GO-0034|EdDSA|Ed25519|
	ed25519.Verify(pk, m, m)                 // want ZCB-GO-0034|EdDSA|Ed25519|
	ed25519.VerifyWithOptions(pk, m, m, nil) // want ZCB-GO-0034|EdDSA|Ed25519|
	xed25519.GenerateKey(r)                  // want ZCB-GO-0034|EdDSA|Ed25519|
	xed25519.NewKeyFromSeed(m)               // want ZCB-GO-0034|EdDSA|Ed25519|
	xed25519.Sign(sk, m)                     // want ZCB-GO-0034|EdDSA|Ed25519|
	xed25519.Verify(pk, m, m)                // want ZCB-GO-0034|EdDSA|Ed25519|
}

func dsaKeys(r io.Reader, p *dsa.Parameters, k *dsa.PrivateKey, m []byte) {
	dsa.GenerateParameters(p, r, dsa.L1024N160) // want ZCB-GO-0035|DSA|1024|
	dsa.GenerateParameters(p, r, dsa.L2048N256) // want ZCB-GO-0035|DSA|2048|
	dsa.GenerateParameters(p, r, dsa.L3072N256) // want ZCB-GO-0035|DSA|3072|
	dsa.GenerateKey(k, r)                       // want ZCB-GO-0036|DSA||
	dsa.Sign(r, k, m)                           // want ZCB-GO-0036|DSA||
	dsa.Verify(&k.PublicKey, m, nil, nil)       // want ZCB-GO-0036|DSA||
}

func pqc(seed, ek []byte) {
	mlkem.GenerateKey768()              // want ZCB-GO-0038|ML-KEM|768|
	mlkem.NewDecapsulationKey768(seed)  // want ZCB-GO-0038|ML-KEM|768|
	mlkem.NewEncapsulationKey768(ek)    // want ZCB-GO-0038|ML-KEM|768|
	mlkem.GenerateKey1024()             // want ZCB-GO-0039|ML-KEM|1024|
	mlkem.NewDecapsulationKey1024(seed) // want ZCB-GO-0039|ML-KEM|1024|
	mlkem.NewEncapsulationKey1024(ek)   // want ZCB-GO-0039|ML-KEM|1024|
	mldsa.MLDSA44()                     // want ZCB-GO-0040|ML-DSA|44|
	mldsa.MLDSA65()                     // want ZCB-GO-0040|ML-DSA|65|
	mldsa.MLDSA87()                     // want ZCB-GO-0040|ML-DSA|87|
	hpke.MLKEM768()                     // want ZCB-GO-0045|ML-KEM|768|
	hpke.MLKEM1024()                    // want ZCB-GO-0045|ML-KEM|1024|
	hpke.MLKEM768X25519()               // want ZCB-GO-0046|Hybrid-KEM|X25519MLKEM768|
	hpke.MLKEM768P256()                 // want ZCB-GO-0046|Hybrid-KEM|SecP256r1MLKEM768|
	hpke.MLKEM1024P384()                // want ZCB-GO-0046|Hybrid-KEM|SecP384r1MLKEM1024|
}

func nacl(r io.Reader, out, msg []byte, pub, priv, shared *[32]byte, signKey *[64]byte, nonce *[24]byte) {
	curve25519.X25519(msg, msg)                          // want ZCB-GO-0058|X25519||
	curve25519.ScalarMult(shared, priv, pub)             // want ZCB-GO-0058|X25519||
	curve25519.ScalarBaseMult(pub, priv)                 // want ZCB-GO-0058|X25519||
	box.GenerateKey(r)                                   // want ZCB-GO-0069|X25519||
	box.Precompute(shared, pub, priv)                    // want ZCB-GO-0069|X25519||
	box.Seal(out, msg, nonce, pub, priv)                 // want ZCB-GO-0069|X25519||
	box.Open(out, msg, nonce, pub, priv)                 // want ZCB-GO-0069|X25519||
	box.SealAfterPrecomputation(out, msg, nonce, shared) // want ZCB-GO-0069|X25519||
	box.OpenAfterPrecomputation(out, msg, nonce, shared) // want ZCB-GO-0069|X25519||
	box.SealAnonymous(out, msg, pub, r)                  // want ZCB-GO-0069|X25519||
	box.OpenAnonymous(out, msg, pub, priv)               // want ZCB-GO-0069|X25519||
	sign.GenerateKey(r)                                  // want ZCB-GO-0070|EdDSA|Ed25519|
	sign.Sign(out, msg, signKey)                         // want ZCB-GO-0070|EdDSA|Ed25519|
	sign.Open(out, msg, pub)                             // want ZCB-GO-0070|EdDSA|Ed25519|
}
