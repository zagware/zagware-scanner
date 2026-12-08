// Detector corpus: parsed by the tests, never compiled.
package testdata

import (
	"crypto"
	"crypto/ecdh"
	"crypto/mlkem"

	"filippo.io/hpke"
)

type signingMethod struct {
	Name string
	Hash crypto.Hash
}

var methods = []*signingMethod{
	{"HS256", crypto.SHA256},               // want ZCB-GO-0078|SHA-2|256|
	{Name: "PS384", Hash: crypto.SHA384},   // want ZCB-GO-0078|SHA-2|384|
	&signingMethod{"HS512", crypto.SHA512}, // want ZCB-GO-0078|SHA-2|512|
}

var byName = map[string]crypto.Hash{
	"md4":        crypto.MD4,         // want ZCB-GO-0078|MD4||
	"md5":        crypto.MD5,         // want ZCB-GO-0078|MD5||
	"sha1":       crypto.SHA1,        // want ZCB-GO-0078|SHA-1||
	"sha224":     crypto.SHA224,      // want ZCB-GO-0078|SHA-2|224|
	"sha512/224": crypto.SHA512_224,  // want ZCB-GO-0078|SHA-2|224|
	"sha512/256": crypto.SHA512_256,  // want ZCB-GO-0078|SHA-2|256|
	"sha3-224":   crypto.SHA3_224,    // want ZCB-GO-0078|SHA-3|224|
	"sha3-256":   crypto.SHA3_256,    // want ZCB-GO-0078|SHA-3|256|
	"sha3-384":   crypto.SHA3_384,    // want ZCB-GO-0078|SHA-3|384|
	"sha3-512":   crypto.SHA3_512,    // want ZCB-GO-0078|SHA-3|512|
	"ripemd160":  crypto.RIPEMD160,   // want ZCB-GO-0078|RIPEMD-160||
	"blake2s":    crypto.BLAKE2s_256, // want ZCB-GO-0078|BLAKE2|256|
	"blake2b256": crypto.BLAKE2b_256, // want ZCB-GO-0078|BLAKE2|256|
	"blake2b384": crypto.BLAKE2b_384, // want ZCB-GO-0078|BLAKE2|384|
	"blake2b512": crypto.BLAKE2b_512, // want ZCB-GO-0078|BLAKE2|512|
}

// Map keys, comparisons, switch cases, assignments and methods on the constant
// are not uses of the hash.
var names = map[crypto.Hash]string{crypto.MD5: "md5"}

func notValues(h crypto.Hash) bool {
	switch h {
	case crypto.SHA1:
		return true
	}
	x := crypto.SHA256
	_ = x
	crypto.SHA512.New()
	return h == crypto.MD5 || crypto.SHA256.Available()
}

func hybrid(pq *mlkem.EncapsulationKey768, t *ecdh.PublicKey) { // want ZCB-GO-0076|ML-KEM|768|
	var dk *mlkem.DecapsulationKey768 // want ZCB-GO-0076|ML-KEM|768|
	_ = dk
	_ = mlkem.EncapsulationKeySize768
}

type pq1024 struct {
	ek *mlkem.EncapsulationKey1024 // want ZCB-GO-0077|ML-KEM|1024|
	dk *mlkem.DecapsulationKey1024 // want ZCB-GO-0077|ML-KEM|1024|
}

func filippo(info []byte) {
	hpke.MLKEM768X25519().GenerateKey()                                   // want ZCB-GO-0046|Hybrid-KEM|X25519MLKEM768|
	hpke.MLKEM768P256()                                                   // want ZCB-GO-0046|Hybrid-KEM|SecP256r1MLKEM768|
	hpke.MLKEM1024P384()                                                  // want ZCB-GO-0046|Hybrid-KEM|SecP384r1MLKEM1024|
	hpke.MLKEM768()                                                       // want ZCB-GO-0045|ML-KEM|768|
	hpke.MLKEM1024()                                                      // want ZCB-GO-0045|ML-KEM|1024|
	hpke.DHKEM(ecdh.P256()).DeriveKeyPair(info)                           // want ZCB-GO-0075|ECDH|P-256|
	hpke.NewSender(nil, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info) // want ZCB-GO-0049|HKDF|SHA-256| ZCB-GO-0048|ChaCha20-Poly1305||
	hpke.HKDFSHA384()                                                     // want ZCB-GO-0049|HKDF|SHA-384|
	hpke.HKDFSHA512()                                                     // want ZCB-GO-0049|HKDF|SHA-512|
	hpke.AES128GCM()                                                      // want ZCB-GO-0047|AES|128|gcm
	hpke.AES256GCM()                                                      // want ZCB-GO-0047|AES|256|gcm
}
