// Detector corpus: parsed by the tests, never compiled.
package testdata

import (
	"crypto/rand"
	"crypto/tls"
	"math/big"
	mrand "math/rand/v2"
)

func configs(v uint16) *tls.Config {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS10, // want ZCB-GO-0071|TLS|1.0|
		MaxVersion: tls.VersionTLS12, // want ZCB-GO-0072|TLS|1.2|
		CipherSuites: []uint16{
			tls.TLS_RSA_WITH_RC4_128_SHA,                // want ZCB-GO-0073|RC4|128|
			tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA,        // want ZCB-GO-0073|RC4|128|
			tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA,          // want ZCB-GO-0073|RC4|128|
			tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,           // want ZCB-GO-0073|3DES||cbc
			tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,     // want ZCB-GO-0073|3DES||cbc
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, // not a weak suite: not reported
		},
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,     // want ZCB-GO-0074|Hybrid-KEM|X25519MLKEM768|
			tls.SecP256r1MLKEM768,  // want ZCB-GO-0074|Hybrid-KEM|SecP256r1MLKEM768|
			tls.SecP384r1MLKEM1024, // want ZCB-GO-0074|Hybrid-KEM|SecP384r1MLKEM1024|
			tls.X448MLKEM1024,      // want ZCB-GO-0074|Hybrid-KEM|X448MLKEM1024|
			tls.MLKEM768,           // want ZCB-GO-0074|ML-KEM|768|
			tls.MLKEM1024,          // want ZCB-GO-0074|ML-KEM|1024|
			tls.X25519,             // want ZCB-GO-0074|X25519||
			tls.CurveP256,          // want ZCB-GO-0074|ECDH|P-256|
			tls.CurveP384,          // want ZCB-GO-0074|ECDH|P-384|
			tls.CurveP521,          // want ZCB-GO-0074|ECDH|P-521|
		},
	}
	legacy := tls.Config{MinVersion: tls.VersionSSL30} // want ZCB-GO-0071|SSL|3|
	_ = legacy
	cfg.MinVersion = tls.VersionTLS11                   // want ZCB-GO-0071|TLS|1.1|
	cfg.MaxVersion = tls.VersionTLS13                   // want ZCB-GO-0072|TLS|1.3|
	cfg.CurvePreferences = []tls.CurveID{tls.CurveP256} // want ZCB-GO-0074|ECDH|P-256|
	floor := tls.VersionTLS12
	cfg.MinVersion = floor // want ZCB-GO-0071|TLS|1.2|

	// Version constants outside a version field are never detections.
	if v < tls.VersionTLS12 {
		return nil
	}
	switch v {
	case tls.VersionTLS10:
		return nil
	}
	_ = v == tls.VersionTLS13
	cfg.MinVersion = v
	return cfg
}

func randomness(b []byte, max *big.Int) {
	rand.Read(b)                // want ZCB-GO-0043|CSPRNG||
	rand.Int(rand.Reader, max)  // want ZCB-GO-0043|CSPRNG|| ZCB-GO-0044|CSPRNG||
	rand.Prime(rand.Reader, 64) // want ZCB-GO-0043|CSPRNG|| ZCB-GO-0044|CSPRNG||
	rand.Text()                 // want ZCB-GO-0043|CSPRNG||
	mrand.IntN(10)              // math/rand/v2 is not crypto/rand
}
