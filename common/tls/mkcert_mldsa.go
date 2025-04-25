//go:build go1.27

package tls

import (
	"crypto"
	"crypto/mldsa"

	E "github.com/sagernet/sing/common/exceptions"
)

func generateMLDSAKey(algorithm string) (crypto.Signer, error) {
	var params mldsa.Parameters
	switch algorithm {
	case "mldsa", "mldsa87":
		params = mldsa.MLDSA87()
	case "mldsa65":
		params = mldsa.MLDSA65()
	case "mldsa44":
		params = mldsa.MLDSA44()
	default:
		return nil, E.New("unknown ML-DSA algorithm: ", algorithm)
	}
	return mldsa.GenerateKey(params)
}
