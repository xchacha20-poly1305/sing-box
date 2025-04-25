//go:build !go1.27

package tls

import (
	"crypto"

	E "github.com/sagernet/sing/common/exceptions"
)

func generateMLDSAKey(algorithm string) (crypto.Signer, error) {
	return nil, E.New("ML-DSA certificate generation requires Go 1.27 or later")
}
