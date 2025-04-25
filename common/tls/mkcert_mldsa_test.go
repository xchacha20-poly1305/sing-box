//go:build go1.27

package tls

import (
	"crypto/mldsa"
	"crypto/x509"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestGenerateCertificateMLDSA(t *testing.T) {
	t.Parallel()
	expire := time.Now().Add(24 * time.Hour)

	cases := []struct {
		name      string
		algorithm string
		wantSig   x509.SignatureAlgorithm
	}{
		{name: "mldsa alias", algorithm: "mldsa", wantSig: x509.MLDSA87},
		{name: "mldsa87", algorithm: "ml-dsa-87", wantSig: x509.MLDSA87},
		{name: "mldsa65", algorithm: "mldsa65", wantSig: x509.MLDSA65},
		{name: "mldsa44", algorithm: "mldsa44", wantSig: x509.MLDSA44},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			keyPEM, certPEM, err := GenerateCertificateWithAlgorithm(nil, nil, time.Now, "example.com", expire, tc.algorithm)
			require.NoError(t, err)
			cert, key := parseGeneratedCert(t, keyPEM, certPEM)

			_, ok := key.(*mldsa.PrivateKey)
			require.True(t, ok)
			require.Equal(t, tc.wantSig, cert.SignatureAlgorithm)
			require.Equal(t, x509.KeyUsageDigitalSignature, cert.KeyUsage)
		})
	}
}
