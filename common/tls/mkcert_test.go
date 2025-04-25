package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	stdtls "crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func parseGeneratedCert(t *testing.T, privateKeyPEM, certPEM []byte) (*x509.Certificate, any) {
	t.Helper()
	_, err := stdtls.X509KeyPair(certPEM, privateKeyPEM)
	require.NoError(t, err)

	certBlock, _ := pem.Decode(certPEM)
	require.NotNil(t, certBlock)
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	require.NoError(t, err)

	keyBlock, _ := pem.Decode(privateKeyPEM)
	require.NotNil(t, keyBlock)
	key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	require.NoError(t, err)

	return cert, key
}

func TestGenerateCertificateWithAlgorithm(t *testing.T) {
	t.Parallel()
	expire := time.Now().Add(24 * time.Hour)

	t.Run("default p384", func(t *testing.T) {
		keyPEM, certPEM, err := GenerateCertificateWithAlgorithm(nil, nil, time.Now, "example.com", expire, "")
		require.NoError(t, err)
		cert, key := parseGeneratedCert(t, keyPEM, certPEM)

		ecKey, ok := key.(*ecdsa.PrivateKey)
		require.True(t, ok)
		require.Equal(t, elliptic.P384(), ecKey.Curve)
		require.Equal(t, x509.ECDSAWithSHA384, cert.SignatureAlgorithm)
		require.Equal(t, x509.KeyUsageDigitalSignature, cert.KeyUsage)
		require.Equal(t, []string{"example.com"}, cert.DNSNames)
		require.Empty(t, cert.IPAddresses)
	})

	t.Run("p384 with ip san", func(t *testing.T) {
		keyPEM, certPEM, err := GenerateCertificateWithAlgorithm(nil, nil, time.Now, "127.0.0.1", expire, "P-384")
		require.NoError(t, err)
		cert, _ := parseGeneratedCert(t, keyPEM, certPEM)

		require.Empty(t, cert.DNSNames)
		require.Len(t, cert.IPAddresses, 1)
		require.True(t, cert.IPAddresses[0].Equal(net.ParseIP("127.0.0.1")))
	})

	t.Run("rsa3072 uses sha384", func(t *testing.T) {
		keyPEM, certPEM, err := GenerateCertificateWithAlgorithm(nil, nil, time.Now, "example.com", expire, "rsa-3072")
		require.NoError(t, err)
		cert, key := parseGeneratedCert(t, keyPEM, certPEM)

		rsaKey, ok := key.(*rsa.PrivateKey)
		require.True(t, ok)
		require.Equal(t, 3072, rsaKey.N.BitLen())
		require.Equal(t, x509.SHA384WithRSA, cert.SignatureAlgorithm)
	})

	t.Run("unknown algorithm", func(t *testing.T) {
		_, _, err := GenerateCertificateWithAlgorithm(nil, nil, time.Now, "example.com", expire, "des")
		require.Error(t, err)
	})
}
