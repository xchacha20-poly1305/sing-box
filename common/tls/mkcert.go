package tls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

func GenerateKeyPair(parent *x509.Certificate, parentKey any, timeFunc func() time.Time, serverName string) (*tls.Certificate, error) {
	if timeFunc == nil {
		timeFunc = time.Now
	}
	privateKeyPem, publicKeyPem, err := GenerateCertificate(parent, parentKey, timeFunc, serverName, timeFunc().Add(time.Hour))
	if err != nil {
		return nil, err
	}
	certificate, err := tls.X509KeyPair(publicKeyPem, privateKeyPem)
	if err != nil {
		return nil, err
	}
	return &certificate, err
}

func GenerateCertificate(parent *x509.Certificate, parentKey any, timeFunc func() time.Time, serverName string, expire time.Time) (privateKeyPem []byte, publicKeyPem []byte, err error) {
	return GenerateCertificateWithAlgorithm(parent, parentKey, timeFunc, serverName, expire, "rsa2048")
}

func GenerateCertificateWithAlgorithm(parent *x509.Certificate, parentKey any, timeFunc func() time.Time, serverName string, expire time.Time, algorithm string) (privateKeyPem []byte, publicKeyPem []byte, err error) {
	if timeFunc == nil {
		timeFunc = time.Now
	}
	normalized := strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(strings.TrimSpace(algorithm)))
	if normalized == "" {
		normalized = "p384"
	}

	var (
		key      crypto.Signer
		keyUsage x509.KeyUsage
		sigAlg   x509.SignatureAlgorithm
	)
	switch normalized {
	case "p384":
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		keyUsage = x509.KeyUsageDigitalSignature
		sigAlg = x509.ECDSAWithSHA384
	case "p256":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		keyUsage = x509.KeyUsageDigitalSignature
		sigAlg = x509.ECDSAWithSHA256
	case "p521":
		key, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		keyUsage = x509.KeyUsageDigitalSignature
		sigAlg = x509.ECDSAWithSHA512
	case "rsa3072":
		key, err = rsa.GenerateKey(rand.Reader, 3072)
		keyUsage = x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature
		sigAlg = x509.SHA384WithRSA
	case "rsa4096":
		key, err = rsa.GenerateKey(rand.Reader, 4096)
		keyUsage = x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature
		sigAlg = x509.SHA384WithRSA
	case "rsa2048":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
		keyUsage = x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature
		sigAlg = x509.SHA256WithRSA
	case "mldsa", "mldsa87", "mldsa65", "mldsa44":
		key, err = generateMLDSAKey(normalized)
		keyUsage = x509.KeyUsageDigitalSignature
	default:
		return nil, nil, E.New("unknown certificate algorithm: ", algorithm)
	}
	if err != nil {
		return
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return
	}
	template := &x509.Certificate{
		SerialNumber:          serialNumber,
		NotBefore:             timeFunc().Add(time.Hour * -1),
		NotAfter:              expire,
		KeyUsage:              keyUsage,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		Subject: pkix.Name{
			CommonName: serverName,
		},
	}
	if ip := net.ParseIP(serverName); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{serverName}
	}
	if parent == nil {
		parent = template
		parentKey = key
		if sigAlg != 0 {
			template.SignatureAlgorithm = sigAlg
		}
	}
	publicDer, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), parentKey)
	if err != nil {
		return
	}
	privateDer, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return
	}
	publicKeyPem = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: publicDer})
	privateKeyPem = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDer})
	return
}
