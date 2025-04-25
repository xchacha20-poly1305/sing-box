//go:build !go1.27

package tls

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestGenerateCertificateMLDSAUnsupported(t *testing.T) {
	t.Parallel()
	_, _, err := GenerateCertificateWithAlgorithm(nil, nil, time.Now, "example.com", time.Now().Add(24*time.Hour), "mldsa87")
	require.Error(t, err)
	require.Contains(t, err.Error(), "Go 1.27")
}
