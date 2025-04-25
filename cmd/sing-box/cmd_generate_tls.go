package main

import (
	"io"
	"os"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/spf13/cobra"
)

var (
	flagGenerateTLSKeyPairMonths    int
	flagGenerateTLSKeyPairAlgorithm string
)

var commandGenerateTLSKeyPair = &cobra.Command{
	Use:   "tls-keypair <server_name>",
	Short: "Generate TLS self sign key pair",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		err := generateTLSKeyPair(args[0])
		if err != nil {
			log.Fatal(err)
		}
	},
}

func init() {
	commandGenerateTLSKeyPair.Flags().IntVarP(&flagGenerateTLSKeyPairMonths, "months", "m", 1, "Valid months")
	commandGenerateTLSKeyPair.Flags().StringVarP(&flagGenerateTLSKeyPairAlgorithm, "algorithm", "a", "p384", "Key algorithm (p384, p256, p521, rsa3072, rsa4096, rsa2048, mldsa87, mldsa65, mldsa44)")
	commandGenerate.AddCommand(commandGenerateTLSKeyPair)

	commandGenerate.AddCommand(commandGeneratePemHash)
}

func generateTLSKeyPair(serverName string) error {
	expire := time.Now().AddDate(0, flagGenerateTLSKeyPairMonths, 0)
	privateKeyPem, publicKeyPem, err := tls.GenerateCertificateWithAlgorithm(nil, nil, time.Now, serverName, expire, flagGenerateTLSKeyPairAlgorithm)
	if err != nil {
		return err
	}
	os.Stdout.WriteString(string(privateKeyPem) + "\n")
	os.Stdout.WriteString(string(publicKeyPem) + "\n")
	return nil
}

var commandGeneratePemHash = &cobra.Command{
	Use:   "pem-hash <file>",
	Short: "Generate V2Ray style cert chain hash",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		err := generatePemHash(args[0])
		if err != nil {
			log.Fatal(err)
		}
	},
}

func generatePemHash(input string) error {
	var reader io.Reader
	switch input {
	case "-", "stdin":
		reader = os.Stdin
	default:
		file, err := os.Open(input)
		if err != nil {
			return E.Cause(err, "open cert file")
		}
		defer file.Close()
		reader = file
	}
	content, err := io.ReadAll(reader)
	if err != nil {
		return E.Cause(err, "read cert content")
	}
	hash := tls.CalculatePEMCertHash(content)
	os.Stdout.WriteString(string(hash) + "\n")
	return nil
}
