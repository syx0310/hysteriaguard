// SPDX-License-Identifier: MIT

package daemon

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/syx0310/hysteriaguard/config"
)

// ComputeSPKIPin extracts the leaf X.509 SubjectPublicKeyInfo SHA-256 pin from
// a PEM certificate (or bundle, taking the first CERTIFICATE block) or raw DER
// certificate bytes, returning canonical "sha256:<base64>".
func ComputeSPKIPin(raw []byte) (string, error) {
	if len(raw) == 0 {
		return "", errors.New("certificate input is empty")
	}
	var der []byte
	if bytes.Contains(raw, []byte("-----BEGIN")) {
		rest := raw
		for len(bytes.TrimSpace(rest)) > 0 {
			block, remaining := pem.Decode(rest)
			if block == nil {
				break
			}
			rest = remaining
			if block.Type == "CERTIFICATE" {
				if len(block.Headers) != 0 {
					return "", errors.New("certificate PEM block must not contain headers")
				}
				der = block.Bytes
				break
			}
		}
		if len(der) == 0 {
			return "", errors.New("expected a PEM CERTIFICATE block")
		}
	} else {
		if len(bytes.TrimSpace(raw)) == 0 {
			return "", errors.New("certificate input is empty")
		}
		// Preserve exact DER bytes without trimming trailing signature octets
		// that happen to equal ASCII whitespace (0x09..0x0d, 0x20).
		der = raw
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", fmt.Errorf("parse X.509 certificate: %w", err)
	}
	digest := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256:" + base64.RawStdEncoding.EncodeToString(digest[:]), nil
}

func runSPKIPin(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 1 {
		fmt.Fprintln(stderr, "hyg spkipin: usage: hyg spkipin [cert-file | -]")
		return 2
	}
	var reader io.Reader
	if len(args) == 0 || args[0] == "-" {
		if stdin == nil {
			fmt.Fprintln(stderr, "hyg spkipin: stdin is empty; pass a certificate path or pipe PEM/DER")
			return 2
		}
		reader = stdin
	} else {
		f, err := os.Open(args[0])
		if err != nil {
			fmt.Fprintf(stderr, "hyg spkipin: %v\n", err)
			return 1
		}
		defer f.Close()
		reader = f
	}
	data, err := io.ReadAll(io.LimitReader(reader, config.MaxTLSMaterialSize+1))
	if err != nil {
		fmt.Fprintf(stderr, "hyg spkipin: read certificate: %v\n", err)
		return 1
	}
	if len(data) > config.MaxTLSMaterialSize {
		fmt.Fprintf(stderr, "hyg spkipin: certificate exceeds %d bytes\n", config.MaxTLSMaterialSize)
		return 1
	}
	pin, err := ComputeSPKIPin(data)
	if err != nil {
		fmt.Fprintf(stderr, "hyg spkipin: %v\n", err)
		return 1
	}
	if _, err := fmt.Fprintln(stdout, pin); err != nil {
		return 1
	}
	return 0
}
