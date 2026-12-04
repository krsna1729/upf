// SPDX-License-Identifier: BSD-3-Clause

package bess

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"

	"google.golang.org/grpc/credentials"
)

// TLSCredentials dials a bessd TLS listener (BESS D-214): caFile is the PEM
// CA that signed bessd's certificate; certFile and keyFile, together or not at
// all, are this client's certificate for a listener that requires mutual TLS.
// TLS 1.3 only, so the handshake keeps Go's default key exchange preference,
// the X25519MLKEM768 hybrid first.
func TLSCredentials(caFile, certFile, keyFile string) (credentials.TransportCredentials, error) {
	if (certFile == "") != (keyFile == "") {
		return nil, errors.New("bess: a TLS client certificate and key go together")
	}
	ca, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("bess: TLS CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("bess: TLS CA %s: no PEM certificate", caFile)
	}
	config := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
	if certFile != "" {
		pair, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("bess: TLS client certificate: %w", err)
		}
		config.Certificates = []tls.Certificate{pair}
	}
	return credentials.NewTLS(config), nil
}
