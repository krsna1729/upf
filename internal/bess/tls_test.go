// SPDX-License-Identifier: BSD-3-Clause

package bess

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc/credentials"
)

// issue writes a P-256 key and a certificate for name, signed by parent (or
// self-signed when parent is nil), and returns them.
func issue(t *testing.T, dir, name string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	if parent == nil {
		tmpl.IsCA, tmpl.BasicConstraintsValid, tmpl.KeyUsage = true, true, x509.KeyUsageCertSign
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	write := func(file, kind string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, file), pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(name+".pem", "CERTIFICATE", der)
	write(name+".key", "EC PRIVATE KEY", keyDER)
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestTLSCredentialsRefuseIncompleteFiles(t *testing.T) {
	dir := t.TempDir()
	issue(t, dir, "ca", nil, nil)
	ca := filepath.Join(dir, "ca.pem")
	for _, c := range [][3]string{
		{ca, filepath.Join(dir, "ca.pem"), ""},      // a certificate without its key
		{ca, "", filepath.Join(dir, "ca.key")},      // a key without its certificate
		{filepath.Join(dir, "missing.pem"), "", ""}, // no CA file
		{filepath.Join(dir, "ca.key"), "", ""},      // a CA file with no certificate
	} {
		if _, err := TLSCredentials(c[0], c[1], c[2]); err == nil {
			t.Errorf("TLSCredentials(%q, %q, %q) accepted", c[0], c[1], c[2])
		}
	}
}

// handshake runs upfd's credentials against a bessd stand-in whose highest
// TLS version is maxVersion, and returns the client's view of the session.
func handshake(t *testing.T, maxVersion uint16) (tls.ConnectionState, error) {
	t.Helper()
	dir := t.TempDir()
	ca, caKey := issue(t, dir, "ca", nil, nil)
	issue(t, dir, "bessd", ca, caKey)
	issue(t, dir, "upfd", ca, caKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	server, err := tls.LoadX509KeyPair(filepath.Join(dir, "bessd.pem"), filepath.Join(dir, "bessd.key"))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{server},
		ClientCAs:    roots,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   maxVersion,
		NextProtos:   []string{"h2"}, // gRPC's ALPN, which the client requires
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			err = conn.(*tls.Conn).Handshake()
			conn.Close()
		}
		accepted <- err
	}()

	creds, err := TLSCredentials(filepath.Join(dir, "ca.pem"), filepath.Join(dir, "upfd.pem"), filepath.Join(dir, "upfd.key"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, info, err := creds.ClientHandshake(ctx, "bessd", raw)
	if err != nil {
		raw.Close()
		<-accepted
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	if err := <-accepted; err != nil {
		t.Fatalf("the server refused the client certificate: %v", err)
	}
	return info.(credentials.TLSInfo).State, nil
}

// The credentials upfd dials bessd with complete a mutual TLS 1.3 handshake
// and keep the hybrid post-quantum key exchange.
func TestTLSCredentialsNegotiateMutualTLS13WithHybridKeyExchange(t *testing.T) {
	state, err := handshake(t, tls.VersionTLS13)
	if err != nil {
		t.Fatal(err)
	}
	if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 {
		t.Errorf("negotiated version %#x, key exchange %v; want TLS 1.3 with X25519MLKEM768", state.Version, state.CurveID)
	}
}

// upfd does not fall back to TLS 1.2 for a server that offers no more.
func TestTLSCredentialsRefuseTLS12(t *testing.T) {
	if state, err := handshake(t, tls.VersionTLS12); err == nil {
		t.Fatalf("dialed a TLS 1.2-only server: negotiated version %#x", state.Version)
	}
}
