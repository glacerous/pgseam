package proxy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"
)

// generateSelfSignedTLSConfig creates an in-memory ECDSA P-256 dev certificate
// valid for loopback hosts (127.0.0.1, ::1, localhost).
func generateSelfSignedTLSConfig() (*tls.Config, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ecdsa key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, fmt.Errorf("generate cert serial: %w", err)
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "pgseam-dev-mitm"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("create self-signed cert: %w", err)
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// loadOrGenerateTLSConfig loads a PEM cert/key pair if both are supplied,
// or generates an ephemeral in-memory self-signed ECDSA P-256 certificate.
func loadOrGenerateTLSConfig(certFile, keyFile string) (*tls.Config, error) {
	if certFile != "" || keyFile != "" {
		if certFile == "" || keyFile == "" {
			return nil, fmt.Errorf("both --tls-cert and --tls-key must be set")
		}
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("load TLS keypair: %w", err)
		}
		return &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}, nil
	}
	return generateSelfSignedTLSConfig()
}

// stripSCRAMChannelBinding rewrites an AuthenticationSASL ('R', code=10) raw frame
// to remove SCRAM-SHA-256-PLUS when running TLS MITM in 1:1 pass-through mode.
// Channel binding binds to the outer TLS cert, which differs across a MITM hop.
func stripSCRAMChannelBinding(raw []byte) []byte {
	if len(raw) < 9 || raw[0] != 'R' {
		return raw
	}
	if binary.BigEndian.Uint32(raw[5:9]) != 10 {
		return raw
	}
	mechs := parseSASLMechs(raw[9:])
	if !hasString(mechs, "SCRAM-SHA-256-PLUS") {
		return raw
	}
	var body bytes.Buffer
	var code [4]byte
	binary.BigEndian.PutUint32(code[:], 10)
	body.Write(code[:])
	for _, m := range mechs {
		if strings.EqualFold(m, "SCRAM-SHA-256-PLUS") {
			continue
		}
		body.WriteString(m)
		body.WriteByte(0)
	}
	body.WriteByte(0)

	out := make([]byte, 5+body.Len())
	out[0] = 'R'
	binary.BigEndian.PutUint32(out[1:5], uint32(4+body.Len()))
	copy(out[5:], body.Bytes())
	return out
}
