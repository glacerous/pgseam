package proxy

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestRewriteAndRedactDSN_URI(t *testing.T) {
	in := "postgres://alice:supersecret@db.example.com:5432/appdb?sslmode=require&application_name=ci"

	got, err := RewriteDSN(in, "127.0.0.1:15432")
	if err != nil {
		t.Fatalf("RewriteDSN: %v", err)
	}
	if !strings.Contains(got, "127.0.0.1:15432") || !strings.Contains(got, "sslmode=disable") {
		t.Fatalf("unexpected rewritten URI: %s", got)
	}

	red := RedactDSN(in)
	if strings.Contains(red, "supersecret") {
		t.Fatalf("password leaked in RedactDSN: %s", red)
	}
	if !strings.Contains(red, "alice:") || !strings.Contains(red, "db.example.com:5432") {
		t.Fatalf("unexpected redacted URI: %s", red)
	}

	cfg, err := ParseUpstreamDSN(in)
	if err != nil {
		t.Fatalf("ParseUpstreamDSN: %v", err)
	}
	if cfg.Host != "db.example.com" || cfg.Port != "5432" || cfg.SSLMode != "require" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestRewriteAndRedactDSN_KeywordValue(t *testing.T) {
	in := "host=db.internal port=5433 user=app password='p@ss word' dbname=main sslmode=require"

	got, err := RewriteDSN(in, "127.0.0.1:6432")
	if err != nil {
		t.Fatalf("RewriteDSN: %v", err)
	}
	if !strings.Contains(got, "host=127.0.0.1") || !strings.Contains(got, "port=6432") || !strings.Contains(got, "sslmode=disable") {
		t.Fatalf("unexpected rewritten kw DSN: %s", got)
	}

	red := RedactDSN(in)
	if strings.Contains(red, "p@ss word") {
		t.Fatalf("password leaked in RedactDSN: %s", red)
	}
	if !strings.Contains(red, "password=***") {
		t.Fatalf("missing redacted placeholder: %s", red)
	}

	cfg, err := ParseUpstreamDSN(in)
	if err != nil {
		t.Fatalf("ParseUpstreamDSN: %v", err)
	}
	if cfg.Host != "db.internal" || cfg.Port != "5433" || cfg.SSLMode != "require" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestParseUpstreamDSN_FullFields(t *testing.T) {
	uri := "postgresql://alice:s3cr3t@db.example.com:6432/mydb?sslmode=verify-ca&sslrootcert=/tmp/ca.pem&options=-c%20search_path%3Dapp"
	cfg, err := ParseUpstreamDSN(uri)
	if err != nil {
		t.Fatalf("ParseUpstreamDSN URI: %v", err)
	}
	if cfg.User != "alice" || cfg.Password != "s3cr3t" || cfg.Database != "mydb" ||
		cfg.SSLMode != "verify-ca" || cfg.SSLRootCert != "/tmp/ca.pem" || cfg.Options != "-c search_path=app" {
		t.Fatalf("unexpected URI cfg: %+v", cfg)
	}

	kw := "host=10.0.0.1 port=5434 user=bob password='p w' dbname=prod sslmode=verify-full sslrootcert=/etc/ca.crt options='-c statement_timeout=5000'"
	cfg2, err := ParseUpstreamDSN(kw)
	if err != nil {
		t.Fatalf("ParseUpstreamDSN kw: %v", err)
	}
	if cfg2.User != "bob" || cfg2.Password != "p w" || cfg2.Database != "prod" ||
		cfg2.SSLMode != "verify-full" || cfg2.SSLRootCert != "/etc/ca.crt" || cfg2.Options != "-c statement_timeout=5000" {
		t.Fatalf("unexpected kw cfg: %+v", cfg2)
	}
}

func TestParseSimpleQueryPayload_RequiresNul(t *testing.T) {
	if _, ok := parseSimpleQueryPayload([]byte("SELECT 1")); ok {
		t.Fatalf("expected ok=false for unterminated simple query")
	}
	q, ok := parseSimpleQueryPayload([]byte("SELECT 1\x00"))
	if !ok || q != "SELECT 1" {
		t.Fatalf("got (%q, %v), want (\"SELECT 1\", true)", q, ok)
	}
}

func TestWriteErrorAndNegotiateFrames(t *testing.T) {
	var buf bytes.Buffer
	if err := writeErrorResponse(&buf, "FATAL", "08006", "upstream down"); err != nil {
		t.Fatalf("writeErrorResponse: %v", err)
	}
	b := buf.Bytes()
	if b[0] != 'E' {
		t.Fatalf("type = %q, want 'E'", b[0])
	}
	n := int(binary.BigEndian.Uint32(b[1:5]))
	if n != len(b)-1 {
		t.Fatalf("length = %d, want %d", n, len(b)-1)
	}
	body := string(b[5:])
	for _, want := range []string{"SFATAL\x00", "VFATAL\x00", "C08006\x00", "Mupstream down\x00"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in %q", want, body)
		}
	}

	buf.Reset()
	if err := writeNegotiateProtocolVersion(&buf, 0); err != nil {
		t.Fatalf("writeNegotiateProtocolVersion: %v", err)
	}
	nb := buf.Bytes()
	if nb[0] != 'v' {
		t.Fatalf("type = %q, want 'v'", nb[0])
	}
	if binary.BigEndian.Uint32(nb[5:9]) != 0 || binary.BigEndian.Uint32(nb[9:13]) != 0 {
		t.Fatalf("unexpected negotiate body: %x", nb[5:])
	}
}
