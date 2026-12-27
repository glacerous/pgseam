package proxy

import (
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
