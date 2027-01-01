package proxy

import (
	"testing"
)

func TestPGMD5Password(t *testing.T) {
	// Verified formula: "md5" + md5(md5(password + user) + salt).
	got := pgMD5Password("postgres", "secret", [4]byte{1, 2, 3, 4})
	if len(got) != 35 || got[:3] != "md5" {
		t.Fatalf("unexpected md5 digest format: %q", got)
	}
	got2 := pgMD5Password("postgres", "secret", [4]byte{1, 2, 3, 5})
	if got == got2 {
		t.Fatalf("salt did not affect md5 digest")
	}
}

func TestParseStartupParams(t *testing.T) {
	raw := []byte{
		0, 0, 0, 0, // len placeholder
		0, 3, 0, 0, // v3.0
		'u', 's', 'e', 'r', 0, 'a', 'l', 'i', 'c', 'e', 0,
		'd', 'a', 't', 'a', 'b', 'a', 's', 'e', 0, 'a', 'p', 'p', 0,
		0,
	}
	p := parseStartupParams(raw)
	if p["user"] != "alice" || p["database"] != "app" {
		t.Fatalf("unexpected params: %+v", p)
	}
}
