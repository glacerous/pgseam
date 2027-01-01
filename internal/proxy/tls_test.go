package proxy

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestGenerateSelfSignedTLSConfig(t *testing.T) {
	cfg, err := generateSelfSignedTLSConfig()
	if err != nil {
		t.Fatalf("generateSelfSignedTLSConfig: %v", err)
	}
	if len(cfg.Certificates) != 1 {
		t.Fatalf("expected 1 cert, got %d", len(cfg.Certificates))
	}
}

func TestStripSCRAMChannelBinding(t *testing.T) {
	var body bytes.Buffer
	var code [4]byte
	binary.BigEndian.PutUint32(code[:], 10)
	body.Write(code[:])
	body.WriteString("SCRAM-SHA-256-PLUS\x00SCRAM-SHA-256\x00\x00")
	raw := make([]byte, 5+body.Len())
	raw[0] = 'R'
	binary.BigEndian.PutUint32(raw[1:5], uint32(4+body.Len()))
	copy(raw[5:], body.Bytes())

	out := stripSCRAMChannelBinding(raw)
	mechs := parseSASLMechs(out[9:])
	if len(mechs) != 1 || mechs[0] != "SCRAM-SHA-256" {
		t.Fatalf("got mechanisms %v, want [SCRAM-SHA-256]", mechs)
	}
	if int(binary.BigEndian.Uint32(out[1:5])) != len(out)-1 {
		t.Fatalf("invalid frame length header")
	}
}
