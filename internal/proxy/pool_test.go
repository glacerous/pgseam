package proxy

import (
	"testing"
)

func TestCancelTable_BindUnbindAndSecretCheck(t *testing.T) {
	ct := newCancelTable()
	pid, secret := ct.register()

	if _, _, ok := ct.lookup(pid, secret[:]); ok {
		t.Fatalf("expected lookup to fail before bind")
	}

	ct.bind(pid, 4242, []byte{9, 8, 7, 6})
	rpid, rsec, ok := ct.lookup(pid, secret[:])
	if !ok || rpid != 4242 || len(rsec) != 4 || rsec[0] != 9 {
		t.Fatalf("unexpected lookup result: pid=%d sec=%x ok=%v", rpid, rsec, ok)
	}

	bad := secret
	bad[0] ^= 0xff
	if _, _, ok := ct.lookup(pid, bad[:]); ok {
		t.Fatalf("expected lookup to reject wrong secret")
	}

	ct.unbind(pid)
	if _, _, ok := ct.lookup(pid, secret[:]); ok {
		t.Fatalf("expected lookup to fail after unbind")
	}

	ct.unregister(pid)
}

func TestIsLoopbackListenAddr(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:0":    true,
		"127.0.0.1:6432": true,
		"[::1]:6432":     true,
		"localhost:6432": true,
		"0.0.0.0:6432":   false,
		"[::]:6432":      false,
		"192.168.1.5:54": false,
	}
	for addr, want := range cases {
		if got := isLoopbackListenAddr(addr); got != want {
			t.Errorf("isLoopbackListenAddr(%q) = %v, want %v", addr, got, want)
		}
	}
}
