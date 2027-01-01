package proxy

import (
	"testing"

	"github.com/glacerous/pgseam/internal/rules"
)

func mustTestProfile(t *testing.T, name string) rules.Profile {
	t.Helper()
	p, err := rules.GetProfile(name)
	if err != nil {
		t.Fatalf("GetProfile(%q): %v", name, err)
	}
	return p
}

func TestSessionState_PipelinedTxOrder(t *testing.T) {
	s := newSessionState(mustTestProfile(t, "hyperdrive"))
	s.SetBackend(1)

	// Pipeline: BEGIN -> SET LOCAL -> Sync (all sent before any backend response).
	s.OnClientMsg('P', append([]byte("b\x00BEGIN\x00"), 0, 0))
	s.OnClientMsg('B', []byte("\x00b\x00"))
	s.OnClientMsg('E', []byte("\x00\x00\x00\x00\x00"))
	s.OnClientMsg('P', append([]byte("sl\x00SET LOCAL work_mem = '4MB'\x00"), 0, 0))
	s.OnClientMsg('B', []byte("\x00sl\x00"))
	s.OnClientMsg('E', []byte("\x00\x00\x00\x00\x00"))
	s.OnClientMsg('S', nil)

	if s.CanSwap() {
		t.Fatalf("must not swap with in-flight pipeline")
	}

	// Backend executes in FIFO order.
	for _, msg := range []byte{'1', '2', 'C', '1', '2', 'C'} {
		fs, ready := s.OnBackendMsg(msg, nil)
		if ready || len(fs) != 0 {
			t.Fatalf("msg %q: unexpected findings=%+v ready=%v", msg, fs, ready)
		}
	}
	fs, ready := s.OnBackendMsg('Z', []byte{'T'})
	if !ready || len(fs) != 0 {
		t.Fatalf("Z(T): unexpected findings=%+v ready=%v", fs, ready)
	}
	if s.CanSwap() {
		t.Fatalf("must not swap while in transaction T")
	}
}

func TestSessionState_ErrorSkipUntilSync(t *testing.T) {
	s := newSessionState(mustTestProfile(t, "hyperdrive"))
	s.SetBackend(1)
	s.OnClientMsg('P', append([]byte("s1\x00SELECT $1\x00"), 0, 0))
	s.OnClientMsg('S', nil)
	s.OnBackendMsg('1', nil)
	s.OnBackendMsg('Z', []byte{'I'})

	// Swap to backend 2 and pipeline Bind(s1) + Execute + Sync.
	s.SetBackend(2)
	s.OnClientMsg('B', []byte("\x00s1\x00"))
	s.OnClientMsg('E', []byte("\x00\x00\x00\x00\x00"))
	s.OnClientMsg('S', nil)

	// Backend 2 rejects Bind with ErrorResponse (26000); Execute must be skipped until Sync.
	fs, _ := s.OnBackendMsg('E', nil)
	if len(fs) != 1 || fs[0].RuleID != "cross-tx-bind" {
		t.Fatalf("expected cross-tx-bind on ErrorResponse, got %+v", fs)
	}
	if s.InFlightLen() != 1 {
		t.Fatalf("expected only Sync remaining in flight, got %d", s.InFlightLen())
	}
	_, ready := s.OnBackendMsg('Z', []byte{'I'})
	if !ready || !s.CanSwap() {
		t.Fatalf("expected idle and swappable after Sync ReadyForQuery")
	}
}

func TestSessionState_FlushAndCopyModes(t *testing.T) {
	s := newSessionState(mustTestProfile(t, "supavisor"))
	s.OnClientMsg('P', append([]byte("\x00SELECT 1\x00"), 0, 0))
	s.OnClientMsg('H', nil) // Flush emits no response and must not mark swappable.
	if s.CanSwap() {
		t.Fatalf("must not swap after Flush without ReadyForQuery")
	}
	s.OnBackendMsg('1', nil)
	s.OnClientMsg('S', nil)
	s.OnBackendMsg('Z', []byte{'I'})
	if !s.CanSwap() {
		t.Fatalf("expected swappable after Z(I)")
	}

	// CopyIn blocks swapping until CommandComplete + Z(I).
	s.OnBackendMsg('G', nil)
	if s.CanSwap() {
		t.Fatalf("must not swap during CopyIn")
	}
	s.OnBackendMsg('C', nil)
	if !s.CanSwap() {
		t.Fatalf("expected swappable after CopyIn CommandComplete while idle")
	}

	// CopyOut blocks swapping until CopyDone.
	s.OnBackendMsg('H', nil)
	if s.CanSwap() {
		t.Fatalf("must not swap during CopyOut")
	}
	s.OnBackendMsg('c', nil)
	if !s.CanSwap() {
		t.Fatalf("expected swappable after CopyOut CopyDone while idle")
	}

	// CopyBoth pins permanently.
	s.OnBackendMsg('W', nil)
	s.OnBackendMsg('c', nil)
	if s.CanSwap() || !s.IsPinned() {
		t.Fatalf("CopyBoth must pin session permanently")
	}
}
