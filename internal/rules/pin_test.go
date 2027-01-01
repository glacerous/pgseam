package rules

import (
	"testing"
	"time"
)

func TestPinTracker_StickySessionPin(t *testing.T) {
	var pt PinTracker
	if pt.IsPinned() || pt.Snapshot(1, time.Now()) != nil {
		t.Fatalf("expected unpinned initially")
	}

	// Non-pin findings do not pin.
	pt.RecordFindings([]Finding{{RuleID: "session-set", Severity: "error", SQL: "SET x = 1"}})
	if pt.IsPinned() {
		t.Fatalf("error finding should not mark pin")
	}

	// First pin finding pins sticky until disconnect.
	pt.RecordFindings([]Finding{{RuleID: "large-statement", Severity: "pin", SQL: "SELECT 1"}})
	if !pt.IsPinned() {
		t.Fatalf("expected pinned")
	}

	// Subsequent pin findings do not overwrite the original trigger.
	pt.RecordFindings([]Finding{{RuleID: "cursor-declare", Severity: "pin", SQL: "DECLARE c CURSOR FOR SELECT 1"}})
	pt.RecordQuery()
	pt.RecordQuery()

	snap := pt.Snapshot(7, time.Now().Add(25*time.Millisecond))
	if snap == nil {
		t.Fatalf("expected snapshot")
	}
	if snap.ConnID != 7 || snap.RuleID != "large-statement" || snap.PinnedQueries != 3 || snap.PinnedDurationMs < 20 {
		t.Fatalf("unexpected pin snapshot: %+v", snap)
	}
}
