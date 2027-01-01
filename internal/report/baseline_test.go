package report

import (
	"path/filepath"
	"testing"

	"github.com/glacerous/pgseam/internal/rules"
)

func TestBaseline_FingerprintAndRoundTrip(t *testing.T) {
	f1 := rules.Finding{RuleID: "session-set-config", Profile: "supavisor", ConnID: 1, SQL: "SELECT set_config('app.t', 'a', false)"}
	f2 := rules.Finding{RuleID: "session-set-config", Profile: "supavisor", ConnID: 9, SQL: "SELECT\n  set_config('app.t', 'secret-2', false)"}
	if Fingerprint(f1) != Fingerprint(f2) {
		t.Fatalf("expected identical fingerprint for same redacted SQL across conns")
	}

	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := WriteBaseline(path, []rules.Finding{f1, f2}); err != nil {
		t.Fatalf("WriteBaseline: %v", err)
	}
	base, err := LoadBaseline(path)
	if err != nil {
		t.Fatalf("LoadBaseline: %v", err)
	}
	if len(base) != 1 {
		t.Fatalf("expected 1 deduplicated baseline entry, got %d", len(base))
	}

	f3 := rules.Finding{RuleID: "session-set", Profile: "supavisor", ConnID: 2, SQL: "SET search_path = app"}
	active, sup := FilterFindings([]rules.Finding{f1, f3}, nil, base)
	if sup != 1 || len(active) != 1 || active[0].RuleID != "session-set" {
		t.Fatalf("unexpected filter result: active=%+v suppressed=%d", active, sup)
	}

	active2, sup2 := FilterFindings([]rules.Finding{f1, f3}, map[string]struct{}{"session-set": {}}, nil)
	if sup2 != 1 || len(active2) != 1 || active2[0].RuleID != "session-set-config" {
		t.Fatalf("unexpected ignore-rule result: active=%+v suppressed=%d", active2, sup2)
	}
}
