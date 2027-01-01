package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/glacerous/pgseam/internal/rules"
)

func TestWriteJSONAndText_Redact(t *testing.T) {
	s := Summary{
		Profile:     "supavisor",
		Upstream:    "postgres://postgres@127.0.0.1:5432/postgres?sslmode=disable",
		Connections: 1,
		Queries:     3,
		Findings: []rules.Finding{
			{
				ConnID:   1,
				RuleID:   "session-set-config",
				Severity: "error",
				Profile:  "supavisor",
				TxState:  "idle",
				SQL:      "SELECT\n  set_config('app.secret', 'tok123', false)",
				Message:  "set_config(..., is_local = false) mutates backend session state across pooled transactions",
				Fix:      "Pass true as the 3rd argument",
			},
		},
	}

	var txt bytes.Buffer
	if err := WriteText(&txt, s, true); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	out := txt.String()
	if strings.Contains(out, "tok123") {
		t.Fatalf("secret leaked in redacted text output: %s", out)
	}
	if !strings.Contains(out, "session-set-config") || !strings.Contains(out, "violations=1") {
		t.Fatalf("unexpected text output: %s", out)
	}

	var js bytes.Buffer
	if err := WriteJSON(&js, s, true); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	var decoded Summary
	if err := json.Unmarshal(js.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}
	if decoded.Violations != 1 || strings.Contains(decoded.Findings[0].SQL, "tok123") {
		t.Fatalf("unexpected json output: %s", js.String())
	}
}

func TestNormalizeSQL_UTF8SafeTruncation(t *testing.T) {
	in := "SELECT '" + strings.Repeat("é", maxSQLDisplayLen) + "'"
	out := normalizeSQL(in)
	if !utf8.ValidString(out) {
		t.Fatalf("normalizeSQL produced invalid UTF-8: %q", out)
	}
	if !strings.HasSuffix(out, "...") {
		t.Fatalf("expected ellipsis suffix, got: %q", out)
	}
	if len([]rune(out)) != maxSQLDisplayLen {
		t.Fatalf("got %d runes, want %d", len([]rune(out)), maxSQLDisplayLen)
	}
}
