package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/glacerous/pgseam/internal/rules"
)

func TestWriteSARIFAndStepSummary(t *testing.T) {
	s := Summary{
		Profile:     "rds-proxy",
		Connections: 2,
		Queries:     5,
		Suppressed:  1,
		Pins:        []rules.PinInfo{{ConnID: 1, RuleID: "cursor-declare", SQL: "DECLARE c CURSOR FOR SELECT 's'", PinnedQueries: 3}},
		Findings: []rules.Finding{
			{ConnID: 1, RuleID: "cursor-declare", Severity: "pin", Profile: "rds-proxy", TxState: "in_tx", SQL: "DECLARE c CURSOR FOR SELECT 'secret'", Message: "cursor pins session", Fix: "Paginate with WHERE/LIMIT"},
		},
	}

	var sarif bytes.Buffer
	if err := WriteSARIF(&sarif, s, true); err != nil {
		t.Fatalf("WriteSARIF: %v", err)
	}
	if strings.Contains(sarif.String(), "secret") {
		t.Fatalf("secret leaked in redacted SARIF")
	}
	var doc sarifLog
	if err := json.Unmarshal(sarif.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 1 {
		t.Fatalf("unexpected SARIF doc: %+v", doc)
	}
	if doc.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI != "pgseam-wire-session" {
		t.Fatalf("unexpected SARIF URI")
	}

	var md bytes.Buffer
	if err := WriteStepSummary(&md, s, true); err != nil {
		t.Fatalf("WriteStepSummary: %v", err)
	}
	out := md.String()
	if strings.Contains(out, "secret") || !strings.Contains(out, "cursor-declare") || !strings.Contains(out, "Suppressed: **1**") {
		t.Fatalf("unexpected step summary: %s", out)
	}
}
