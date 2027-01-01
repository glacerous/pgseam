package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name  string      `json:"name"`
	Rules []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string       `json:"id"`
	ShortDescription sarifMessage `json:"shortDescription"`
	Help             sarifMessage `json:"help"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation  `json:"physicalLocation"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifLogicalLocation struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

// WriteSARIF writes a minimal OASIS SARIF 2.1.0 report to w.
// Because wire-level findings have no source file path, physicalLocation uses
// the synthetic URI "pgseam-wire-session" (line 1) with logicalLocations conn=<id>.
func WriteSARIF(w io.Writer, s Summary, redact bool) error {
	p := Prepare(s, redact)
	seenRules := make(map[string]sarifRule)
	results := make([]sarifResult, 0, len(p.Findings))
	for _, f := range p.Findings {
		if _, ok := seenRules[f.RuleID]; !ok {
			seenRules[f.RuleID] = sarifRule{
				ID:               f.RuleID,
				ShortDescription: sarifMessage{Text: f.Message},
				Help:             sarifMessage{Text: f.Fix},
			}
		}
		level := "error"
		if f.Severity == "warn" || f.Severity == "pin" {
			level = "warning"
		}
		results = append(results, sarifResult{
			RuleID:  f.RuleID,
			Level:   level,
			Message: sarifMessage{Text: fmt.Sprintf("%s | sql: %s | fix: %s", f.Message, normalizeSQL(f.SQL), f.Fix)},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: "pgseam-wire-session"},
						Region:           sarifRegion{StartLine: 1},
					},
					LogicalLocations: []sarifLogicalLocation{
						{Name: fmt.Sprintf("conn=%d", f.ConnID), Kind: "module"},
					},
				},
			},
		})
	}
	rulesList := make([]sarifRule, 0, len(seenRules))
	for _, r := range seenRules {
		rulesList = append(rulesList, r)
	}
	doc := sarifLog{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{
			{
				Tool:    sarifTool{Driver: sarifDriver{Name: "pgseam", Rules: rulesList}},
				Results: results,
			},
		},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(doc)
}

// WriteStepSummary writes a compact Markdown summary suitable for GITHUB_STEP_SUMMARY.
func WriteStepSummary(w io.Writer, s Summary, redact bool) error {
	p := Prepare(s, redact)
	var b strings.Builder
	fmt.Fprintf(&b, "### pgseam (`%s`)\n\n", p.Profile)
	fmt.Fprintf(&b, "Connections: **%d** | Queries: **%d** | Violations: **%d**", p.Connections, p.Queries, p.Violations)
	if p.Suppressed > 0 {
		fmt.Fprintf(&b, " | Suppressed: **%d**", p.Suppressed)
	}
	if p.PinnedConnections > 0 {
		fmt.Fprintf(&b, " | Pinned conns: **%d** (%d queries)", p.PinnedConnections, p.PinnedQueries)
	}
	b.WriteString("\n\n")
	if len(p.Findings) == 0 {
		b.WriteString("No transaction-pooling violations found.\n")
	} else {
		b.WriteString("| Severity | Rule | Tx | SQL | Fix |\n")
		b.WriteString("| :--- | :--- | :--- | :--- | :--- |\n")
		for _, f := range p.Findings {
			sql := strings.ReplaceAll(normalizeSQL(f.SQL), "|", `\|`)
			fix := strings.ReplaceAll(f.Fix, "|", `\|`)
			fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | `%s` | %s |\n", f.Severity, f.RuleID, f.TxState, sql, fix)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
