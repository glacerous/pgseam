// Package report renders pgseam summaries in text and JSON formats.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/glacerous/pgseam/internal/rules"
	"github.com/glacerous/pgseam/internal/sqllex"
)

const maxSQLDisplayLen = 140

// Summary is the top-level report payload for both text and JSON output.
type Summary struct {
	Profile     string          `json:"profile"`
	Upstream    string          `json:"upstream"`
	Connections uint64          `json:"connections"`
	Queries     uint64          `json:"queries"`
	Violations  int             `json:"violations"`
	Findings    []rules.Finding `json:"findings"`
}

// Prepare returns a copy of s with Violations populated and optional SQL redaction.
func Prepare(s Summary, redact bool) Summary {
	out := s
	out.Findings = make([]rules.Finding, len(s.Findings))
	for i, f := range s.Findings {
		if redact {
			f.SQL = sqllex.RedactLiterals(f.SQL)
		}
		out.Findings[i] = f
	}
	out.Violations = len(out.Findings)
	return out
}

// WriteJSON writes deterministic indented JSON to w.
func WriteJSON(w io.Writer, s Summary, redact bool) error {
	p := Prepare(s, redact)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(p)
}

// WriteText writes a concise human-readable report to w.
func WriteText(w io.Writer, s Summary, redact bool) error {
	p := Prepare(s, redact)
	if _, err := fmt.Fprintf(w, "pgseam profile=%s upstream=%s conns=%d queries=%d violations=%d\n",
		p.Profile, p.Upstream, p.Connections, p.Queries, p.Violations); err != nil {
		return err
	}
	for _, f := range p.Findings {
		if err := WriteFindingLine(w, f, false); err != nil {
			return err
		}
	}
	return nil
}

// WriteFindingLine prints a single finding block (used for both summaries and live proxy output).
func WriteFindingLine(w io.Writer, f rules.Finding, redact bool) error {
	sql := f.SQL
	if redact {
		sql = sqllex.RedactLiterals(sql)
	}
	sql = normalizeSQL(sql)
	_, err := fmt.Fprintf(w, "  [%s] %s (conn=%d tx=%s) %s\n    sql: %s\n    fix: %s\n",
		f.Severity, f.RuleID, f.ConnID, f.TxState, f.Message, sql, f.Fix)
	return err
}

func normalizeSQL(s string) string {
	fields := strings.Fields(s)
	out := strings.Join(fields, " ")
	runes := []rune(out)
	if len(runes) > maxSQLDisplayLen {
		return string(runes[:maxSQLDisplayLen-3]) + "..."
	}
	return out
}
