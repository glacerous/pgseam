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
	Profile           string          `json:"profile"`
	Upstream          string          `json:"upstream"`
	Connections       uint64          `json:"connections"`
	Queries           uint64          `json:"queries"`
	Violations        int             `json:"violations"`
	Suppressed        int             `json:"suppressed,omitempty"`
	PinnedConnections int             `json:"pinned_connections,omitempty"`
	PinnedQueries     uint64          `json:"pinned_queries,omitempty"`
	Pins              []rules.PinInfo `json:"pins,omitempty"`
	Findings          []rules.Finding `json:"findings"`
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
	if len(s.Pins) > 0 {
		out.Pins = make([]rules.PinInfo, len(s.Pins))
		var pq uint64
		for i, pin := range s.Pins {
			if redact {
				pin.SQL = sqllex.RedactLiterals(pin.SQL)
			}
			pq += pin.PinnedQueries
			out.Pins[i] = pin
		}
		out.PinnedConnections = len(out.Pins)
		out.PinnedQueries = pq
	}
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
	if p.PinnedConnections > 0 {
		if _, err := fmt.Fprintf(w, "pgseam pinned_conns=%d pinned_queries=%d\n", p.PinnedConnections, p.PinnedQueries); err != nil {
			return err
		}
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
