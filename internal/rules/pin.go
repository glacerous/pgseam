package rules

import "time"

// PinInfo captures sticky AWS RDS Proxy session pinning state for one client connection.
type PinInfo struct {
	ConnID           uint64 `json:"conn_id"`
	RuleID           string `json:"rule_id"`
	SQL              string `json:"sql"`
	PinnedQueries    uint64 `json:"pinned_queries"`
	PinnedDurationMs int64  `json:"pinned_duration_ms"`
}

// PinTracker tracks whether a client connection became sticky-pinned and for how long.
type PinTracker struct {
	pinned   bool
	ruleID   string
	sql      string
	pinnedAt time.Time
	queries  uint64
}

// RecordQuery counts a query executed on this connection (counted as pinned once pinned).
func (p *PinTracker) RecordQuery() {
	if p.pinned {
		p.queries++
	}
}

// RecordFindings pins the connection on the first finding with severity "pin".
func (p *PinTracker) RecordFindings(fs []Finding) {
	if p.pinned {
		return
	}
	for _, f := range fs {
		if f.Severity == "pin" {
			p.pinned = true
			p.ruleID = f.RuleID
			p.sql = f.SQL
			p.pinnedAt = time.Now()
			p.queries = 1
			return
		}
	}
}

// IsPinned reports whether the connection is currently pinned.
func (p *PinTracker) IsPinned() bool {
	return p.pinned
}

// Snapshot returns a PinInfo summary if pinned, or nil otherwise.
func (p *PinTracker) Snapshot(connID uint64, now time.Time) *PinInfo {
	if !p.pinned {
		return nil
	}
	dur := now.Sub(p.pinnedAt).Milliseconds()
	if dur < 0 {
		dur = 0
	}
	return &PinInfo{
		ConnID:           connID,
		RuleID:           p.ruleID,
		SQL:              p.sql,
		PinnedQueries:    p.queries,
		PinnedDurationMs: dur,
	}
}
