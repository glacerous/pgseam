// Package rules implements PostgreSQL transaction-pooling profiles and
// per-connection wire/SQL violation checks.
package rules

import (
	"fmt"
	"strings"
)

// Profile defines the transaction-pooling constraints of a target pooler.
type Profile struct {
	Name               string
	Description        string
	MaxPrepared        int    // 0 = disallowed, -1 = unlimited, >0 = max active named statements
	AllowDiscardAll    bool   // allow DISCARD ALL (PgBouncer 1.22+, Neon)
	AllowDeallocateAll bool   // allow DEALLOCATE ALL (PgBouncer 1.22+, Neon)
	MaxStmtBytes       int    // 0 = unlimited; RDS Proxy pins on >16 KiB statements
	DefaultSeverity    string // "error" or "pin"
}

var profiles = map[string]Profile{
	"strict": {
		Name:               "strict",
		Description:        "Strictest transaction-pooling rules (no named prepared statements)",
		MaxPrepared:        0,
		AllowDiscardAll:    false,
		AllowDeallocateAll: false,
		MaxStmtBytes:       0,
		DefaultSeverity:    "error",
	},
	"supavisor": {
		Name:               "supavisor",
		Description:        "Supabase Supavisor transaction mode (:6543)",
		MaxPrepared:        0,
		AllowDiscardAll:    false,
		AllowDeallocateAll: false,
		MaxStmtBytes:       0,
		DefaultSeverity:    "error",
	},
	"pgbouncer": {
		Name:               "pgbouncer",
		Description:        "PgBouncer 1.22+ transaction pooling (default max_prepared_statements=200)",
		MaxPrepared:        200,
		AllowDiscardAll:    true,
		AllowDeallocateAll: true,
		MaxStmtBytes:       0,
		DefaultSeverity:    "error",
	},
	"neon": {
		Name:               "neon",
		Description:        "Neon pooled connection (PgBouncer, max_prepared_statements=1000)",
		MaxPrepared:        1000,
		AllowDiscardAll:    true,
		AllowDeallocateAll: true,
		MaxStmtBytes:       0,
		DefaultSeverity:    "error",
	},
	"hyperdrive": {
		Name:               "hyperdrive",
		Description:        "Cloudflare Hyperdrive transaction pooling",
		MaxPrepared:        -1,
		AllowDiscardAll:    false,
		AllowDeallocateAll: false,
		MaxStmtBytes:       0,
		DefaultSeverity:    "error",
	},
	"rds-proxy": {
		Name:               "rds-proxy",
		Description:        "AWS RDS Proxy PostgreSQL multiplexing (flags pinning triggers)",
		MaxPrepared:        0,
		AllowDiscardAll:    false,
		AllowDeallocateAll: false,
		MaxStmtBytes:       16384,
		DefaultSeverity:    "pin",
	},
}

var profileOrder = []string{
	"supavisor",
	"pgbouncer",
	"neon",
	"hyperdrive",
	"rds-proxy",
	"strict",
}

// GetProfile looks up a named profile (case-insensitive).
func GetProfile(name string) (Profile, error) {
	p, ok := profiles[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return Profile{}, fmt.Errorf("unknown profile %q (valid: %s)", name, strings.Join(profileOrder, ", "))
	}
	return p, nil
}

// ListProfiles returns all built-in profiles in stable display order.
func ListProfiles() []Profile {
	out := make([]Profile, 0, len(profileOrder))
	for _, name := range profileOrder {
		out = append(out, profiles[name])
	}
	return out
}
