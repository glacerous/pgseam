package rules

import (
	"fmt"
	"strings"

	"github.com/glacerous/pgseam/internal/sqllex"
)

// Finding describes a single transaction-pooling violation or pinning trigger.
type Finding struct {
	ConnID   uint64 `json:"conn_id"`
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Profile  string `json:"profile"`
	TxState  string `json:"tx_state"`
	SQL      string `json:"sql"`
	Message  string `json:"message"`
	Fix      string `json:"fix"`
}

type parsedStmt struct {
	sql       string
	stmts     []sqllex.Statement
	backendID uint64
}

// ConnTracker tracks transaction, prepared-statement, and portal state for one client connection.
type ConnTracker struct {
	profile  Profile
	txByte   byte // 'I' idle, 'T' in tx, 'E' failed tx
	prepared map[string]struct{}
	stmts    map[string]parsedStmt
	portals  map[string]string
}

func NewConnTracker(p Profile) *ConnTracker {
	return &ConnTracker{
		profile:  p,
		txByte:   'I',
		prepared: make(map[string]struct{}),
		stmts:    make(map[string]parsedStmt),
		portals:  make(map[string]string),
	}
}

// SyncTxState updates transaction state from a backend ReadyForQuery ('Z') status byte.
func (c *ConnTracker) SyncTxState(status byte) {
	switch status {
	case 'I', 'T', 'E':
		c.txByte = status
	}
}

// InTx reports whether the connection is currently inside a transaction block.
func (c *ConnTracker) InTx() bool {
	return c.txByte == 'T' || c.txByte == 'E'
}

// TxState returns a short label for reporting.
func (c *ConnTracker) TxState() string {
	switch c.txByte {
	case 'T':
		return "in_tx"
	case 'E':
		return "failed_tx"
	default:
		return "idle"
	}
}

// OnClose removes a closed prepared statement ('S') or portal ('P').
func (c *ConnTracker) OnClose(kind byte, name string) {
	switch kind {
	case 'S':
		if name != "" {
			delete(c.prepared, name)
		}
		delete(c.stmts, name)
	case 'P':
		delete(c.portals, name)
	}
}

// OnSimpleQuery inspects a PostgreSQL Simple Query ('Q') message.
func (c *ConnTracker) OnSimpleQuery(sql string) []Finding {
	var out []Finding
	if c.profile.MaxStmtBytes > 0 && len(sql) > c.profile.MaxStmtBytes {
		out = append(out, c.finding(
			"large-statement",
			c.profile.DefaultSeverity,
			sql,
			fmt.Sprintf("statement is %d bytes (exceeds %d-byte %s limit)", len(sql), c.profile.MaxStmtBytes, c.profile.Name),
			"Keep individual statements under 16 KiB or move large literals into parameters/COPY",
		))
	}
	for _, stmt := range sqllex.SplitStatements(sql) {
		out = append(out, c.analyzeStatement(stmt)...)
		c.updateTxFromStmt(stmt.Tokens)
	}
	return out
}

// OnParse inspects and caches a PostgreSQL Extended Query Parse ('P') message.
// SQL-level hazard checks and tx-state transitions run at OnExecute so
// prepared-but-unexecuted statements do not emit false positives.
func (c *ConnTracker) OnParse(stmtName, sql string, backendID uint64) []Finding {
	var out []Finding

	if c.profile.MaxStmtBytes > 0 && len(sql) > c.profile.MaxStmtBytes {
		out = append(out, c.finding(
			"large-statement",
			c.profile.DefaultSeverity,
			sql,
			fmt.Sprintf("statement is %d bytes (exceeds %d-byte %s limit)", len(sql), c.profile.MaxStmtBytes, c.profile.Name),
			"Keep individual statements under 16 KiB or move large literals into parameters/COPY",
		))
	}

	if stmtName != "" {
		if c.profile.MaxPrepared == 0 {
			out = append(out, c.finding(
				"named-prepared-stmt",
				c.profile.DefaultSeverity,
				sql,
				fmt.Sprintf("named protocol prepared statement %q is not supported by %s transaction mode", stmtName, c.profile.Name),
				"Disable prepared statements in driver (pgx QueryExecModeExec/SimpleProtocol, postgres.js prepare: false, Prisma ?pgbouncer=true)",
			))
		} else if c.profile.MaxPrepared > 0 {
			c.prepared[stmtName] = struct{}{}
			if len(c.prepared) > c.profile.MaxPrepared {
				out = append(out, c.finding(
					"named-prepared-stmt",
					c.profile.DefaultSeverity,
					sql,
					fmt.Sprintf("active named prepared statements (%d) exceeded %s limit (%d)", len(c.prepared), c.profile.Name, c.profile.MaxPrepared),
					"Close unused prepared statements, raise max_prepared_statements, or switch to unnamed statements",
				))
			}
		}
	}

	c.stmts[stmtName] = parsedStmt{
		sql:       sql,
		stmts:     sqllex.SplitStatements(sql),
		backendID: backendID,
	}
	return out
}

// OnBind binds portalName to stmtName and detects cross-backend named statement reuse.
func (c *ConnTracker) OnBind(portalName, stmtName string, backendID uint64) []Finding {
	c.portals[portalName] = stmtName
	if stmtName == "" {
		return nil
	}
	parsed, ok := c.stmts[stmtName]
	if !ok {
		return nil
	}
	if parsed.backendID != 0 && backendID != 0 && parsed.backendID != backendID {
		return []Finding{c.finding(
			"cross-tx-bind",
			c.profile.DefaultSeverity,
			parsed.sql,
			fmt.Sprintf("named prepared statement %q parsed on backend=%d was bound on backend=%d after transaction swap", stmtName, parsed.backendID, backendID),
			"Use unnamed statements (pgx QueryExecModeExec/SimpleProtocol) or close/re-prepare within the same transaction",
		)}
	}
	return nil
}

// OnExecute analyzes the SQL of the statement bound to portalName and advances tx state.
func (c *ConnTracker) OnExecute(portalName string) []Finding {
	stmtName, ok := c.portals[portalName]
	if !ok {
		return nil
	}
	parsed, ok := c.stmts[stmtName]
	if !ok {
		return nil
	}
	var out []Finding
	for _, stmt := range parsed.stmts {
		out = append(out, c.analyzeStatement(stmt)...)
		c.updateTxFromStmt(stmt.Tokens)
	}
	return out
}

func (c *ConnTracker) finding(ruleID, severity, sql, msg, fix string) Finding {
	return Finding{
		RuleID:   ruleID,
		Severity: severity,
		Profile:  c.profile.Name,
		TxState:  c.TxState(),
		SQL:      sql,
		Message:  msg,
		Fix:      fix,
	}
}

func (c *ConnTracker) clearPrepared() {
	clear(c.prepared)
	clear(c.stmts)
}

func (c *ConnTracker) updateTxFromStmt(toks []sqllex.Token) {
	if len(toks) == 0 || toks[0].Kind != sqllex.TokIdent {
		return
	}
	switch toks[0].Lower {
	case "begin":
		c.txByte = 'T'
	case "start":
		if isIdent(toks, 1, "transaction") {
			c.txByte = 'T'
		}
	case "commit", "end", "abort":
		if hasTokenSeq(toks, "and", "chain") {
			c.txByte = 'T'
			return
		}
		c.txByte = 'I'
	case "rollback":
		// ROLLBACK TO [SAVEPOINT] stays inside the current transaction.
		if isIdent(toks, 1, "to") {
			return
		}
		if hasTokenSeq(toks, "and", "chain") {
			c.txByte = 'T'
			return
		}
		c.txByte = 'I'
	case "prepare":
		if isIdent(toks, 1, "transaction") {
			c.txByte = 'I'
		}
	}
}

func (c *ConnTracker) analyzeStatement(stmt sqllex.Statement) []Finding {
	toks := stmt.Tokens
	if len(toks) == 0 {
		return nil
	}

	var out []Finding
	sev := c.profile.DefaultSeverity

	if toks[0].Kind == sqllex.TokIdent {
		switch toks[0].Lower {
		case "prepare":
			if isIdent(toks, 1, "transaction") {
				out = append(out, c.finding(
					"prepare-transaction",
					sev,
					stmt.SQL,
					"PREPARE TRANSACTION (2PC) is incompatible with transaction pooling and pins proxy sessions",
					"Avoid two-phase commit over pooled connections; use a direct session connection if required",
				))
			} else {
				out = append(out, c.finding(
					"sql-prepare",
					sev,
					stmt.SQL,
					"SQL-level prepare is tied to one backend session and breaks transaction pooling",
					"Use unnamed protocol queries or parameterized driver calls instead of SQL PREPARE/EXECUTE",
				))
			}
		case "execute":
			out = append(out, c.finding(
				"sql-prepare",
				sev,
				stmt.SQL,
				"SQL-level execute is tied to one backend session and breaks transaction pooling",
				"Use unnamed protocol queries or parameterized driver calls instead of SQL PREPARE/EXECUTE",
			))
		case "deallocate":
			if isIdent(toks, 1, "all") {
				c.clearPrepared()
				if !c.profile.AllowDeallocateAll {
					out = append(out, c.finding(
						"sql-prepare",
						sev,
						stmt.SQL,
						"SQL-level DEALLOCATE is tied to one backend session and breaks transaction pooling",
						"Remove manual DEALLOCATE or switch driver to unnamed statements",
					))
				}
			} else {
				nameIdx := 1
				if isIdent(toks, 1, "prepare") {
					nameIdx = 2
				}
				if nameIdx < len(toks) && (toks[nameIdx].Kind == sqllex.TokIdent || toks[nameIdx].Kind == sqllex.TokQuotedIdent) {
					name := toks[nameIdx].Raw
					if toks[nameIdx].Kind == sqllex.TokQuotedIdent {
						name = strings.Trim(name, `"`)
					}
					delete(c.prepared, name)
					delete(c.stmts, name)
				}
				out = append(out, c.finding(
					"sql-prepare",
					sev,
					stmt.SQL,
					"SQL-level DEALLOCATE is tied to one backend session and breaks transaction pooling",
					"Remove manual DEALLOCATE or switch driver to unnamed statements",
				))
			}
		case "set":
			if isIdent(toks, 1, "local") {
				if !c.InTx() {
					out = append(out, c.finding(
						"set-local-outside-tx",
						"warn",
						stmt.SQL,
						"SET LOCAL outside an explicit transaction block is a no-op in PostgreSQL",
						"Wrap SET LOCAL and dependent queries inside BEGIN ... COMMIT",
					))
				}
			} else if !isIdent(toks, 1, "transaction") && !isIdent(toks, 1, "constraints") {
				out = append(out, c.finding(
					"session-set",
					sev,
					stmt.SQL,
					"session-scoped SET leaks state onto pooled backend connections",
					"Use SET LOCAL inside a transaction block (or pooler startup options)",
				))
			}
		case "reset":
			out = append(out, c.finding(
				"session-set",
				sev,
				stmt.SQL,
				"session-scoped RESET conflicts with transaction pooling",
				"Use SET LOCAL inside transactions instead of session RESET",
			))
		case "create":
			if kind, ok := createTempObjectKind(toks); ok {
				if kind != "table" {
					out = append(out, c.finding(
						"temp-table",
						sev,
						stmt.SQL,
						fmt.Sprintf("TEMP %s persists on a pooled backend session", strings.ToUpper(kind)),
						"Avoid temporary objects on pooled connections or drop them explicitly within the same transaction",
					))
				} else if !hasTokenSeq(toks, "on", "commit", "drop") {
					out = append(out, c.finding(
						"temp-table",
						sev,
						stmt.SQL,
						"TEMP TABLE without ON COMMIT DROP persists on a pooled backend session",
						"Add ON COMMIT DROP and run inside an explicit BEGIN ... COMMIT block",
					))
				} else if !c.InTx() {
					out = append(out, c.finding(
						"temp-table",
						sev,
						stmt.SQL,
						"TEMP TABLE with ON COMMIT DROP outside a transaction drops immediately on autocommit",
						"Run CREATE TEMP TABLE ... ON COMMIT DROP inside BEGIN ... COMMIT",
					))
				}
			}
		case "listen", "unlisten":
			out = append(out, c.finding(
				"listen-unlisten",
				sev,
				stmt.SQL,
				fmt.Sprintf("%s requires a dedicated backend session and breaks transaction pooling", toks[0].Lower),
				"Use a direct session-mode connection for LISTEN/UNLISTEN",
			))
		case "declare":
			if hasTokenSeq(toks, "with", "hold") {
				out = append(out, c.finding(
					"cursor-with-hold",
					sev,
					stmt.SQL,
					"WITH HOLD cursor outlives the transaction and breaks transaction pooling",
					"Use a regular cursor inside BEGIN ... COMMIT or paginate with WHERE/LIMIT",
				))
			} else if c.profile.Name == "rds-proxy" {
				out = append(out, c.finding(
					"cursor-declare",
					"pin",
					stmt.SQL,
					"DECLARE cursor pins the AWS RDS Proxy session",
					"Paginate with WHERE/LIMIT instead of declaring cursors over RDS Proxy",
				))
			}
		case "discard":
			if isIdent(toks, 1, "all") || isIdent(toks, 1, "plans") {
				c.clearPrepared()
			}
			if !(c.profile.AllowDiscardAll && isIdent(toks, 1, "all")) {
				out = append(out, c.finding(
					"session-discard",
					sev,
					stmt.SQL,
					"DISCARD clears backend session state and is unsupported in this pooler mode",
					"Remove DISCARD calls and use transaction-local state (SET LOCAL)",
				))
			}
		case "load":
			out = append(out, c.finding(
				"session-load",
				sev,
				stmt.SQL,
				"LOAD modifies backend session state and breaks transaction pooling",
				"Configure shared_preload_libraries on the server instead of session LOAD",
			))
		}
	}

	// Scan function calls anywhere in the statement (SELECT, WITH, DO excluded since dollar-quoted).
	out = append(out, c.scanFunctionCalls(stmt.SQL, toks)...)
	return out
}

var sessionAdvisoryFuncs = map[string]bool{
	"pg_advisory_lock":            true,
	"pg_advisory_lock_shared":     true,
	"pg_try_advisory_lock":        true,
	"pg_try_advisory_lock_shared": true,
	"pg_advisory_unlock":          true,
	"pg_advisory_unlock_shared":   true,
	"pg_advisory_unlock_all":      true,
}

func (c *ConnTracker) scanFunctionCalls(stmtSQL string, toks []sqllex.Token) []Finding {
	var out []Finding
	sev := c.profile.DefaultSeverity

	for i := 0; i+1 < len(toks); i++ {
		if toks[i].Kind != sqllex.TokIdent || toks[i+1].Kind != sqllex.TokLParen {
			continue
		}
		// Allow bare name or pg_catalog.<name>; skip other schema prefixes.
		if i >= 2 && toks[i-1].Kind == sqllex.TokDot && toks[i-2].Kind == sqllex.TokIdent && toks[i-2].Lower != "pg_catalog" {
			continue
		}

		fn := toks[i].Lower
		if sessionAdvisoryFuncs[fn] {
			out = append(out, c.finding(
				"session-advisory-lock",
				sev,
				stmtSQL,
				fmt.Sprintf("%s() is session-scoped and leaks or orphans locks under transaction pooling", fn),
				"Use pg_advisory_xact_lock() / pg_try_advisory_xact_lock() inside BEGIN ... COMMIT",
			))
			continue
		}

		if fn == "set_config" {
			if arg, ok := nthCallArg(toks, i+1, 2); ok && isExplicitFalseOrNull(arg) {
				out = append(out, c.finding(
					"session-set-config",
					sev,
					stmtSQL,
					"set_config(..., is_local = false/NULL) mutates backend session state across pooled transactions",
					"Pass true as the 3rd argument: set_config(name, value, true) inside BEGIN ... COMMIT",
				))
			}
		}
	}

	return out
}

func isIdent(toks []sqllex.Token, idx int, want string) bool {
	return idx < len(toks) && toks[idx].Kind == sqllex.TokIdent && toks[idx].Lower == want
}

func createTempObjectKind(toks []sqllex.Token) (string, bool) {
	if !isIdent(toks, 0, "create") {
		return "", false
	}
	i := 1
	if isIdent(toks, i, "local") || isIdent(toks, i, "global") {
		i++
	}
	if !isIdent(toks, i, "temp") && !isIdent(toks, i, "temporary") {
		return "", false
	}
	if i+1 >= len(toks) || toks[i+1].Kind != sqllex.TokIdent {
		return "", false
	}
	switch toks[i+1].Lower {
	case "table", "view", "sequence":
		return toks[i+1].Lower, true
	default:
		return "", false
	}
}

func hasTokenSeq(toks []sqllex.Token, seq ...string) bool {
	if len(seq) == 0 || len(toks) < len(seq) {
		return false
	}
	for i := 0; i <= len(toks)-len(seq); i++ {
		matched := true
		for j, want := range seq {
			if toks[i+j].Kind != sqllex.TokIdent || toks[i+j].Lower != want {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

// nthCallArg extracts tokens of the 0-indexed top-level argument inside a call
// whose opening '(' is at openIdx.
func nthCallArg(toks []sqllex.Token, openIdx, wantIdx int) ([]sqllex.Token, bool) {
	depth := 0
	argIdx := 0
	start := openIdx + 1
	for i := openIdx; i < len(toks); i++ {
		switch toks[i].Kind {
		case sqllex.TokLParen:
			depth++
		case sqllex.TokRParen:
			depth--
			if depth == 0 {
				if argIdx == wantIdx && i > start {
					return toks[start:i], true
				}
				return nil, false
			}
		case sqllex.TokComma:
			if depth == 1 {
				if argIdx == wantIdx {
					return toks[start:i], i > start
				}
				argIdx++
				start = i + 1
			}
		}
	}
	return nil, false
}

func isExplicitFalseOrNull(arg []sqllex.Token) bool {
	if len(arg) != 1 {
		return false
	}
	tok := arg[0]
	switch tok.Kind {
	case sqllex.TokIdent:
		switch tok.Lower {
		case "false", "f", "off", "no", "n", "null":
			return true
		}
	case sqllex.TokNumber:
		return tok.Raw == "0"
	case sqllex.TokString:
		inner := strings.TrimSpace(strings.Trim(tok.Lower, "'"))
		switch inner {
		case "false", "f", "off", "0", "no", "n":
			return true
		}
	}
	return false
}
