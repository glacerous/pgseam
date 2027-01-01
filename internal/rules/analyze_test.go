package rules

import (
	"fmt"
	"strings"
	"testing"
)

func mustProfile(t *testing.T, name string) Profile {
	t.Helper()
	p, err := GetProfile(name)
	if err != nil {
		t.Fatalf("GetProfile(%q): %v", name, err)
	}
	return p
}

func ruleIDs(findings []Finding) []string {
	out := make([]string, len(findings))
	for i, f := range findings {
		out[i] = f.RuleID
	}
	return out
}

func assertRules(t *testing.T, got []Finding, want ...string) {
	t.Helper()
	ids := ruleIDs(got)
	if len(ids) != len(want) {
		t.Fatalf("got rules %v, want %v (findings: %+v)", ids, want, got)
	}
	for i := range want {
		if ids[i] != want[i] {
			t.Fatalf("rule[%d] = %q, want %q (all: %v)", i, ids[i], want[i], ids)
		}
	}
}

func TestRules_SafeQueriesZeroFindings(t *testing.T) {
	tr := NewConnTracker(mustProfile(t, "supavisor"))
	cases := []string{
		"SELECT 1",
		"BEGIN; SET LOCAL search_path = public; SELECT set_config('app.t', '1', true); SELECT pg_advisory_xact_lock(1); CREATE TEMP TABLE tmp_a(id int) ON COMMIT DROP; COMMIT;",
		"BEGIN; SET TRANSACTION ISOLATION LEVEL READ COMMITTED; SET CONSTRAINTS ALL DEFERRED; COMMIT;",
		"SELECT 'SET search_path = bad; pg_advisory_lock(1)'",
		"/* SET foo = bar; */ SELECT $$PREPARE x AS SELECT 1$$",
		"SELECT set_config('app.tenant', $1, $2)",
		"SELECT pg_catalog.pg_advisory_xact_lock_shared(42)",
		"SELECT myschema.pg_advisory_lock(1)",
	}
	for _, sql := range cases {
		if got := tr.OnSimpleQuery(sql); len(got) != 0 {
			t.Errorf("SQL %q produced unexpected findings: %+v", sql, got)
		}
	}
}

func TestRules_SessionHazardsCaught(t *testing.T) {
	cases := []struct {
		name string
		sql  string
		want []string
	}{
		{"session SET", "SET search_path = app", []string{"session-set"}},
		{"RESET ALL", "RESET ALL", []string{"session-set"}},
		{"SET LOCAL outside tx", "SET LOCAL work_mem = '4MB'", []string{"set-local-outside-tx"}},
		{"set_config false", "SELECT set_config('app.tenant', 'a', false)", []string{"session-set-config"}},
		{"set_config string false", "SELECT pg_catalog.set_config('app.tenant', 'a', 'f')", []string{"session-set-config"}},
		{"bare temp table", "CREATE TEMP TABLE t(id int)", []string{"temp-table"}},
		{"temp table ON COMMIT DROP outside tx", "CREATE TEMPORARY TABLE t(id int) ON COMMIT DROP", []string{"temp-table"}},
		{"advisory lock", "SELECT pg_advisory_lock(1)", []string{"session-advisory-lock"}},
		{"try advisory lock shared", "SELECT pg_try_advisory_lock_shared(1)", []string{"session-advisory-lock"}},
		{"advisory unlock all", "SELECT pg_advisory_unlock_all()", []string{"session-advisory-lock"}},
		{"sql prepare execute deallocate", "PREPARE p AS SELECT 1; EXECUTE p; DEALLOCATE p;", []string{"sql-prepare", "sql-prepare", "sql-prepare"}},
		{"listen unlisten", "LISTEN ch; UNLISTEN ch;", []string{"listen-unlisten", "listen-unlisten"}},
		{"cursor with hold", "BEGIN; DECLARE c CURSOR WITH HOLD FOR SELECT 1; COMMIT;", []string{"cursor-with-hold"}},
		{"discard all on supavisor", "DISCARD ALL", []string{"session-discard"}},
		{"load extension", "LOAD 'pg_stat_statements'", []string{"session-load"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := NewConnTracker(mustProfile(t, "supavisor"))
			assertRules(t, tr.OnSimpleQuery(tc.sql), tc.want...)
		})
	}
}

func TestRules_ProfileDifferences(t *testing.T) {
	// Named Parse: fails on supavisor/strict/rds-proxy, allowed on hyperdrive, capped on pgbouncer.
	for _, p := range []string{"supavisor", "strict", "rds-proxy"} {
		tr := NewConnTracker(mustProfile(t, p))
		assertRules(t, tr.OnParse("stmt_1", "SELECT $1", 1), "named-prepared-stmt")
	}

	hd := NewConnTracker(mustProfile(t, "hyperdrive"))
	for i := 0; i < 50; i++ {
		assertRules(t, hd.OnParse(fmt.Sprintf("s%d", i), "SELECT 1", 1))
	}

	pgb := mustProfile(t, "pgbouncer")
	pgb.MaxPrepared = 2
	tr := NewConnTracker(pgb)
	assertRules(t, tr.OnParse("s1", "SELECT 1", 1))
	assertRules(t, tr.OnParse("s2", "SELECT 1", 1))
	assertRules(t, tr.OnParse("s3", "SELECT 1", 1), "named-prepared-stmt")
	tr.OnClose('S', "s1")
	tr.OnClose('S', "s3")
	assertRules(t, tr.OnParse("s4", "SELECT 1", 1))

	// DISCARD ALL & DEALLOCATE ALL allowed on pgbouncer/neon, rejected on supavisor.
	for _, p := range []string{"pgbouncer", "neon"} {
		pt := NewConnTracker(mustProfile(t, p))
		assertRules(t, pt.OnSimpleQuery("DISCARD ALL; DEALLOCATE ALL;"))
	}

	// >16 KiB query triggers large-statement ONLY on rds-proxy.
	bigSQL := "SELECT '" + strings.Repeat("a", 16385) + "'"
	rds := NewConnTracker(mustProfile(t, "rds-proxy"))
	f := rds.OnSimpleQuery(bigSQL)
	assertRules(t, f, "large-statement")
	if f[0].Severity != "pin" {
		t.Fatalf("rds-proxy severity = %q, want pin", f[0].Severity)
	}
	sup := NewConnTracker(mustProfile(t, "supavisor"))
	assertRules(t, sup.OnSimpleQuery(bigSQL))
}

func TestRules_RollbackToSavepointStaysInTx(t *testing.T) {
	tr := NewConnTracker(mustProfile(t, "supavisor"))
	assertRules(t, tr.OnSimpleQuery("BEGIN; SAVEPOINT sp1; ROLLBACK TO SAVEPOINT sp1; SET LOCAL work_mem = '8MB'; COMMIT;"))
}

func TestRules_V2LifecycleAndEdgeCases(t *testing.T) {
	t.Run("Parse does not mutate tx or fire set-local-outside-tx until Execute", func(t *testing.T) {
		tr := NewConnTracker(mustProfile(t, "supavisor"))
		assertRules(t, tr.OnParse("", "BEGIN", 1))
		if tr.InTx() {
			t.Fatalf("OnParse(BEGIN) must not enter tx")
		}
		assertRules(t, tr.OnBind("", "", 1))
		assertRules(t, tr.OnExecute(""))
		if !tr.InTx() {
			t.Fatalf("OnExecute(BEGIN) should enter tx")
		}

		// Preparing SET LOCAL outside tx must not warn if executed inside tx.
		tr2 := NewConnTracker(mustProfile(t, "hyperdrive"))
		assertRules(t, tr2.OnParse("set_loc", "SET LOCAL work_mem = '4MB'", 1))
		tr2.SyncTxState('T')
		assertRules(t, tr2.OnBind("p1", "set_loc", 1))
		assertRules(t, tr2.OnExecute("p1"))
	})

	t.Run("cross-tx-bind detected when backend changes", func(t *testing.T) {
		tr := NewConnTracker(mustProfile(t, "hyperdrive"))
		assertRules(t, tr.OnParse("s1", "SELECT $1", 1))
		assertRules(t, tr.OnBind("", "s1", 1))
		assertRules(t, tr.OnBind("", "s1", 2), "cross-tx-bind")
	})

	t.Run("ABORT, AND CHAIN, PREPARE TRANSACTION, temp view/sequence, set_config NULL/whitespace", func(t *testing.T) {
		tr := NewConnTracker(mustProfile(t, "supavisor"))
		assertRules(t, tr.OnSimpleQuery("BEGIN; COMMIT AND CHAIN; SET LOCAL work_mem = '1MB'; ABORT;"))
		if tr.InTx() {
			t.Fatalf("ABORT should exit tx")
		}
		assertRules(t, tr.OnSimpleQuery("BEGIN; ROLLBACK AND CHAIN; SET LOCAL work_mem = '1MB'; COMMIT;"))
		assertRules(t, tr.OnSimpleQuery("BEGIN; PREPARE TRANSACTION 'gid1';"), "prepare-transaction")
		if tr.InTx() {
			t.Fatalf("PREPARE TRANSACTION should leave tx state")
		}
		assertRules(t, tr.OnSimpleQuery("CREATE TEMP VIEW tv AS SELECT 1;"), "temp-table")
		assertRules(t, tr.OnSimpleQuery("CREATE TEMPORARY SEQUENCE ts;"), "temp-table")
		assertRules(t, tr.OnSimpleQuery("SELECT set_config('app.k', 'v', NULL);"), "session-set-config")
		assertRules(t, tr.OnSimpleQuery("SELECT set_config('app.k', 'v', ' false ');"), "session-set-config")
	})

	t.Run("DISCARD ALL and DEALLOCATE ALL clear prepared cache", func(t *testing.T) {
		pgb := mustProfile(t, "pgbouncer")
		pgb.MaxPrepared = 2
		tr := NewConnTracker(pgb)
		assertRules(t, tr.OnParse("s1", "SELECT 1", 1))
		assertRules(t, tr.OnParse("s2", "SELECT 1", 1))
		assertRules(t, tr.OnSimpleQuery("DISCARD ALL;"))
		assertRules(t, tr.OnParse("s3", "SELECT 1", 1))
		assertRules(t, tr.OnParse("s4", "SELECT 1", 1))
		assertRules(t, tr.OnSimpleQuery("DEALLOCATE ALL;"))
		assertRules(t, tr.OnParse("s5", "SELECT 1", 1))
	})

	t.Run("rds-proxy pins on regular DECLARE cursor, not SET LOCAL", func(t *testing.T) {
		rds := NewConnTracker(mustProfile(t, "rds-proxy"))
		f := rds.OnSimpleQuery("BEGIN; SET LOCAL search_path = public; DECLARE c CURSOR FOR SELECT 1; COMMIT;")
		assertRules(t, f, "cursor-declare")
		if f[0].Severity != "pin" {
			t.Fatalf("got severity %q, want pin", f[0].Severity)
		}

		sup := NewConnTracker(mustProfile(t, "supavisor"))
		assertRules(t, sup.OnSimpleQuery("BEGIN; DECLARE c CURSOR FOR SELECT 1; COMMIT;"))
	})
}
