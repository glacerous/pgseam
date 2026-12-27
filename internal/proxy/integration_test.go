package proxy

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glacerous/pgseam/internal/rules"
	"github.com/jackc/pgx/v5"
)

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("find free port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// startTempPostgres starts a temporary local PostgreSQL cluster strictly on D:
// (inside the repo's gitignored .tmp-pgtest directory) and tears it down cleanly.
func startTempPostgres(t *testing.T) string {
	t.Helper()
	initdbBin, err := exec.LookPath("initdb")
	if err != nil {
		t.Skip("initdb not found in PATH")
	}
	pgCtlBin, err := exec.LookPath("pg_ctl")
	if err != nil {
		t.Skip("pg_ctl not found in PATH")
	}

	baseDir := filepath.Join("..", "..", ".tmp-pgtest")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", baseDir, err)
	}
	rootDir, err := os.MkdirTemp(baseDir, "pg-*")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	absDir := filepath.Join(absRoot, "data")

	initLog := filepath.Join(absRoot, "initdb.log")
	f, err := os.Create(initLog)
	if err != nil {
		t.Fatalf("create initdb log: %v", err)
	}
	initCmd := exec.Command(initdbBin, "-A", "trust", "-U", "postgres", "--no-locale", "-E", "UTF8", "-D", absDir)
	initCmd.Stdout = f
	initCmd.Stderr = f
	initErr := initCmd.Run()
	_ = f.Close()
	if initErr != nil {
		out, _ := os.ReadFile(initLog)
		_ = os.RemoveAll(absRoot)
		t.Fatalf("initdb failed: %v\n%s", initErr, string(out))
	}

	port := freeTCPPort(t)
	pgLog := filepath.Join(absRoot, "postgres.log")
	pgOpts := fmt.Sprintf("-p %d -h 127.0.0.1 -k %s", port, absRoot)
	startCmd := exec.Command(pgCtlBin, "-D", absDir, "-l", pgLog, "-o", pgOpts, "start")
	// Leave Stdout/Stderr nil so postgres.exe never inherits Go test pipes on Windows.
	startCmd.Stdout = nil
	startCmd.Stderr = nil
	if err := startCmd.Run(); err != nil {
		out, _ := os.ReadFile(pgLog)
		_ = os.RemoveAll(absRoot)
		t.Fatalf("pg_ctl start failed: %v\n%s", err, string(out))
	}

	t.Cleanup(func() {
		stopCmd := exec.Command(pgCtlBin, "-D", absDir, "-m", "immediate", "stop")
		stopCmd.Stdout = nil
		stopCmd.Stderr = nil
		_ = stopCmd.Run()
		_ = os.RemoveAll(absRoot)
	})

	return fmt.Sprintf("postgres://postgres@127.0.0.1:%d/postgres?sslmode=disable", port)
}

func startTestProxy(t *testing.T, upstreamDSN, profileName string) (*Proxy, string) {
	t.Helper()
	prof, err := rules.GetProfile(profileName)
	if err != nil {
		t.Fatalf("GetProfile(%q): %v", profileName, err)
	}
	upCfg, err := ParseUpstreamDSN(upstreamDSN)
	if err != nil {
		t.Fatalf("ParseUpstreamDSN: %v", err)
	}
	px, err := Start(Options{
		ListenAddr: "127.0.0.1:0",
		Upstream:   upCfg,
		Profile:    prof,
	})
	if err != nil {
		t.Fatalf("Start proxy: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = px.Close(ctx)
	})
	proxiedDSN, err := RewriteDSN(upstreamDSN, px.Addr())
	if err != nil {
		t.Fatalf("RewriteDSN: %v", err)
	}
	return px, proxiedDSN
}

func hasRule(fs []rules.Finding, want string) bool {
	for _, f := range fs {
		if f.RuleID == want {
			return true
		}
	}
	return false
}

func TestIntegration_PgxAndSessionLeaks(t *testing.T) {
	upstream := startTempPostgres(t)
	ctx := context.Background()

	t.Run("safe pgx SimpleProtocol zero findings", func(t *testing.T) {
		px, dsn := startTestProxy(t, upstream, "supavisor")
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		_, err = conn.Exec(ctx, `
			SELECT 1;
			BEGIN;
			SET LOCAL search_path = public;
			SELECT set_config('app.t', '1', true);
			CREATE TEMP TABLE tmp_safe(id int) ON COMMIT DROP;
			SELECT pg_advisory_xact_lock(1);
			COMMIT;
		`, pgx.QueryExecModeSimpleProtocol)
		if err != nil {
			t.Fatalf("exec: %v", err)
		}
		_ = conn.Close(ctx)
		if st := px.Stats(); len(st.Findings) != 0 {
			t.Fatalf("expected 0 findings, got %+v", st.Findings)
		}
	})

	t.Run("safe pgx QueryExecModeExec unnamed parse zero findings", func(t *testing.T) {
		for _, profName := range []string{"supavisor", "strict"} {
			px, dsn := startTestProxy(t, upstream, profName)
			conn, err := pgx.Connect(ctx, dsn)
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			var n int
			err = conn.QueryRow(ctx, "SELECT $1::int + 1", pgx.QueryExecModeExec, 41).Scan(&n)
			if err != nil || n != 42 {
				t.Fatalf("query got n=%d err=%v", n, err)
			}
			_ = conn.Close(ctx)
			if st := px.Stats(); len(st.Findings) != 0 {
				t.Fatalf("%s: expected 0 findings, got %+v", profName, st.Findings)
			}
		}
	})

	t.Run("default pgx prepared stmt caught on supavisor, allowed on pgbouncer", func(t *testing.T) {
		pxSup, dsnSup := startTestProxy(t, upstream, "supavisor")
		conn, err := pgx.Connect(ctx, dsnSup)
		if err != nil {
			t.Fatalf("connect supavisor: %v", err)
		}
		var n int
		if err := conn.QueryRow(ctx, "SELECT $1::int", 7).Scan(&n); err != nil || n != 7 {
			t.Fatalf("query supavisor: n=%d err=%v", n, err)
		}
		_ = conn.Close(ctx)
		if !hasRule(pxSup.Stats().Findings, "named-prepared-stmt") {
			t.Fatalf("expected named-prepared-stmt on supavisor, got %+v", pxSup.Stats().Findings)
		}

		pxPgb, dsnPgb := startTestProxy(t, upstream, "pgbouncer")
		conn2, err := pgx.Connect(ctx, dsnPgb)
		if err != nil {
			t.Fatalf("connect pgbouncer: %v", err)
		}
		if err := conn2.QueryRow(ctx, "SELECT $1::int", 9).Scan(&n); err != nil || n != 9 {
			t.Fatalf("query pgbouncer: n=%d err=%v", n, err)
		}
		_ = conn2.Close(ctx)
		if st := pxPgb.Stats(); len(st.Findings) != 0 {
			t.Fatalf("expected 0 findings on pgbouncer, got %+v", st.Findings)
		}
	})

	t.Run("session leaks caught", func(t *testing.T) {
		px, dsn := startTestProxy(t, upstream, "supavisor")
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		stmts := []string{
			"SET search_path = public",
			"SELECT set_config('app.tenant', 'a', false)",
			"CREATE TEMP TABLE leak_t(id int)",
			"SELECT pg_advisory_lock(42)",
			"SELECT pg_advisory_unlock(42)",
			"LISTEN ch1",
			"UNLISTEN ch1",
			"BEGIN; DECLARE c CURSOR WITH HOLD FOR SELECT 1; COMMIT; CLOSE c;",
			"PREPARE p1 AS SELECT 1; EXECUTE p1; DEALLOCATE p1;",
		}
		for _, s := range stmts {
			if _, err := conn.Exec(ctx, s, pgx.QueryExecModeSimpleProtocol); err != nil {
				t.Fatalf("exec %q: %v", s, err)
			}
		}
		_ = conn.Close(ctx)
		fs := px.Stats().Findings
		want := []string{
			"session-set",
			"session-set-config",
			"temp-table",
			"session-advisory-lock",
			"listen-unlisten",
			"cursor-with-hold",
			"sql-prepare",
		}
		for _, r := range want {
			if !hasRule(fs, r) {
				t.Errorf("missing expected rule %q in findings: %+v", r, fs)
			}
		}
	})

	t.Run("rds-proxy flags >16 KiB statement, supavisor ignores it", func(t *testing.T) {
		bigSQL := "SELECT '" + strings.Repeat("x", 16400) + "'"

		pxRDS, dsnRDS := startTestProxy(t, upstream, "rds-proxy")
		conn, err := pgx.Connect(ctx, dsnRDS)
		if err != nil {
			t.Fatalf("connect rds: %v", err)
		}
		if _, err := conn.Exec(ctx, bigSQL, pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Fatalf("exec rds: %v", err)
		}
		_ = conn.Close(ctx)
		if !hasRule(pxRDS.Stats().Findings, "large-statement") {
			t.Fatalf("expected large-statement on rds-proxy, got %+v", pxRDS.Stats().Findings)
		}

		pxSup, dsnSup := startTestProxy(t, upstream, "supavisor")
		conn2, err := pgx.Connect(ctx, dsnSup)
		if err != nil {
			t.Fatalf("connect supavisor: %v", err)
		}
		if _, err := conn2.Exec(ctx, bigSQL, pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Fatalf("exec supavisor: %v", err)
		}
		_ = conn2.Close(ctx)
		if st := pxSup.Stats(); len(st.Findings) != 0 {
			t.Fatalf("expected 0 findings on supavisor, got %+v", st.Findings)
		}
	})
}
