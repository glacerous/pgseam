package proxy

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glacerous/pgseam/internal/rules"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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

func startTestProxyWithOpts(t *testing.T, opts Options) (*Proxy, string) {
	t.Helper()
	if opts.ListenAddr == "" {
		opts.ListenAddr = "127.0.0.1:0"
	}
	px, err := Start(opts)
	if err != nil {
		t.Fatalf("Start proxy: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = px.Close(ctx)
	})
	return px, px.Addr()
}

func startTempPostgresAuth(t *testing.T, authMethod, password string) string {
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
	rootDir, err := os.MkdirTemp(baseDir, "pgauth-*")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	absDir := filepath.Join(absRoot, "data")
	pwFile := filepath.Join(absRoot, "pw.txt")
	if err := os.WriteFile(pwFile, []byte(password+"\n"), 0o600); err != nil {
		t.Fatalf("write pwfile: %v", err)
	}

	initLog := filepath.Join(absRoot, "initdb.log")
	f, err := os.Create(initLog)
	if err != nil {
		t.Fatalf("create initdb log: %v", err)
	}
	initCmd := exec.Command(initdbBin, "-A", authMethod, "-U", "postgres", "--pwfile", pwFile, "--no-locale", "-E", "UTF8", "-D", absDir)
	initCmd.Stdout = f
	initCmd.Stderr = f
	initErr := initCmd.Run()
	_ = f.Close()
	if initErr != nil {
		out, _ := os.ReadFile(initLog)
		_ = os.RemoveAll(absRoot)
		t.Fatalf("initdb (%s) failed: %v\n%s", authMethod, initErr, string(out))
	}

	// Ensure password_encryption matches md5 when testing md5 on PG 18.
	if authMethod == "md5" {
		confPath := filepath.Join(absDir, "postgresql.conf")
		if b, err := os.ReadFile(confPath); err == nil {
			_ = os.WriteFile(confPath, append(b, []byte("\npassword_encryption = md5\n")...), 0o644)
		}
	}

	port := freeTCPPort(t)
	pgLog := filepath.Join(absRoot, "postgres.log")
	pgOpts := fmt.Sprintf("-p %d -h 127.0.0.1 -k %s", port, absRoot)
	startCmd := exec.Command(pgCtlBin, "-D", absDir, "-l", pgLog, "-o", pgOpts, "start")
	startCmd.Stdout = nil
	startCmd.Stderr = nil
	if err := startCmd.Run(); err != nil {
		out, _ := os.ReadFile(pgLog)
		_ = os.RemoveAll(absRoot)
		t.Fatalf("pg_ctl start (%s) failed: %v\n%s", authMethod, err, string(out))
	}

	t.Cleanup(func() {
		stopCmd := exec.Command(pgCtlBin, "-D", absDir, "-m", "immediate", "stop")
		stopCmd.Stdout = nil
		stopCmd.Stderr = nil
		_ = stopCmd.Run()
		_ = os.RemoveAll(absRoot)
	})

	return fmt.Sprintf("postgres://postgres:%s@127.0.0.1:%d/postgres?sslmode=disable", password, port)
}

func TestIntegration_ShuffleBackendChaos(t *testing.T) {
	upstream := startTempPostgres(t)
	upCfg, err := ParseUpstreamDSN(upstream)
	if err != nil {
		t.Fatalf("ParseUpstreamDSN: %v", err)
	}
	prof, _ := rules.GetProfile("hyperdrive")
	px, addr := startTestProxyWithOpts(t, Options{
		Upstream:        upCfg,
		Profile:         prof,
		PoolSize:        2,
		ShuffleBackends: true,
	})
	dsn, err := RewriteDSN(upstream, addr)
	if err != nil {
		t.Fatalf("RewriteDSN: %v", err)
	}
	ctx := context.Background()

	t.Run("unnamed QueryExecModeExec alternates backends with 0 findings", func(t *testing.T) {
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		defer conn.Close(ctx)

		var pid1, pid2 int32
		if err := conn.QueryRow(ctx, "SELECT pg_backend_pid()", pgx.QueryExecModeExec).Scan(&pid1); err != nil {
			t.Fatalf("q1: %v", err)
		}
		if err := conn.QueryRow(ctx, "SELECT pg_backend_pid()", pgx.QueryExecModeExec).Scan(&pid2); err != nil {
			t.Fatalf("q2: %v", err)
		}
		if pid1 == pid2 {
			t.Fatalf("expected shuffled backends, got same pid %d", pid1)
		}
	})

	t.Run("default pgx named statement fails live with 26000 and cross-tx-bind", func(t *testing.T) {
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		defer conn.Close(ctx)

		var n int
		err = conn.QueryRow(ctx, "SELECT $1::int + 10", 5).Scan(&n)
		if err == nil {
			// If first call succeeded (same-tx Parse+Bind), second call must fail after shuffle.
			err = conn.QueryRow(ctx, "SELECT $1::int + 10", 6).Scan(&n)
		}
		if err == nil {
			t.Fatalf("expected 26000 prepared statement error after shuffle")
		}
		var pgErr *pgconn.PgError
		if !strings.Contains(err.Error(), "26000") && !(errorsAs(err, &pgErr) && pgErr.Code == "26000") {
			t.Fatalf("expected SQLSTATE 26000, got: %v", err)
		}
		if !hasRule(px.Stats().Findings, "cross-tx-bind") {
			t.Fatalf("expected cross-tx-bind finding, got: %+v", px.Stats().Findings)
		}
	})

	t.Run("SET search_path leak does not persist across swapped backend", func(t *testing.T) {
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		defer conn.Close(ctx)

		if _, err := conn.Exec(ctx, "SET application_name = 'leaked_app'", pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Fatalf("set: %v", err)
		}
		var app string
		if err := conn.QueryRow(ctx, "SHOW application_name", pgx.QueryExecModeExec).Scan(&app); err != nil {
			t.Fatalf("show: %v", err)
		}
		if app == "leaked_app" {
			t.Fatalf("expected swapped backend without leaked_app, got %q", app)
		}
	})

	t.Run("CopyFrom stays pinned cleanly", func(t *testing.T) {
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		defer conn.Close(ctx)

		if _, err := conn.Exec(ctx, "CREATE TABLE IF NOT EXISTS copy_test(id int, name text)", pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Fatalf("create: %v", err)
		}
		rows := [][]any{{1, "a"}, {2, "b"}, {3, "c"}}
		n, err := conn.CopyFrom(ctx, pgx.Identifier{"copy_test"}, []string{"id", "name"}, pgx.CopyFromRows(rows))
		if err != nil || n != 3 {
			t.Fatalf("CopyFrom got n=%d err=%v", n, err)
		}
	})

	t.Run("CancelRequest cancels active pg_sleep via virtualized BackendKeyData", func(t *testing.T) {
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		defer conn.Close(ctx)

		qCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err = conn.Exec(qCtx, "SELECT pg_sleep(10)", pgx.QueryExecModeSimpleProtocol)
		if err == nil {
			t.Fatalf("expected canceled pg_sleep error")
		}
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("CancelRequest took too long (%v); query was likely not canceled", elapsed)
		}
		// Ensure pool remains usable after cancellation (pgx closes conn on context timeout).
		conn2, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatalf("post-cancel reconnect failed: %v", err)
		}
		defer conn2.Close(ctx)
		var ok int
		if err := conn2.QueryRow(ctx, "SELECT 1", pgx.QueryExecModeExec).Scan(&ok); err != nil || ok != 1 {
			t.Fatalf("post-cancel query failed: ok=%d err=%v", ok, err)
		}
	})

	t.Run("mid-transaction disconnect leaves pool healthy", func(t *testing.T) {
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		if _, err := conn.Exec(ctx, "BEGIN", pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Fatalf("begin: %v", err)
		}
		_ = conn.PgConn().Conn().Close()

		conn2, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatalf("reconnect: %v", err)
		}
		defer conn2.Close(ctx)
		var v int
		if err := conn2.QueryRow(ctx, "SELECT 99", pgx.QueryExecModeExec).Scan(&v); err != nil || v != 99 {
			t.Fatalf("health check failed: v=%d err=%v", v, err)
		}
	})

	t.Run("pgx Batch pipeline with error recovers at Sync", func(t *testing.T) {
		cfg, err := pgx.ParseConfig(dsn)
		if err != nil {
			t.Fatalf("ParseConfig: %v", err)
		}
		cfg.DefaultQueryExecMode = pgx.QueryExecModeExec
		conn, err := pgx.ConnectConfig(ctx, cfg)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		defer conn.Close(ctx)

		batch := &pgx.Batch{}
		batch.Queue("SELECT 1")
		batch.Queue("SELECT definitely_missing_column")
		batch.Queue("SELECT 2")

		br := conn.SendBatch(ctx, batch)
		var v int
		if err := br.QueryRow().Scan(&v); err != nil || v != 1 {
			t.Fatalf("batch[0] got v=%d err=%v", v, err)
		}
		if err := br.QueryRow().Scan(&v); err == nil {
			t.Fatalf("batch[1] expected error")
		}
		_ = br.Close()

		if err := conn.QueryRow(ctx, "SELECT 7", pgx.QueryExecModeExec).Scan(&v); err != nil || v != 7 {
			t.Fatalf("post-batch query failed: v=%d err=%v", v, err)
		}
	})
}

func errorsAs(err error, target any) bool {
	if pgErr, ok := err.(*pgconn.PgError); ok {
		if ptr, ok := target.(**pgconn.PgError); ok {
			*ptr = pgErr
			return true
		}
	}
	return false
}

func TestIntegration_PoolAuthSCRAMAndMD5(t *testing.T) {
	for _, method := range []string{"scram-sha-256", "md5"} {
		t.Run(method, func(t *testing.T) {
			upstream := startTempPostgresAuth(t, method, "testpass123")
			upCfg, err := ParseUpstreamDSN(upstream)
			if err != nil {
				t.Fatalf("ParseUpstreamDSN: %v", err)
			}
			prof, _ := rules.GetProfile("supavisor")
			_, addr := startTestProxyWithOpts(t, Options{
				Upstream:        upCfg,
				Profile:         prof,
				PoolSize:        2,
				ShuffleBackends: true,
			})
			dsn, err := RewriteDSN(upstream, addr)
			if err != nil {
				t.Fatalf("RewriteDSN: %v", err)
			}
			conn, err := pgx.Connect(context.Background(), dsn)
			if err != nil {
				t.Fatalf("connect (%s): %v", method, err)
			}
			defer conn.Close(context.Background())
			var n int
			if err := conn.QueryRow(context.Background(), "SELECT 42", pgx.QueryExecModeExec).Scan(&n); err != nil || n != 42 {
				t.Fatalf("query (%s): n=%d err=%v", method, n, err)
			}
		})
	}
}

func TestIntegration_TLSMITMAndReject(t *testing.T) {
	upstream := startTempPostgres(t)
	upCfg, err := ParseUpstreamDSN(upstream)
	if err != nil {
		t.Fatalf("ParseUpstreamDSN: %v", err)
	}
	prof, _ := rules.GetProfile("supavisor")
	ctx := context.Background()

	t.Run("reject mode emits fail-loud diagnostic on sslmode=require", func(t *testing.T) {
		var diagMu sync.Mutex
		var diags []string
		px, addr := startTestProxyWithOpts(t, Options{
			Upstream: upCfg,
			Profile:  prof,
			TLSMode:  "reject",
			OnDiagnostic: func(msg string) {
				diagMu.Lock()
				diags = append(diags, msg)
				diagMu.Unlock()
			},
		})
		dsn := fmt.Sprintf("postgres://postgres@%s/postgres?sslmode=require", addr)
		if _, err := pgx.Connect(ctx, dsn); err == nil {
			t.Fatalf("expected sslmode=require to fail under --tls=reject")
		}
		diagMu.Lock()
		nDiags := len(diags)
		snap := append([]string(nil), diags...)
		diagMu.Unlock()
		if px.Stats().TLSRejects == 0 || nDiags == 0 {
			t.Fatalf("expected TLSRejects > 0 and diagnostic, got rejects=%d diags=%v", px.Stats().TLSRejects, snap)
		}
	})

	t.Run("mitm mode accepts sslmode=require and still catches violations", func(t *testing.T) {
		px, addr := startTestProxyWithOpts(t, Options{
			Upstream: upCfg,
			Profile:  prof,
			TLSMode:  "mitm",
		})
		dsn := fmt.Sprintf("postgres://postgres@%s/postgres?sslmode=require", addr)
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatalf("connect mitm sslmode=require: %v", err)
		}
		defer conn.Close(ctx)
		if _, err := conn.Exec(ctx, "SET search_path = public", pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Fatalf("exec: %v", err)
		}
		if !hasRule(px.Stats().Findings, "session-set") {
			t.Fatalf("expected session-set finding through TLS MITM, got %+v", px.Stats().Findings)
		}
	})
}
