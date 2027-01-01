package proxy

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/glacerous/pgseam/internal/rules"
	"github.com/jackc/pgx/v5"
)

func startTempPostgresBench(b *testing.B) string {
	b.Helper()
	initdbBin, err := exec.LookPath("initdb")
	if err != nil {
		b.Skip("initdb not found in PATH")
	}
	pgCtlBin, err := exec.LookPath("pg_ctl")
	if err != nil {
		b.Skip("pg_ctl not found in PATH")
	}
	baseDir := filepath.Join("..", "..", ".tmp-pgtest")
	_ = os.MkdirAll(baseDir, 0o755)
	rootDir, err := os.MkdirTemp(baseDir, "pgbench-*")
	if err != nil {
		b.Fatalf("mkdtemp: %v", err)
	}
	absRoot, _ := filepath.Abs(rootDir)
	absDir := filepath.Join(absRoot, "data")
	initLog := filepath.Join(absRoot, "initdb.log")
	f, _ := os.Create(initLog)
	initCmd := exec.Command(initdbBin, "-A", "trust", "-U", "postgres", "--no-locale", "-E", "UTF8", "-D", absDir)
	initCmd.Stdout = f
	initCmd.Stderr = f
	initErr := initCmd.Run()
	_ = f.Close()
	if initErr != nil {
		out, _ := os.ReadFile(initLog)
		_ = os.RemoveAll(absRoot)
		b.Fatalf("initdb failed: %v\n%s", initErr, string(out))
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	pgLog := filepath.Join(absRoot, "postgres.log")
	pgOpts := fmt.Sprintf("-p %d -h 127.0.0.1 -k %s", port, absRoot)
	startCmd := exec.Command(pgCtlBin, "-D", absDir, "-l", pgLog, "-o", pgOpts, "start")
	startCmd.Stdout = nil
	startCmd.Stderr = nil
	if err := startCmd.Run(); err != nil {
		out, _ := os.ReadFile(pgLog)
		_ = os.RemoveAll(absRoot)
		b.Fatalf("pg_ctl start failed: %v\n%s", err, string(out))
	}
	b.Cleanup(func() {
		stopCmd := exec.Command(pgCtlBin, "-D", absDir, "-m", "immediate", "stop")
		stopCmd.Stdout = nil
		stopCmd.Stderr = nil
		_ = stopCmd.Run()
		_ = os.RemoveAll(absRoot)
	})
	return fmt.Sprintf("postgres://postgres@127.0.0.1:%d/postgres?sslmode=disable", port)
}

func measureLatency(b *testing.B, dsn string, n int) (p50, p95, p99 time.Duration) {
	b.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		b.Fatalf("connect: %v", err)
	}
	defer conn.Close(ctx)
	var v int
	// Warmup
	for range 20 {
		if err := conn.QueryRow(ctx, "SELECT $1::int", pgx.QueryExecModeExec, 1).Scan(&v); err != nil {
			b.Fatalf("warmup: %v", err)
		}
	}
	samples := make([]time.Duration, n)
	for i := range n {
		t0 := time.Now()
		if err := conn.QueryRow(ctx, "SELECT $1::int", pgx.QueryExecModeExec, i).Scan(&v); err != nil {
			b.Fatalf("query %d: %v", i, err)
		}
		samples[i] = time.Since(t0)
	}
	slices.Sort(samples)
	return samples[n*50/100], samples[n*95/100], samples[n*99/100]
}

func BenchmarkLiveProxyOverhead(b *testing.B) {
	upstream := startTempPostgresBench(b)
	upCfg, _ := ParseUpstreamDSN(upstream)
	prof, _ := rules.GetProfile("supavisor")

	pxPass, err := Start(Options{ListenAddr: "127.0.0.1:0", Upstream: upCfg, Profile: prof})
	if err != nil {
		b.Fatalf("start pass: %v", err)
	}
	b.Cleanup(func() { _ = pxPass.Close(context.Background()) })
	dsnPass, _ := RewriteDSN(upstream, pxPass.Addr())

	pxShuf, err := Start(Options{ListenAddr: "127.0.0.1:0", Upstream: upCfg, Profile: prof, PoolSize: 2, ShuffleBackends: true})
	if err != nil {
		b.Fatalf("start shuffle: %v", err)
	}
	b.Cleanup(func() { _ = pxShuf.Close(context.Background()) })
	dsnShuf, _ := RewriteDSN(upstream, pxShuf.Addr())

	const samples = 500
	d50, d95, d99 := measureLatency(b, upstream, samples)
	p50, p95, p99 := measureLatency(b, dsnPass, samples)
	s50, s95, s99 := measureLatency(b, dsnShuf, samples)
	b.Logf("direct:      p50=%dus p95=%dus p99=%dus", d50.Microseconds(), d95.Microseconds(), d99.Microseconds())
	b.Logf("passthrough: p50=%dus p95=%dus p99=%dus", p50.Microseconds(), p95.Microseconds(), p99.Microseconds())
	b.Logf("shuffle(2):  p50=%dus p95=%dus p99=%dus", s50.Microseconds(), s95.Microseconds(), s99.Microseconds())
}
