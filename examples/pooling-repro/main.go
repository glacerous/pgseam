package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Minimal client reproducing transaction-pooling failures (default: supavisor
// SQLSTATE 26000 + session SET) and RDS Proxy session pinning ("rds" arg).
func main() {
	mode := "supavisor"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}

	ctx := context.Background()
	conn, err := pgx.Connect(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "connect:", err)
		os.Exit(1)
	}
	defer conn.Close(ctx)

	if mode == "rds" {
		if _, err := conn.Exec(ctx, "BEGIN; DECLARE c CURSOR FOR SELECT 1; COMMIT;", pgx.QueryExecModeSimpleProtocol); err != nil {
			fmt.Fprintln(os.Stderr, "cursor:", err)
		}
		if _, err := conn.Exec(ctx, "SELECT '"+strings.Repeat("x", 16400)+"'", pgx.QueryExecModeSimpleProtocol); err != nil {
			fmt.Fprintln(os.Stderr, "big:", err)
		}
		var n int
		_ = conn.QueryRow(ctx, "SELECT 1", pgx.QueryExecModeExec).Scan(&n)
		return
	}

	var n int
	if err := conn.QueryRow(ctx, "SELECT $1::int + 10", 5).Scan(&n); err != nil {
		fmt.Fprintln(os.Stderr, "query error:", err)
	} else {
		fmt.Printf("query ok: %d\n", n)
	}
	_, _ = conn.Exec(ctx, "SET search_path = public", pgx.QueryExecModeSimpleProtocol)
}
