---
name: pgseam
description: >-
  Run test suites or database commands through pgseam to catch PostgreSQL
  transaction-pooling bugs and RDS Proxy pinning triggers before production.
---

# pgseam

`pgseam` is a transparent PostgreSQL v3 wire-protocol proxy that catches session-scoped SQL and protocol patterns that break under transaction pooling (`Supavisor`, `PgBouncer`, `Neon`, `Cloudflare Hyperdrive`, `AWS RDS Proxy`).

## When to use

- After adding or modifying database queries, RLS context setters, advisory locks, temp tables, or driver config.
- Before deploying an app against Supabase `:6543`, Neon `-pooler`, Cloudflare Hyperdrive, PgBouncer, or AWS RDS Proxy.

## Run

```bash
pgseam run --profile supavisor --format json -- go test ./...
```

Profiles: `supavisor`, `pgbouncer`, `neon`, `hyperdrive`, `rds-proxy`, `strict`.

Pass `--upstream <dsn>` if `DATABASE_URL` is not already set. Add `--redact` to replace string literals with `'?'` in reported SQL.

Exit codes:
- `0`: command passed and zero violations found.
- `1`: command passed but `pgseam` found violations.
- non-zero child code: test command failed (report is still printed).

## Common fixes

| Rule ID | Fix |
| :--- | :--- |
| `named-prepared-stmt` | Disable named prepared statements (`pgx`: `QueryExecModeExec` or `SimpleProtocol`; `postgres.js`: `{ prepare: false }`; Prisma: `?pgbouncer=true`; `asyncpg`: `statement_cache_size=0`). |
| `sql-prepare` | Replace SQL `PREPARE`/`EXECUTE`/`DEALLOCATE` with parameterized driver queries. |
| `session-set` | Replace `SET` / `RESET` with `SET LOCAL` inside `BEGIN ... COMMIT`. |
| `set-local-outside-tx` | Wrap `SET LOCAL` and dependent queries inside `BEGIN ... COMMIT`. |
| `session-set-config` | Change `set_config(k, v, false)` to `set_config(k, v, true)` inside a transaction. |
| `temp-table` | Use `CREATE TEMP TABLE ... ON COMMIT DROP` inside `BEGIN ... COMMIT`. |
| `session-advisory-lock` | Replace `pg_advisory_lock*` with `pg_advisory_xact_lock*` inside a transaction. |
| `listen-unlisten` | Move `LISTEN`/`UNLISTEN` to a direct session-mode connection. |
| `cursor-with-hold` | Remove `WITH HOLD` or paginate with `WHERE`/`LIMIT`. |
| `session-discard` | Remove `DISCARD` calls and use transaction-local state. |
| `session-load` | Move extensions to `shared_preload_libraries`. |
| `large-statement` | Keep individual SQL statements under 16 KiB on RDS Proxy (move large values to params or `COPY`). |
