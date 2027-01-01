---
name: pgseam
description: >-
  Run test suites or database commands through pgseam to catch PostgreSQL
  transaction-pooling bugs and RDS Proxy pinning triggers before production.
---

# pgseam

`pgseam` is a PostgreSQL v3 wire-protocol proxy and optional chaos transaction pooler that catches session-scoped SQL and protocol bugs across `Supavisor`, `PgBouncer`, `Neon`, `Cloudflare Hyperdrive`, and `AWS RDS Proxy`.

## When to use

- After adding or modifying database queries, RLS context setters, advisory locks, temp objects, cursors, or driver config.
- Before deploying an app against Supabase `:6543`, Neon `-pooler`, Cloudflare Hyperdrive, PgBouncer, or AWS RDS Proxy.

## Run

```bash
pgseam run --profile supavisor --format json -- go test ./...
pgseam run --profile supavisor --shuffle-backends --pool-size 2 --format json -- go test ./...
```

Profiles: `supavisor`, `pgbouncer`, `neon`, `hyperdrive`, `rds-proxy`, `strict`.

Useful flags:
- `--upstream <dsn>` if `DATABASE_URL` is not set.
- `--shuffle-backends` / `--pool-size N` to swap backends on every `ReadyForQuery('I')` so session leaks fail live.
- `--tls=mitm` if the client refuses `sslmode=disable` (default `--tls=reject` logs a diagnostic).
- `--baseline <path>` / `--write-baseline <path>` / `--ignore-rule <id>` for incremental adoption.
- `--format json` or `--format sarif` for structured output; `--redact` replaces string literals with `'?'`.

Exit codes:
- `0`: command passed and zero active violations found.
- `1`: command passed but `pgseam` found active violations.
- non-zero child code: test command failed (report is still printed).

## Common fixes

| Rule ID | Fix |
| :--- | :--- |
| `named-prepared-stmt` | Disable named prepared statements (`pgx`: `QueryExecModeExec` or `SimpleProtocol`; `postgres.js`: `{ prepare: false }`; Prisma: `?pgbouncer=true`; `asyncpg`: `statement_cache_size=0`). |
| `cross-tx-bind` | Stop reusing named prepared statements across transactions; use unnamed queries or re-prepare inside the same transaction. |
| `sql-prepare` | Replace SQL `PREPARE`/`EXECUTE`/`DEALLOCATE` with parameterized driver queries. |
| `prepare-transaction` | Avoid 2PC (`PREPARE TRANSACTION`) on pooled connections. |
| `session-set` | Replace `SET` / `RESET` with `SET LOCAL` inside `BEGIN ... COMMIT`. |
| `set-local-outside-tx` | Wrap `SET LOCAL` and dependent queries inside `BEGIN ... COMMIT`. |
| `session-set-config` | Change `set_config(k, v, false/NULL)` to `set_config(k, v, true)` inside a transaction. |
| `temp-table` | Use `CREATE TEMP TABLE ... ON COMMIT DROP` inside `BEGIN ... COMMIT`; avoid temp views/sequences. |
| `session-advisory-lock` | Replace `pg_advisory_lock*` with `pg_advisory_xact_lock*` inside a transaction. |
| `listen-unlisten` | Move `LISTEN`/`UNLISTEN` to a direct session-mode connection. |
| `cursor-with-hold` | Remove `WITH HOLD` or paginate with `WHERE`/`LIMIT`. |
| `cursor-declare` | Paginate with `WHERE`/`LIMIT` instead of declaring cursors over RDS Proxy. |
| `session-discard` | Remove `DISCARD` calls and use transaction-local state. |
| `session-load` | Move extensions to `shared_preload_libraries`. |
| `large-statement` | Keep individual SQL statements under 16 KiB on RDS Proxy (move large values to params or `COPY`). |
