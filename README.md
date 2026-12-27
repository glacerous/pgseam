# pgseam

Catch PostgreSQL transaction-pooling bugs and AWS RDS Proxy pinning triggers in CI before production.

`pgseam` sits between your test suite and Postgres as a transparent v3 wire-protocol proxy. Point your existing `DATABASE_URL` at it with zero app changes, run your tests, and get exact violating SQL plus fix hints as text or JSON.

## Install

```bash
go install github.com/glacerous/pgseam@latest
```

Zero CGO. Zero external runtime dependencies (pure Go stdlib binary; `pgx/v5` is test-only).

## Usage

Run any command with `DATABASE_URL` automatically routed through `pgseam`:

```bash
pgseam run --profile supavisor -- go test ./...
pgseam run --profile rds-proxy --format json --redact -- pytest
pgseam run --profile pgbouncer --max-prepared 200 -- npm test
```

Run as a standalone proxy:

```bash
pgseam proxy --listen 127.0.0.1:6432 --profile supavisor --upstream "$DATABASE_URL"
```

List built-in profiles:

```bash
pgseam profiles
```

Exit codes for `pgseam run`:
- `0`: command passed and zero violations found
- `1`: command passed, violations found (disable with `--no-fail`)
- child exit code: command failed (report is still printed)

## Example output

Verified against PostgreSQL 18.4:

```text
$ pgseam run --profile supavisor --upstream postgres://postgres@127.0.0.1:55439/postgres?sslmode=disable -- sh -c 'psql "$DATABASE_URL" -q -f bad.sql'
pgseam profile=supavisor upstream=postgres://postgres@127.0.0.1:55439/postgres?sslmode=disable conns=1 queries=2 violations=2
  [error] session-set-config (conn=1 tx=idle) set_config(..., is_local = false) mutates backend session state across pooled transactions
    sql: SELECT set_config('app.tenant', 'a', false)
    fix: Pass true as the 3rd argument: set_config(name, value, true) inside BEGIN ... COMMIT
  [error] session-set (conn=1 tx=idle) session-scoped SET leaks state onto pooled backend connections
    sql: SET search_path = public
    fix: Use SET LOCAL inside a transaction block (or pooler startup options)
```

With `--format json --redact`:

```json
{
  "profile": "supavisor",
  "upstream": "postgres://postgres@127.0.0.1:55439/postgres?sslmode=disable",
  "connections": 1,
  "queries": 1,
  "violations": 1,
  "findings": [
    {
      "conn_id": 1,
      "rule_id": "session-set-config",
      "severity": "error",
      "profile": "supavisor",
      "tx_state": "idle",
      "sql": "SELECT set_config('?', '?', false)",
      "message": "set_config(..., is_local = false) mutates backend session state across pooled transactions",
      "fix": "Pass true as the 3rd argument: set_config(name, value, true) inside BEGIN ... COMMIT"
    }
  ]
}
```

## Profiles

| Profile | Named `Parse` | `DISCARD ALL` / `DEALLOCATE ALL` | Statement size cap | Default severity |
| :--- | :--- | :--- | :--- | :--- |
| `supavisor` | disallowed | disallowed | unlimited | `error` |
| `pgbouncer` | up to `200` | allowed | unlimited | `error` |
| `neon` | up to `1000` | allowed | unlimited | `error` |
| `hyperdrive` | unlimited | disallowed | unlimited | `error` |
| `rds-proxy` | disallowed | disallowed | `16384B` | `pin` |
| `strict` | disallowed | disallowed | unlimited | `error` |

Override the prepared-statement cap on any profile with `--max-prepared N` (`-1` unlimited, `0` disallow, `>0` cap).

## Rules

- `named-prepared-stmt`: extended-query `Parse` with a non-empty statement name exceeding the profile cap
- `sql-prepare`: SQL-level `PREPARE`, `EXECUTE`, or `DEALLOCATE`
- `session-set`: session-scoped `SET` (skips `SET LOCAL`, `SET TRANSACTION`, `SET CONSTRAINTS`) or `RESET`
- `set-local-outside-tx`: `SET LOCAL` executed outside an explicit transaction block (no-op warning)
- `session-set-config`: `set_config(k, v, false)` (skips `true` and dynamic parameters like `$3`)
- `temp-table`: `CREATE TEMP TABLE` without `ON COMMIT DROP`, or with `ON COMMIT DROP` outside a transaction
- `session-advisory-lock`: `pg_advisory_lock*`, `pg_try_advisory_lock*`, `pg_advisory_unlock*` (ignores `pg_advisory_xact_lock*`)
- `listen-unlisten`: `LISTEN` or `UNLISTEN`
- `cursor-with-hold`: `DECLARE ... WITH HOLD`
- `session-discard`: `DISCARD`
- `session-load`: `LOAD`
- `large-statement`: statement exceeding profile byte cap (RDS Proxy pins over 16 KiB)

## How it works

`pgseam` forwards PostgreSQL v3 startup, auth (trust, MD5, SCRAM-SHA-256), and message frames untouched. After the first `ReadyForQuery` (`Z`), it tracks transaction state from both SQL statements and backend `Z` bytes (`I`/`T`/`E`), parses `Q` / `P` / `C` messages with a small pure-Go PostgreSQL lexer (handles line comments, nested `/* */` comments, `'...'`, `E'...'`, `"..."`, `$tag$...$tag$`, and `$1` params), and records violations against the selected profile.

On upstream TLS (`sslmode=require|verify-ca|verify-full`), the client-to-`pgseam` loopback leg uses `sslmode=disable` while `pgseam` upgrades the upstream leg with `SSLRequest`. Passwords are always stripped from reported DSNs.

## GitHub Actions

```yaml
- uses: glacerous/pgseam@v0.1.0
  with:
    profile: supavisor
    command: go test ./...
```

## Coding agents

See [SKILL.md](SKILL.md) for a drop-in agent skill that runs `pgseam` with `--format json` and maps each rule ID to its fix.

## License

MIT
