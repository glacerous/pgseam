# pgseam

Catch PostgreSQL transaction-pooling bugs and AWS RDS Proxy pinning triggers in CI before production.

`pgseam` sits between your test suite and Postgres as a v3 wire-protocol proxy. Point your existing `DATABASE_URL` at it with zero app changes, run your tests, and get exact violating SQL plus fix hints as text, JSON, SARIF, or a GitHub step summary.

With `--shuffle-backends`, `pgseam` maintains a bounded pool of authenticated upstream backends and swaps the client onto a different backend on every `ReadyForQuery('I')`. Hidden session-state bugs (`SET`, temp tables, named prepared statements) fail live in CI with real Postgres errors (like `SQLSTATE 26000`) instead of waiting for production traffic.

## Install

```bash
go install github.com/glacerous/pgseam@latest
```

Zero CGO. Zero external runtime dependencies (pure Go stdlib binary; `pgx/v5` is test-only).

## Usage

Run any command with `DATABASE_URL` routed through `pgseam`:

```bash
pgseam run --profile supavisor -- go test ./...
pgseam run --profile supavisor --shuffle-backends --pool-size 2 -- go test ./...
pgseam run --profile rds-proxy --format json --redact -- pytest
pgseam run --profile pgbouncer --max-prepared 200 -- npm test
```

Adopt incrementally on an existing codebase:

```bash
# Write a deduplicated baseline of current findings
pgseam run --profile supavisor --write-baseline .pgseam-baseline.json --no-fail -- go test ./...

# Fail only on new findings (or ignore specific rules)
pgseam run --profile supavisor --baseline .pgseam-baseline.json --ignore-rule cursor-declare -- go test ./...
```

Run as a standalone proxy:

```bash
pgseam proxy --listen 127.0.0.1:6432 --profile supavisor --shuffle-backends --upstream "$DATABASE_URL"
pgseam proxy --listen 127.0.0.1:6432 --tls=mitm --upstream "$DATABASE_URL"
```

List built-in profiles:

```bash
pgseam profiles
```

Exit codes for `pgseam run`:
- `0`: command passed and zero active violations found
- `1`: command passed, active violations found (disable with `--no-fail`)
- child exit code: command failed (report is still printed)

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
- `cross-tx-bind`: named prepared statement parsed on one backend and bound on another after a transaction-boundary swap
- `sql-prepare`: SQL-level `PREPARE`, `EXECUTE`, or `DEALLOCATE`
- `prepare-transaction`: `PREPARE TRANSACTION` (2PC)
- `session-set`: session-scoped `SET` (skips `SET LOCAL`, `SET TRANSACTION`, `SET CONSTRAINTS`) or `RESET`
- `set-local-outside-tx`: `SET LOCAL` executed outside an explicit transaction block (no-op warning)
- `session-set-config`: `set_config(k, v, false/NULL)` (skips `true` and dynamic parameters like `$3`)
- `temp-table`: `CREATE TEMP TABLE` without `ON COMMIT DROP` (or outside a tx), plus `CREATE TEMP VIEW` / `SEQUENCE`
- `session-advisory-lock`: `pg_advisory_lock*`, `pg_try_advisory_lock*`, `pg_advisory_unlock*` (ignores `pg_advisory_xact_lock*`)
- `listen-unlisten`: `LISTEN` or `UNLISTEN`
- `cursor-with-hold`: `DECLARE ... WITH HOLD`
- `cursor-declare`: regular `DECLARE` cursor on `rds-proxy` (pins the session; `SET LOCAL` does not)
- `session-discard`: `DISCARD` (`DISCARD ALL` / `DISCARD PLANS` also reset tracked prepared statements)
- `session-load`: `LOAD`
- `large-statement`: statement exceeding profile byte cap (RDS Proxy pins over 16 KiB)

## How it works

- **Extended-query FIFO state machine:** tracks `Q`/`P`/`B`/`E`/`D`/`C`/`S` against backend `1`/`2`/`3`/`C`/`s`/`I`/`E`/`G`/`H`/`W`/`Z` in exact backend execution order. `Parse` no longer mutates tx state early; SQL checks and tx transitions happen at `Execute`. Handles Postgres's `ErrorResponse` skip-until-`Sync` rule and keeps `CopyIn`/`CopyOut`/`CopyBoth` pinned.
- **Chaos transaction pooler (`--shuffle-backends` / `--pool-size N`):** authenticates upstream backends directly in pure Go stdlib (`trust`, cleartext, MD5, SCRAM-SHA-256). Swaps strictly when `Z('I')` arrives, no COPY is active, and `inFlight` is empty. Virtualizes `BackendKeyData ('K')` with an atomic `cancelTable` so `CancelRequest` only hits the client's active leased backend. Refuses non-loopback binds in pooled mode so it never becomes an open unauthenticated DB proxy.
- **TLS & `SSLRequest`:** defaults to fail-loud `--tls=reject` (logs a warning on `SSLRequest` and an actionable error if the client disconnects). `--tls=mitm` terminates client TLS using an ephemeral in-memory ECDSA P-256 cert (or `--tls-cert`/`--tls-key`) and strips `SCRAM-SHA-256-PLUS` in 1:1 pass-through mode so channel binding mismatches don't break auth.
- **Upstream TLS:** supports `sslmode=disable|prefer|require|verify-ca|verify-full` and `sslrootcert`. `verify-ca` checks the cert chain without hostname matching; `verify-full` enforces hostname matching.
- **Large frames:** in 1:1 pass-through mode, `CopyData` (`d`) and `DataRow` (`D`) frames above 1 MiB stream directly without buffering up to 64 MiB.
- **Sticky pin tracking:** on `rds-proxy`, tracks the first `"pin"` trigger, pinned query count, and pinned duration per connection.

## Benchmarks

Measured on Windows 11 (`i5-12450H`), Go `1.27.5`, local PostgreSQL `18.4` loopback (`SELECT $1::int`, 500 samples per mode):

| Mode | `p50` | `p95` | `p99` |
| :--- | :--- | :--- | :--- |
| direct Postgres 18.4 | `0 µs` (timer floor ~500 µs) | `739 µs` | `860 µs` |
| `pgseam` pass-through | `548 µs` | `1259 µs` | `2123 µs` |
| `pgseam --shuffle-backends --pool-size 2` | `558 µs` | `1675 µs` | `2329 µs` |

Microbenchmarks (`go test -run '^$' -bench . -benchmem ./internal/sqllex ./internal/rules`):

- `BenchmarkSplitStatements`: `9510 ns/op`, `9568 B/op`, `36 allocs/op`
- `BenchmarkRedactLiterals`: `2227 ns/op`, `1984 B/op`, `9 allocs/op`
- `BenchmarkOnSimpleQuerySafe`: `3412 ns/op`, `3832 B/op`, `14 allocs/op`
- `BenchmarkOnParseBindExecute`: `2023 ns/op`, `1768 B/op`, `10 allocs/op`

## Output formats

- `--format text` (default): human-readable report
- `--format json`: deterministic JSON with optional `pins` summary and `suppressed` count
- `--format sarif`: minimal OASIS SARIF 2.1.0 (uses synthetic URI `pgseam-wire-session` line 1 + logical location `conn=<id>`, since wire findings have no source file path)
- When `GITHUB_STEP_SUMMARY` is set, `pgseam run` appends a Markdown table automatically (opt out with `--no-step-summary`).

## GitHub Actions

```yaml
- uses: glacerous/pgseam@v0.2.0
  with:
    profile: supavisor
    shuffle-backends: "true"
    command: go test ./...
```

The action downloads the matching release archive and verifies its SHA256 against `checksums.txt`, falling back to `go install` only when the release asset isn't available.

## Coding agents

See [SKILL.md](SKILL.md) for a drop-in agent skill that runs `pgseam` with `--format json` and maps each rule ID to its fix.

## License

MIT
