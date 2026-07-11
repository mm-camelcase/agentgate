# Spec M1 — Skeleton + Audit Spine

## Goal
A runnable `awsgw` binary with config loading, SQLite store, and a
tamper-evident append-only audit log with a verifier. No MCP, no AWS, no policy.

## In scope
- `cmd/awsgw`: cobra root + subcommands `serve` (stub: loads config, emits
  SYSTEM_START, blocks until SIGINT, emits SYSTEM_STOP), `audit list`,
  `audit verify`, `version`.
- `internal/core`: types `AuditEvent`, `AuditQuery`, `Clock` (+ real and fake
  impls), `contracts.go` with the `Store` interface (audit methods only).
- `internal/audit`: canonical JSON encoder; hash-chain computation; an
  `Auditor` helper that fills event_id/occurred_at/digests and calls
  `Store.AppendAudit`.
- `internal/store/sqlite`: migration `0001_audit.sql` creating `audit_events`
  exactly per `schemas/audit-event.md`; `AppendAudit` serialised via a single
  writer (SQLite WAL mode, `BEGIN IMMEDIATE`); `LatestAuditHash`; `QueryAudit`
  with filters: event_type, correlation_id, since, limit (default 50, max 500).
- `internal/config`: load `awsgw.yaml` into typed struct. M1 keys only:
  `data_dir`, `log_level`. Unknown keys => error (strict decoding).
- `Makefile`: `check` = gofmt -l (empty), go vet, golangci-lint run,
  go test -race ./..., acceptance tests.

## Out of scope (do NOT build)
MCP server, tool catalogue, sessions, policy, approvals, AWS SDK, Postgres,
HTTP anything.

## CLI contracts
- `awsgw audit list [--type T] [--correlation ID] [--since RFC3339] [--limit N] [--json]`
  Default output: one line per event: `seq  occurred_at  event_type  actor  correlation_id`.
  `--json`: JSON array of full events.
- `awsgw audit verify [--from-seq N]`
  Success: prints `chain OK: <n> events, head <event_hash>`; exit 0.
  Failure: prints `chain BROKEN at seq <n>: <reason>`; exit 2.
  Reasons: `prev_hash mismatch`, `event_hash mismatch`, `payload_digest mismatch`,
  `seq gap`.

## Acceptance tests (internal/accept/m1_test.go — must exist and pass)
1. **Append + read-back**: append 100 events via fake clock; QueryAudit returns
   them in seq order; fields round-trip exactly.
2. **Chain verifies**: fresh DB, 100 events, verify() reports OK.
3. **Tamper detection — payload**: flip one byte of a payload via raw SQL in the
   test; verify() exits with `payload_digest mismatch` at that seq.
4. **Tamper detection — deletion**: delete a middle row via raw SQL; verify()
   reports `seq gap` (or `prev_hash mismatch`) at the following seq.
5. **Concurrency**: 50 goroutines append 20 events each with -race; final count
   1000, chain verifies, seq is dense 1..1000.
6. **Append-only guard**: grep the non-test source tree for `UPDATE audit_events`
   and `DELETE FROM audit_events`; assert zero matches (yes, as a test).
7. **Determinism**: canonical JSON property test — encoding is stable under
   Go map iteration randomisation (encode same value 1000×, one unique output).

## Definition of done
`make check` green; `awsgw serve` then Ctrl-C leaves exactly SYSTEM_START and
SYSTEM_STOP in the log; `awsgw audit verify` passes; tampering demo from
acceptance tests reproducible by hand per README-M1.md (write it, ~20 lines).
