# Schema: Audit Event (source of truth)

Go type `core.AuditEvent` and table `audit_events` MUST match this exactly.

## Fields

| field | type | notes |
|---|---|---|
| event_id | ULID string | primary key |
| seq | int64 | monotonic, assigned by store (AUTOINCREMENT); chain order |
| event_type | string enum | see list below |
| occurred_at | RFC3339Nano UTC string | from injected Clock |
| correlation_id | ULID string | the invocation this relates to; empty for system events |
| session_id | ULID string | empty for system events |
| actor_kind | enum: `user` \| `agent` \| `system` | |
| actor_id | string | agent name, user name, or "awsgw" |
| subject | JSON object | event-type-specific, see below |
| payload | JSON object | full detail, subject to security rule 1 |
| payload_digest | hex string | SHA-256 of canonical JSON of `payload` |
| prev_hash | hex string | chain hash of previous event; genesis uses 64 zeros |
| event_hash | hex string | see chain rule |

## Chain rule

```
event_hash = SHA256( prev_hash_bytes || canonical_json({
  event_id, seq, event_type, occurred_at, correlation_id,
  session_id, actor_kind, actor_id, subject, payload_digest }) )
```

Canonical JSON: keys sorted lexicographically, no insignificant whitespace,
UTF-8. Implement once in `internal/audit/canonical.go`; property-test it.
`AppendAudit` computes seq, prev_hash, event_hash inside a single transaction
holding a write lock — two concurrent appends must serialise.

## event_type enum (Phase 1 complete list)

`SYSTEM_START`, `SYSTEM_STOP`, `CATALOG_LOADED`, `POLICY_LOADED`,
`SESSION_OPENED`, `SESSION_CLOSED`, `SESSION_REJECTED`,
`REQUEST_RECEIVED`, `REQUEST_REJECTED_SCHEMA`,
`DECISION`, `APPROVAL_PENDING`, `APPROVAL_RESOLVED`, `APPROVAL_EXPIRED`,
`CREDENTIAL_ISSUED`, `EXECUTION_STARTED`, `EXECUTION_COMPLETED`,
`EXECUTION_FAILED`.

`SESSION_REJECTED` (added by M6) records an HTTP request with no valid agent
token: actor_kind `agent`, actor_id `unknown`, empty subject, payload
`{remote_addr}`. Never the presented token.

Subject shapes (minimum required keys):
- REQUEST_RECEIVED / REQUEST_REJECTED_SCHEMA: `{tool, tool_version}`
- DECISION: `{tool, tool_version, effect, policy_bundle_hash}`
- CREDENTIAL_ISSUED: `{role_arn, ttl_seconds, scope_digest}` — never the credential
- EXECUTION_*: `{tool, tool_version, duration_ms?, output_bytes?, error_class?}`

## Verification

`awsgw audit verify` recomputes the chain from seq=1; exits non-zero naming the
first bad seq. This command is the M1 acceptance gate.
