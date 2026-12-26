# Schema: Approval Record (source of truth — added by M5)

Go type `core.Approval` and table `approvals` MUST match this exactly.
The audit chain remains the evidence of record; this table is operational
state. It is NOT append-only (status transitions update it), but every
transition writes its audit event in the same transaction.

## Fields

| field | type | notes |
|---|---|---|
| approval_id | ULID string | primary key; equals the invocation's correlation_id |
| session_id | ULID string | |
| tool | string | |
| tool_version | int | |
| args_canonical | JSON text | canonical JSON of the schema-validated args, frozen at creation |
| args_digest | hex string | sha256 of args_canonical; MUST re-verify before execution (T4) |
| target | JSON object | `{account, region, env}` snapshot |
| decision | JSON object | the full require_approval Decision that parked this |
| channel | enum: `in_band` \| `out_of_band` | from decision obligations; default in_band. Always out_of_band for a session over HTTP |
| status | enum: `pending` \| `approved` \| `denied` \| `expired` | |
| requested_at | RFC3339Nano UTC | from injected Clock |
| expires_at | RFC3339Nano UTC | requested_at + TTL (config `approval_ttl_seconds`, default 900) |
| resolved_at | RFC3339Nano UTC, nullable | |
| resolved_by | string, nullable | user id (CLI `--as` / config user_id) or `"system:expiry"` |
| resolution_reason | string, nullable | free text from the approver; required on deny |
| presented_digest | hex string, nullable | sha256 of the canonical presentation shown to the approver (what they saw — design §9) |

## Legal status transitions

`pending → approved`, `pending → denied`, `pending → expired`. Nothing else.
Enforced in SQL (`WHERE status = 'pending'`) — a resolve that matches zero
rows is a conflict error, never a silent overwrite. Expiry resolves to
`expired` and the invocation result is a deny.

## Store interface additions (M5 adds these to core.Store — explicitly, per CLAUDE.md)

```go
CreateApproval(ctx context.Context, a core.Approval, e core.AuditEvent) error   // + APPROVAL_PENDING, same tx
ResolveApproval(ctx context.Context, id string, r core.ApprovalResolution, e core.AuditEvent) (core.Approval, error) // + APPROVAL_RESOLVED/EXPIRED, same tx
GetApproval(ctx context.Context, id string) (core.Approval, bool, error)
ListApprovals(ctx context.Context, status string, limit int) ([]core.Approval, error)
```

Audit events (types already reserved in schemas/audit-event.md):
- APPROVAL_PENDING — subject `{tool, tool_version, approval_id, channel}`,
  payload `{args_digest, expires_at, target}` (never raw args — any risk class).
- APPROVAL_RESOLVED — subject `{tool, tool_version, approval_id, status}`,
  payload `{resolved_by, resolution_reason, presented_digest}`.
- APPROVAL_EXPIRED — subject `{tool, tool_version, approval_id}`,
  payload `{expires_at}`.
