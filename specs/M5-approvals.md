# Spec M5 — Approval Flow + First Mutating Tools (the payoff milestone)

## Goal
`require_approval` decisions park the invocation with frozen, content-hashed
args and a 15-minute TTL. Two resolution channels: in-band MCP elicitation
through the agent's own client, and the `agentgate approvals` CLI. On
approval, execution proceeds through a SEPARATE mutate role; on deny or
expiry the agent gets a clean refusal. Demo: ask Claude Code to restart a
service; it pauses; you approve; it proceeds.

Read `schemas/approval.md` first — it is the source of truth for the
approval record, its transitions, and the Store method signatures.

## In scope

- **Store**: migration `0002_approvals.sql`; implement the four methods from
  schemas/approval.md on the sqlite store. Approval mutations and their audit
  events commit in one transaction (security rule 2); `audit_events` remains
  untouched by UPDATE/DELETE (rule 3 — the M1 grep test must keep passing).
- **`internal/approval`**: the coordinator.
  - `Park(ctx, inv, decision) (core.Approval, error)`: create pending record
    (approval_id = correlation ID; canonical args; channel from obligations)
    + APPROVAL_PENDING.
  - `Await(ctx, approvalID) (core.Approval, error)`: block until the record
    leaves `pending` or `expires_at` passes. Poll the store every
    `poll_interval` (config, default 1s) using the injected Clock via a
    tick channel the tests can drive — acceptance tests must not sleep.
    On expiry observed: ResolveApproval to `expired` (+ APPROVAL_EXPIRED);
    losing the race to a concurrent CLI resolve is fine — re-read and honour
    whatever the row says.
  - Expiry is evaluated against `expires_at` with the injected clock; there
    is no background reaper in M5 (expiry is settled when awaited or when the
    CLI touches the record).
- **In-band channel (MCP elicitation)**: when channel == `in_band` AND the
  connected client declared the elicitation capability, send an elicitation
  request over the SAME session, containing: tool, version, target
  (account/region/env), args rendered from the FROZEN canonical JSON (never
  from anything the agent re-sent), expires_at, and a schema accepting
  `{action: approve|deny, reason: string}`. `presented_digest` = sha256 of
  the canonical JSON of exactly that rendered content. The user's response
  resolves the approval with resolved_by = config `user_id`.
  **Amended 1 January 2027, owner decision:** the elicitation message shows
  that content in three lines, because clients show only the first few
  lines of a prompt: the tool, its version and the target on the first, the
  arguments as `key=value` pairs in key order on the second, and
  `expires_at` on the third. An `account` or `region` argument that repeats
  the target is shown once, in the target. Argument values are printed as
  JSON escaped to printable ASCII, so a value cannot add a line of its own
  or hide text. `presented_digest` is unchanged: it is the digest of the
  content, not of its layout.
  **Amended 1 January 2027, owner decision:** the form asks for an optional
  `reason` only. The client's own accept is the approval, and decline or
  cancel is a refusal: an `action` field beside them asked the same question
  twice and the two answers could disagree. An answer that still carries an
  `action` approves only when it says `approve`.
  **Per CLAUDE.md: read the MCP go-sdk source in the module cache for the
  real elicitation API before writing any of this; if the SDK's shape
  differs from the above, the SDK wins and this spec's *content list* still
  applies.** Client lacks the capability, or elicitation errors => fall
  through silently to CLI-only waiting (the call just blocks).
  **Amended 1 January 2027, owner decision:** the elicitation runs beside
  `Await`, not before it. A prompt nobody answers ends at `expires_at` with
  `approval_expired`, and a decision made from the CLI ends the call while
  the prompt is still open. The gateway withdraws the prompt in both cases.
  When channel == `out_of_band`, NEVER elicit — CLI is the only path
  (design §5's caveat; this is the anti-prompt-injection route).
- **CLI channel**:
  - `agentgate approvals list [--json]` — pending only by default; columns:
    approval_id, tool, target env/account, args_digest (first 12), expires_at.
  - `agentgate approvals show <id>` — full frozen args rendered (the human
    MUST be able to see byte-for-byte what will execute).
  - `agentgate approvals approve <id> [--reason R]` /
    `deny <id> --reason R` — ResolveApproval; exit 1 with a clear message on
    already-resolved/expired/unknown id. resolved_by = config user_id.
  - The CLI opens the same SQLite file; WAL mode already permits the
    cross-process read/write. Expired-but-pending rows encountered by the
    CLI are settled as `expired` first, then reported.
- **Execution after approval** (TOCTOU — threat T4): re-canonicalise the
  approval row's `args_canonical`, recompute sha256, compare to
  `args_digest`; mismatch => EXECUTION_FAILED error_class
  `frozen_args_mismatch`, deny to agent. Execute using args FROM THE ROW,
  not from the in-memory request. Broker uses `aws.mutate_role_arn` (new
  config, required only when mutating tools are enabled); the readonly role
  is never used for a mutating invocation and vice versa.
- **`internal/mcp` pipeline**: DECISION(require_approval) => Park => Await =>
  approved: CREDENTIAL_ISSUED (mutate role) + execute as in M4;
  denied/expired: tool error with reason_class `approval_denied` /
  `approval_expired` (nothing else about the reason; the fixed
  `not_executed` line amended into M4 follows it). While parked, send MCP
  progress notifications every poll tick if the SDK supports them on
  server-initiated basis, so client timeouts don't fire (see D5.2).
- **New mutating tool YAMLs** (tight blast radius, exact permissions):
  `ec2.reboot_instance` (mutating), `s3.put_lifecycle_rule` (mutating),
  `cloudformation.update_stack` (**destructive** — lands out_of_band under
  the M3 baseline). `ecs.restart_service` already exists. Executors for all
  four in internal/exec.
- **Config additions**: `approval_ttl_seconds` (default 900),
  `approval_poll_interval_ms` (default 1000), `aws.mutate_role_arn`.
- **Docs**: README-M5.md — the two-terminal demo transcript (Claude Code +
  `agentgate approvals`), plus the elicitation flow screenshot/transcript.

## Out of scope
Standing approvals, two-person review, notification integrations (Slack et
al), approval routing beyond the channel obligation, background expiry
reaper, web console, HTTP transport (M6).

## Open decisions

- **D5.1 — Blocking vs pending-handle.** Options: (a) block the tools/call
  until resolution (agent experiences a slow call); (b) return a pending
  handle + a `gateway.check_invocation` polling tool (design §7.1).
  *Recommendation & default: (a)* for Phase 1 — both Claude Code and Codex
  handle long tool calls, and (b) adds a second tool surface and result-
  delivery state machine. Revisit in Phase 2 if client timeouts bite.
- **D5.2 — Keep-alive while parked.** If the go-sdk exposes server→client
  progress notifications for an in-flight call, send one per poll tick;
  if it doesn't, ship without and document the client timeout setting in
  README-M5. *Default: whatever the SDK actually supports — do not invent.*
- **D5.3 — Who is the approver identity?** Phase 1 has one human
  (config `user_id`) for both channels. Option: `approvals approve --as U`.
  *Recommendation & default: no `--as`; single-user until real identity
  arrives (Phase 2+); separation-of-duties is then trivially not enforceable
  and MUST NOT be pretended in audit.*

## Acceptance tests (internal/accept/m5_test.go — fake clock, fake tick channel, fake AWS; no sleeps)
1. **Park + approve via store**: mutating call in prod-mapped account =>
   APPROVAL_PENDING audited (payload has args_digest, NOT raw args); resolve
   approved via ResolveApproval => call completes through the fake mutate-role
   broker; event order for the correlation: REQUEST_RECEIVED, DECISION,
   APPROVAL_PENDING, APPROVAL_RESOLVED, CREDENTIAL_ISSUED, EXECUTION_STARTED,
   EXECUTION_COMPLETED; CREDENTIAL_ISSUED subject.role_arn is the mutate role.
2. **Deny**: resolve denied with reason => agent error contains
   `approval_denied` only; APPROVAL_RESOLVED payload carries resolved_by and
   reason; no CREDENTIAL_ISSUED/EXECUTION events.
3. **Expiry**: advance fake clock past expires_at, fire tick => agent error
   `approval_expired`; APPROVAL_EXPIRED audited; row status `expired`.
4. **TOCTOU guard**: corrupt args_canonical in the row via raw SQL after
   approval => EXECUTION_FAILED `frozen_args_mismatch`; nothing executed.
5. **Transition guard**: approve then deny same id => second resolve errors
   (conflict); row still `approved`; exactly one APPROVAL_RESOLVED event.
6. **Out-of-band never elicits**: destructive tool with a client that HAS
   elicitation capability => no elicitation request observed on the client
   fake; resolution only via store; audit channel field = out_of_band.
7. **In-band elicitation round trip**: client fake accepts =>
   completes; presented_digest recorded and recomputable from the frozen
   args; a *different* args payload sent by the agent mid-park does not
   change what was presented (frozen row wins). The message is three lines:
   the tool on the first and the frozen arguments on the second.
   A prompt left open does not outlive the approval: past `expires_at` the
   agent gets `approval_expired`, and a CLI approval completes the call. The
   client fake sees its prompt withdrawn both times.
8. **Readonly path untouched**: read_only allow does not create approval rows.
9. **Same-transaction property**: force AppendAudit failure during
   CreateApproval (fault-injecting store wrapper) => no approval row exists.
10. **CLI contracts**: approvals list/show/approve/deny against a prepared DB
    behave per the CLI section (exit codes, expired handling).

## Definition of done
`make check` green (M1–M5); the M1 append-only grep test still passes;
two-terminal demo recorded in README-M5.md; elicitation demo performed
against real Claude Code once (or D5.2 documented fallback if unsupported).
