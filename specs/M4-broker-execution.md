# Spec M4 — Credential Broker + Real Execution (read-only tools)

## Goal
Replace stubbed execution with real AWS calls for read-only tools. The broker
does STS `AssumeRole` into a read-only role with a dynamically generated
inline session policy (tool's declared permissions ∩ decision obligations),
15-minute-max TTL, session name = correlation ID. The execution layer applies
timeouts, output redaction, and size caps before anything re-enters the model
context. Mutating tools still short-circuit at `require_approval` (M5).
Demo: Claude Code diagnoses a real bucket/instance with zero credentials in
its environment; CloudTrail shows the correlation ID as the session name.

## New shared types (add to internal/core — this spec is the authority)

```go
// core.Invocation — the unit handed to broker and executor.
type Invocation struct {
    CorrelationID string          // ULID; also the STS session name
    SessionID     string
    Tool          ToolDef
    Args          json.RawMessage // schema-validated, canonical source of truth
    ArgsDigest    string          // sha256 hex of canonical args
    Target        PolicyTarget
}
```

Add to contracts.go exactly the Broker interface from CLAUDE.md:
`Credentials(ctx, inv core.Invocation, d core.Decision) (aws.CredentialsProvider, error)`
plus one new seam:

```go
type Executor interface {        // internal/exec
    Execute(ctx context.Context, inv core.Invocation, creds aws.CredentialsProvider) (ExecResult, error)
}
type ExecResult struct {
    Output      json.RawMessage // post-redaction, post-cap; safe for model context
    OutputBytes int             // size AFTER filtering (what the agent saw)
    Truncated   bool
}
```

## In scope

- **Dependencies**: `aws-sdk-go-v2` enters the module here (config, credentials,
  sts, plus the service clients the starter tools need: s3, ec2, ecs, iam,
  cloudwatch, cloudwatchlogs, cloudformation, costexplorer). Pin one released
  version set; no other new deps.
- **Config additions** (strict): under a new `aws:` key —
  `readonly_role_arn` (required for serve; validate ARN shape),
  `sts_region` (required, e.g. eu-west-1),
  `external_id` (optional string, passed to AssumeRole when set).
- **`internal/broker`**: STS AssumeRole broker implementing `Broker`.
  - Session policy document (JSON, generated per invocation):
    - `Action`: exactly `tool.Bindings.AWS.Permissions` (never widened; broker
      re-checks against the catalogue's copy of the tool — defence in depth,
      design §8: refuse if the invocation's permissions aren't a subset of the
      catalogued tool's).
    - `Resource`: `tool.Bindings.AWS.ResourceARNs` (default `["*"]`).
    - `Condition.StringEquals.aws:RequestedRegion`: decision obligation
      `restrict_regions` when non-empty, else target.region when non-empty,
      else omit the condition.
  - TTL: `obligations.credential_ttl_seconds`, default 900, hard-capped at 900
    (guardrail in Go: a policy asking for more is an error => deny path).
  - `RoleSessionName` = correlation ID. `ExternalId` from config when set.
  - Emits CREDENTIAL_ISSUED in the same flow, subject exactly per
    schemas/audit-event.md: `{role_arn, ttl_seconds, scope_digest}` where
    **scope_digest = sha256 hex of the canonical JSON of the session policy
    document**. The session policy document itself is NOT stored or logged.
  - The STS client is constructed from a narrow interface
    (`AssumeRole(ctx, *sts.AssumeRoleInput, ...) (*sts.AssumeRoleOutput, error)`)
    so tests fake it. Security rule 1 applies to the fake too: test fixtures
    use obviously-fake placeholder strings (e.g. `TESTFAKEKEYID`), never
    realistic credential material.
  - **Account binding** (AMENDED after M5, security fix). `target.account`
    comes from the agent's arguments and picks the environment, and so
    whether approval is needed. The role comes from config. The broker must
    not let the two disagree:
    - Before any STS call, the role ARN it would assume must be an IAM role
      whose account ID equals `inv.Target.Account`. An empty target account,
      a different account, or a role ARN it cannot parse is a refusal: no
      AssumeRole call, no CREDENTIAL_ISSUED.
    - After AssumeRole, the account in the response's `AssumedRoleUser.Arn`
      (what `sts:GetCallerIdentity` would report for the new credentials)
      must equal `inv.Target.Account` too. If it does not, or the response
      does not identify the session, the credentials are discarded.
    - A refusal is the existing broker error path: EXECUTION_FAILED with
      error_class `broker_error`, the reason in the payload `message`, and
      only `broker_error` to the agent. No new audit event type.
    - Consequence: the gateway serves the one account each role lives in. A
      tool with no `account` argument needs config `default_account` set to
      that account.
- **`internal/exec`**: executor registry keyed by `bindings.aws.operation`.
  - One hand-written executor per starter tool (10 small funcs), each: decode
    validated args into the SDK input, build the service client from the
    provided `aws.CredentialsProvider` + target region, call with a context
    deadline of `constraints.timeout_seconds`, map the response to a compact
    JSON shape (curate fields; do NOT dump the raw SDK struct).
  - Output pipeline, in order: (1) redact, (2) cap. Redaction = tool's
    `output_policy.redact_json_paths` (remove/replace those keys) PLUS global
    secret patterns applied to every string value: AWS key IDs
    (`(AKIA|ASIA)[0-9A-Z]{16}`), anything under JSON keys matching
    (case-insensitive) `password|secret|token|credential|key_material|private`,
    replaced with `"[REDACTED]"`. Cap = `output_policy.max_bytes`, default
    262144; over-cap output is truncated at a JSON-safe boundary with
    `{"truncated": true}` merged into the result and `Truncated` set.
  - Unknown operation in registry => EXECUTION_FAILED with error_class
    `no_executor`, tool error to agent with that reason only.
- **`internal/mcp` pipeline change** (only the post-DECISION part):
  - `allow` + risk_class read_only => broker.Credentials => executor.Execute.
    EXECUTION_STARTED before the AWS call; EXECUTION_COMPLETED with
    duration_ms, output_bytes, and payload `output_digest` (sha256 of the
    filtered output); EXECUTION_FAILED (error_class: `timeout`,
    `aws_error`, `broker_error`, `output_policy`) instead when it fails —
    the agent gets a tool error naming only the error_class.
    **Amended 1 January 2027, owner decision:** a tool error returned
    before EXECUTION_STARTED carries a fixed second line,
    `not_executed: the gateway stopped this request before the tool ran`.
    That covers a denial, a refused or expired approval, a broker refusal
    and arguments the schema rejects, in M2, M3 and M5 as well as here. An
    agent shown `broker_error` alone could not tell a call that never
    started from one that may have taken effect. The first line is still
    the class and nothing else about the reason. An error after
    EXECUTION_STARTED stays the class alone, because the AWS call may have
    taken effect. The acceptance tests for these paths assert both lines.
  - `allow` + any other risk class (possible: M3's baseline allows mutating
    in dev) => same pipeline, same readonly role. AMENDED during
    implementation — the original clause here ("treat as deny,
    error_class mutating_needs_approval_flow") contradicted M3's env-gate
    behaviour and acceptance test 2. A policy-sanctioned allow flows through
    the governed pipeline; the readonly role structurally lacks mutate
    permissions, so a real mutation fails at AWS as EXECUTION_FAILED
    (aws_error) until M5 introduces the mutate role behind approval.
  - Stub execution path is deleted. The M2/M3 acceptance harnesses (which
    assert the stub output shape and event orders without CREDENTIAL_ISSUED)
    keep their scenarios verbatim via test-local fakes: a no-op broker that
    emits no audit and an executor returning the M2 stub JSON — same
    precedent as M3's test-local allowlist engine.
  - The implicit region condition from `target.region` is skipped for
    global-endpoint operations (`iam.*`, `sts.*`, `ce.*`, `s3.ListBuckets`)
    where it would wrongly deny the call; explicit `restrict_regions`
    obligations always apply. (Also an implementation amendment.)
- **Starter tool YAMLs** (10 total; realistic schemas + exact minimal
  permissions; all read_only): keep the existing 3 read-only files and add
  `s3.get_bucket_info`, `ecs.describe_services`, `logs.tail`,
  `cloudwatch.get_metrics`, `iam.get_role`, `cost.get_daily_spend`,
  `cloudformation.describe_stacks`. (`iam.get_role` uses only
  `iam:GetRole`/`iam:ListRolePolicies` — guardrail-compatible.)
- **Docs**: README-M4.md — IAM setup for the `awsgw-readonly` role (trust
  policy for the operator's principal, `ReadOnlyAccess` minus sensitive
  services, optional external ID), demo transcript, CloudTrail join on the
  correlation ID.

## Out of scope
Approvals/elicitation (M5), mutating execution and the mutate role (M5),
HTTP transport/Postgres (M6), retry logic beyond the SDK defaults, response
caching, Vault.

## Open decisions

- **D4.1 — Executor granularity.** Options: (a) one hand-written executor per
  tool; (b) a generic reflection/`smithy`-based dynamic caller.
  *Recommendation & default: (a).* Ten explicit ~30-line functions are
  auditable and testable; a dynamic caller reintroduces the "raw API escape
  hatch" the design forbids.
- **D4.2 — Region for service clients.** Options: (a) always `target.region`,
  error if empty for regional services; (b) fall back to `sts_region`.
  *Recommendation & default: (a) with explicit per-tool notes; global
  services (s3.list_buckets, iam, cost, sts) use `sts_region`.*
- **D4.3 — Output shape.** Options: (a) curated compact JSON per tool;
  (b) raw SDK response JSON through the redactor. *Recommendation & default:
  (a)* — smaller model context, smaller leak surface; the redactor is a
  backstop, not the primary control.

## Acceptance tests (internal/accept/m4_test.go — fake STS + fake AWS clients, no network)
1. **Session policy is the intersection**: invocation for a tool with 2
   permissions + decision restricting region eu-west-1 => AssumeRole input's
   inline policy contains exactly those Actions, the tool's ResourceARNs, the
   region condition; TTL 900; RoleSessionName == correlation ID.
2. **Broker refuses widened permissions**: invocation whose tool copy claims a
   permission not in the catalogued tool => broker error; audited
   EXECUTION_FAILED with error_class broker_error; no CREDENTIAL_ISSUED.
3. **TTL cap**: obligation of 3600 seconds => broker refuses (never issues a
   longer-lived credential than 900s).
4. **CREDENTIAL_ISSUED hygiene**: subject has role_arn/ttl_seconds/scope_digest;
   canonical-JSON scope_digest recomputes from the same inputs; the full audit
   trail for the invocation, serialised, contains NO substring of the fake
   AccessKeyId/SecretAccessKey/SessionToken returned by the fake STS.
5. **End-to-end read-only call**: fake ec2 client returns two instances =>
   agent receives curated JSON; event order REQUEST_RECEIVED, DECISION(allow),
   CREDENTIAL_ISSUED, EXECUTION_STARTED, EXECUTION_COMPLETED; chain verifies.
6. **Redaction**: fake output containing an `AKIA…` string and a
   `"password": "hunter2"` field => agent-visible output has `[REDACTED]` in
   both places; audited output_digest matches the redacted bytes.
7. **Size cap**: fake output > max_bytes => truncated result with
   `"truncated": true`; output_bytes in audit == len(filtered output).
8. **Timeout**: fake client sleeps past constraints.timeout_seconds (fake
   clock/context, no real sleep beyond milliseconds) => EXECUTION_FAILED
   error_class timeout; agent sees only `timeout`.
9. **No-credential-field property**: assert the MCP tool result struct
   serialised for every M4 test contains none of the fake credential strings
   (belt-and-braces re rule 1).

### Account binding (internal/accept/account_binding_test.go, added with the amendment above)
10. **Mismatch denied before STS**: a mutating call naming a dev-mapped
    account while the mutate role lives elsewhere, a read-only call naming an
    account the read-only role is not in, and a tool with no account argument
    and no `default_account` => `broker_error`; zero AssumeRole calls; no
    approval parked; events REQUEST_RECEIVED, DECISION(allow),
    EXECUTION_FAILED(broker_error) with the reason; no CREDENTIAL_ISSUED.
11. **Approval does not override**: an approved mutating call whose target is
    not the mutate role's account => `broker_error` after APPROVAL_RESOLVED;
    zero AssumeRole calls.
12. **Matching account works as before**: mutate role in the dev account,
    mutating call naming it => no approval, one AssumeRole for that role,
    the usual five events.
13. **Session in another account is discarded**: STS reports an assumed-role
    ARN outside the target account => `broker_error`; no CREDENTIAL_ISSUED;
    executor never runs.

## Definition of done
`make check` green (M1–M4 suites); manual demo against a real AWS account
performed once with credentials ONLY in the gateway's environment (Claude
Code env has none) and transcript + CloudTrail screenshot captured in
README-M4.md; `git grep -i 'AKIA\|aws_secret'` finds nothing outside
redaction patterns and docs.
