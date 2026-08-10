# awsgw — AI Cloud Governance Gateway

A governance gateway between AI coding agents (Codex, Claude Code, and local
shell-oriented agents) and AWS. Agents hold NO cloud credentials. They invoke
catalogued tools through the gateway's MCP server or the local `agentgate tools`
CLI adapter; both paths must use the same invocation pipeline. The gateway
evaluates policy, obtains human approval for mutating actions, executes via
short-lived STS credentials, and writes a hash-chained audit log.

Read before coding:
- `docs/design.md` — full architecture (context, not contract)
- `docs/phase-1-build-plan.md` — milestones (context, not contract)
- `specs/M<current>.md` — the ONLY milestone in scope right now
- `schemas/` — source of truth for all shared data shapes. Never improvise a
  shape that exists here. If a schema seems wrong, STOP and ask; do not extend it.

## Project conventions

- Go 1.23+, single module `github.com/<owner>/agentgate`. Binary: `cmd/agentgate` (CLI name `agentgate`; specs may say `awsgw` — treat as the same binary).
- CLI framework: `spf13/cobra`. Config: single `awsgw.yaml`, loaded once at
  startup into a typed struct; no global viper access from packages.
- SQLite driver: `modernc.org/sqlite` ONLY. **No cgo anywhere in the module.**
- MCP: official `github.com/modelcontextprotocol/go-sdk`. Before using any SDK
  capability (esp. elicitation), read the SDK source/examples in the module
  cache and match its real API — do not code against an imagined API.
- Errors: wrap with `fmt.Errorf("context: %w", err)`. No `panic` outside `main`.
- Logging: `log/slog`, JSON handler. NEVER log credentials, session tokens,
  full tool outputs, or STS responses. Log correlation_id on every line that
  relates to an invocation.
- Time: inject a `Clock` interface everywhere time matters (audit, TTLs).
  Tests must not sleep.
- IDs: ULIDs (`oklog/ulid/v2`) for all entity IDs; correlation_id is the
  invocation's ULID.
- Tests: table-driven, `go test ./...` must pass with `-race`. Each milestone
  spec defines acceptance tests in `internal/accept/` that must pass verbatim.

## Agent access

- MCP remains the first-class protocol path: `agentgate serve --stdio`.
- Local agents that prefer shell commands may use the CLI adapter:
  `agentgate tools list`, `agentgate tools show <tool>`, and
  `agentgate tools call <tool> --json '{}'` or `--file args.json`.
- Agents must never call `aws` directly. Cloud access goes through MCP or
  `agentgate tools call` so schema validation, policy, approvals, brokered
  credentials, execution controls, and audit all remain in force.
- Do not add a second execution path for the CLI. CLI, MCP, and future HTTP
  adapters should delegate to `internal/invoke` for the request lifecycle.

## Security rules (non-negotiable, apply to every milestone)

1. No AWS credential, STS response, or session token may appear in: logs,
   audit payloads, MCP responses, error messages, or test fixtures.
2. Every state mutation in the system emits an audit event in the same
   transaction (or is not performed). Audit write failure = operation failure.
3. The audit store is append-only: no UPDATE or DELETE statements against
   `audit_events`, ever, including in tests and migrations.
4. All external input (MCP tool args, config, tool YAML) is validated against
   its schema before use. Reject, don't sanitise.
5. Deny by default: unknown tool, unknown agent, failed policy load, or any
   evaluation error resolves to DENY, audited as such.

## Architecture seams (implement to these interfaces; defined in internal/core/contracts.go)

```go
type Store interface {           // internal/store
    AppendAudit(ctx context.Context, e core.AuditEvent) error
    LatestAuditHash(ctx context.Context) ([]byte, error)
    QueryAudit(ctx context.Context, q core.AuditQuery) ([]core.AuditEvent, error)
    // milestone specs add entity methods (sessions, approvals) explicitly
}

type Catalog interface {         // internal/catalog
    Load(dir string) error
    Tools() []core.ToolDef                       // all loaded tools
    Get(name string, version int) (core.ToolDef, bool)
    ValidateArgs(tool core.ToolDef, raw json.RawMessage) error
}

type PolicyEngine interface {    // internal/policy (M3; stub in M2 returns DENY)
    Evaluate(ctx context.Context, in core.PolicyInput) (core.Decision, error)
}

type Broker interface {          // internal/broker (M4; absent before)
    Credentials(ctx context.Context, inv core.Invocation, d core.Decision) (aws.CredentialsProvider, error)
}

type Executor interface {        // internal/exec
    Execute(ctx context.Context, inv core.Invocation, creds aws.CredentialsProvider) (core.ExecResult, error)
}
```

Do not add methods to these interfaces without a spec saying so.

## Workflow

- Work ONLY on the current milestone spec. Anything marked "later milestone"
  is out of scope even if trivial.
- Before claiming done: `make check` (fmt, vet, lint, test -race, acceptance).
- Migrations: `internal/store/migrations/NNNN_name.sql`, forward-only.
- Never run real AWS calls in tests; the AWS SDK is not a dependency until M4.
