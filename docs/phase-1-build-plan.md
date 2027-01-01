# AI Cloud Governance Gateway — Phase 1 Build Plan

**Goal:** A working local guardrail between Claude Code (or Codex) and AWS. The agent gets *no* AWS credentials. It calls tools on a gateway MCP server; read-only tools execute instantly; mutating tools pause and ask **you** for approval before anything touches AWS. Full audit trail. Deployable to cheap AWS later without rework.

**Explicit non-goals for Phase 1:** multi-tenancy, Azure, web console, SSO, SIEM export, standing approvals, tool groups. All designed-for, none built.

---

## 1. Shape of the thing

One Go binary, `awsgw`, with subcommands:

```
awsgw serve          # the gateway: MCP server + policy + broker + audit
awsgw approvals      # list / approve / deny pending requests (second terminal)
awsgw audit          # query the audit log
awsgw policy test    # run the policy test suite
```

**Local mode (weeks 1–4):** single process, SQLite for state + audit, MCP over stdio or local HTTP. Zero infrastructure — `brew install` energy. This is the demo and the daily driver.

**Compose mode (week 5):** same binary in a container, Postgres replaces SQLite, MCP over HTTP with token auth. This is the shape that later lands on EC2/ECS unchanged. Docker Compose file ships in the repo; a local k8s manifest is a nice-to-have, not needed — Compose is the right weight for a 2-container system.

The mode switch is a storage driver and a listener flag, nothing else. Resist the urge to start with Compose: the single-process version is what makes iteration fast.

---

## 2. Components and technology picks

| Concern | Phase 1 pick | Why / notes |
|---|---|---|
| Language | Go | Single static binary, OPA embeds natively, Vault-ecosystem adjacency |
| Agent protocol | MCP (official Go SDK or mcp-go) | Works with Claude Code *and* Codex CLI; stdio locally, streamable HTTP in compose mode |
| Policy engine | **Embedded OPA** (`github.com/open-policy-agent/opa/rego` as a library) | Full Rego + test framework without running an OPA server; break out to sidecar later if ever needed |
| Credential broker | Direct **STS `AssumeRole` with inline session policy** | ~200 lines; Vault deferred to Phase 3 as optional backend |
| State + audit | SQLite (`modernc.org/sqlite`, no cgo) → Postgres driver behind same interface | Audit table is append-only with `prev_hash` chain from day one |
| Approval UX | MCP **elicitation** back through the agent client, plus `awsgw approvals` CLI as fallback | See §5 |
| Config | Single `awsgw.yaml` + a `policies/` dir of Rego + a `tools/` dir of YAML tool defs | Everything declarative and git-able from the start |
| Console | None. The CLI is the console in Phase 1 | React console is Phase 4 |

---

## 3. Repo structure

```
awsgw/
├── cmd/awsgw/              # cobra CLI entrypoints
├── internal/
│   ├── mcp/                # MCP server: session, tool listing (policy-filtered), invoke
│   ├── catalog/            # load + validate tool YAML, JSON Schema arg validation
│   ├── policy/             # embedded OPA: evaluate, dry-run, test runner
│   ├── approval/           # pending queue, freeze+hash args, TTL expiry, elicitation dispatch
│   ├── broker/             # STS AssumeRole + session-policy generation from tool bindings
│   ├── exec/               # AWS SDK execution, timeouts, output redaction/size limits
│   ├── audit/              # append-only store, hash chain, query
│   └── store/              # sqlite/postgres drivers
├── tools/                  # tool definitions (YAML) — the catalogue
├── policies/               # Rego + *_test.rego
├── deploy/
│   ├── compose/            # docker-compose.yml (gateway + postgres)
│   ├── terraform-ec2/      # one t4g.small, compose via user-data (~€12/mo)
│   └── terraform-ecs/      # optional Fargate variant
└── docs/                   # the design doc lives here; ADRs as you go
```

---

## 4. Milestones (six, each independently demoable)

**M1 — Skeleton + audit spine (est. week 1).**
CLI scaffold, config loading, SQLite store, audit event envelope with hash chain, `awsgw audit verify` proving chain integrity. *Demo: tamper with a row, verification fails.*

**M2 — MCP server + catalogue, read-only, no AWS yet (week 1–2).**
Serve MCP over stdio. Load tool YAML, expose policy-filtered tool list, validate args against JSON Schema, return stubbed responses. Wire into Claude Code via `.mcp.json`. *Demo: Claude Code lists and calls a stub tool; every call audited.*

**M3 — Policy engine (week 2).**
Embedded OPA. Context object: `{agent, tool, risk_class, account, region, env_tag, session}`. Baseline policy: read-only → allow; anything else → require_approval; explicit deny list (e.g. `iam:*`, anything against the gateway's own account). Rego unit tests + `awsgw policy test`. *Demo: same request allowed in dev, requires approval in prod, purely by policy data.*

**M4 — Broker + real execution, read-only tools (week 3).**
STS AssumeRole into a `awsgw-readonly` role you create (attach `ReadOnlyAccess` minus sensitive services), inline session policy generated from the tool's declared permissions ∩ policy scope, 15-min TTL, session name = correlation ID. Execute via AWS SDK, apply output redaction (strip anything matching secret patterns, cap at 256KB). Starter tool set (~10 tools):
`s3.list_buckets`, `s3.get_bucket_info`, `ec2.describe_instances`, `ecs.describe_services`, `logs.tail`, `cloudwatch.get_metrics`, `iam.get_role` (read), `cost.get_daily_spend`, `sts.whoami`, `cloudformation.describe_stacks`.
*Demo: Claude Code diagnoses a real dev bucket of your own with zero credentials in its environment; CloudTrail shows the correlation ID.*

**M5 — Approval flow + first mutating tools (week 4). The payoff milestone.**
Pending queue with frozen, content-hashed args and 15-min TTL→deny. Two approval channels (§5). Add 3–4 mutating tools with tight blast radius: `ecs.restart_service`, `ec2.reboot_instance`, `s3.put_lifecycle_rule`, `cloudformation.update_stack` (destructive class). Separate `awsgw-mutate` IAM role, assumed only post-approval. *Demo: ask Claude Code to restart a service; it pauses; you approve; it proceeds — the whole point of the project in one demo.*

**M6 — Compose mode + cheap AWS deploy (week 5).**
Postgres driver, HTTP transport with bearer-token session auth, docker-compose.yml, Terraform for a single **t4g.small EC2** running compose (cheapest credible option, ~€12/mo; the ECS Fargate variant is ~€25–35/mo and less to maintain — ship EC2 first, keep the Fargate module in the repo for the enterprise story). *Demo: same Claude Code config pointed at the remote URL.*

> As built (1 January 2027): M6 is the HTTP transport with a token per agent, the gateway container and the demo in `deploy/demo`. The Postgres driver and the Terraform deploy are a later milestone of their own. See `specs/M6-compose-deploy.md` and the table in `specs/README.md`.

---

## 5. The approval UX (answering the Claude Code / Codex question)

Two channels, both from M5:

**Channel A — in-band, via MCP elicitation.** MCP has an `elicitation` capability: the *server* can ask the *user* a question through the client's UI mid-tool-call. Claude Code supports server-initiated prompts of this kind, and Codex CLI also speaks MCP, so the flow is: agent calls `ecs.restart_service` → gateway parks it and sends an elicitation request → **you get an interactive prompt inside your Claude Code / Codex session** ("Approve restart of service X in prod? [approve/deny + reason]") → your answer resolves the invocation. The agent just experiences a slow tool call.

**Channel B — out-of-band, via CLI.** `awsgw approvals list` / `approve <id>` in a second terminal (later: web console, Slack). The pending invocation blocks until resolved either way.

One honest caveat: Channel A presents the approval *through the same client the agent runs in*. For your stated Phase 1 threat model — stopping yourself and your agent from accidental damage — that's exactly right and delightful to use. Against a genuinely adversarial/prompt-injected agent it's weaker, because a compromised client could misrepresent what you're approving (the gateway still executes only the frozen, hashed args it holds — the agent can't swap them — but it could *describe* them misleadingly). That's why Channel B exists from day one and why policy should be able to say "destructive class requires out-of-band approval." That per-class routing rule is ~20 lines and worth including in M5.

---

## 6. Claude Code integration (what you actually configure)

```jsonc
// .mcp.json in the project, or ~/.claude.json
{
  "mcpServers": {
    "awsgw": { "command": "awsgw", "args": ["serve", "--stdio"] }
  }
}
```

Then the guardrail discipline: remove AWS credentials/SSO profiles from the environment Claude Code runs in, and deny its Bash tool access to `aws` CLI in `.claude/settings.json`. Now the *only* path to AWS is the gateway — the architectural property from the design doc, reproduced locally. Codex CLI config is the equivalent MCP server entry in its config file.

---

## 7. Definition of done for Phase 1

Claude Code and Codex can both diagnose real AWS resources with no credentials in their environment; any mutating action interactively asks you first (in-band or CLI per policy); every request/decision/approval/credential/execution is in a hash-chained audit log you can verify and query; policies have passing Rego tests and a dry-run mode; and the whole thing deploys to a €12/month EC2 box from Terraform in the repo. Roughly five focused weeks of evening/weekend pace, with M4 and M5 as the two demos worth recording for camelcase.club.
