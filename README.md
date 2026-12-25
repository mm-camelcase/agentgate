# agentgate

A governance gateway between AI coding agents (Claude Code, Codex) and cloud
infrastructure. Agents hold no cloud credentials: they invoke catalogued tools
over MCP; the gateway enforces policy, requires human approval for mutating
actions outside accounts mapped as `dev`, executes via short-lived scoped
credentials, and records a hash-chained audit trail.

**Status:** M5 plus local agent CLI. M1-M5 are implemented and covered by
acceptance tests; manual real-AWS demos are still recorded as operator steps
in `README-M4.md` and `README-M5.md`. See `docs/design.md`,
`docs/phase-1-build-plan.md`, and `specs/` for what's being built. Contracts
live in `schemas/` and `CLAUDE.md`.

Agent access is MCP-first:

```sh
agentgate serve --stdio
```

For local shell-oriented agents, the same invocation pipeline is also exposed
through a CLI adapter:

```sh
agentgate tools list
agentgate tools show ec2.describe_instances
agentgate tools call sts.whoami --json '{}'
agentgate tools call ec2.describe_instances --file args.json
```

Agents should not call `aws` directly. They should use MCP where available, or
`agentgate tools call` as the CLI fallback.
