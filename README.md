# agentgate

A governance gateway between AI coding agents (Claude Code, Codex) and cloud
infrastructure. Agents hold no cloud credentials: they invoke catalogued tools
over MCP; the gateway enforces policy, requires human approval for mutating
actions, executes via short-lived scoped credentials, and records a
hash-chained audit trail.

**Status:** pre-M1. See `docs/design.md`, `docs/phase-1-build-plan.md`,
and `specs/` for what's being built. Contracts live in `schemas/` and
`CLAUDE.md`.
