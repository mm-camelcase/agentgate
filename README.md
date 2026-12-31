<h1 align="center">agentgate</h1>

<p align="center">
  <strong>A governance gateway between AI coding agents and AWS.</strong><br>
  For Claude Code and Codex, over MCP.
</p>

<p align="center">
  <a href="https://github.com/mm-camelcase/agentgate/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/mm-camelcase/agentgate/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Go" src="https://img.shields.io/badge/Go-00ADD8?logo=go&logoColor=white">
  <img alt="MCP" src="https://img.shields.io/badge/MCP-555555?logo=modelcontextprotocol&logoColor=white">
  <img alt="Open Policy Agent" src="https://img.shields.io/badge/Open_Policy_Agent-7D9199">
</p>

<p align="center">
  <a href="#run-it">Run it</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#status">Status</a> ·
  <a href="#scope">Scope</a> ·
  <a href="AGENTS.md">For agents</a>
</p>

**Status:** reference build. The whole request path is built and covered by acceptance tests: catalogue, schema, policy, approval, short-lived keys, run and audit.

**Stack:** Go 1.26, the MCP Go SDK, embedded Open Policy Agent (Rego), SQLite, AWS SDK for Go v2.

Agents get no cloud credentials from it: they call catalogued tools over MCP, and the gateway checks policy, asks a person to approve mutating actions outside accounts mapped as `dev`, runs the call with short-lived scoped credentials, and records a hash-chained audit trail.

> [!IMPORTANT]
> **Run the agent in a container or sandbox**, with no cloud login, connected to agentgate over HTTP. That separation is what makes the gateway the agent's only route to AWS. The [demo](#see-it-work) runs exactly this set-up.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/flow-dark.svg">
    <img src="docs/flow-light.svg" width="540" alt="Animated diagram. On the left the agent, which holds no AWS keys, sends a tool call. In the middle agentgate passes it through six steps: catalogue, schema, policy, approval, keys and run. An unknown tool, bad arguments, a denial, and an approval that is refused or gets no answer each go back to the agent as a refusal. At the approval step a person answers yes or no. At the keys step AWS STS gives short-lived keys for that one call. At the run step the AWS service runs the call and the result goes back to the agent. A note in the picture says agentgate assumes the agent runs in a container or sandbox.">
  </picture>
</p>

The picture shows an agent in a container, connected over HTTP. The same six steps are listed under [How it works](#how-it-works).

## What it shows

- **One request pipeline.** The MCP server and the CLI adapter both hand every call to [`internal/invoke/service.go`](internal/invoke/service.go). The `depguard` rules in [`.golangci.yml`](.golangci.yml) check the layering on every run of `make check`.
- **Policy as tested Rego.** An embedded Open Policy Agent evaluates [`policies/guardrails.rego`](policies/guardrails.rego) and then [`policies/baseline.rego`](policies/baseline.rego). The default answer is deny.
- **Approval on frozen arguments.** A call that needs approval is parked with its arguments frozen until a person approves or denies it, or it expires. See [`internal/approval/approval.go`](internal/approval/approval.go).
- **Short-lived, narrowed credentials.** The broker assumes a role through STS for 15 minutes at most, with a session policy built from the tool's declared permissions. See [`internal/broker/broker.go`](internal/broker/broker.go).
- **A hash-chained audit log.** The request, the policy decision and the execution each write an event to SQLite, and `agentgate audit verify` checks the chain. See [`internal/audit/verify.go`](internal/audit/verify.go).

## See it work

You need Docker and `openssl`, and no AWS account.

```sh
./deploy/demo/demo.sh
```

It starts agentgate, a stand-in agent and a stand-in AWS in separate containers. The agent looks for AWS keys and finds none, then asks to restart a service. You approve or deny it:

```text
agent: looked for AWS keys, the gateway's files and Docker: found nothing
agent: tried AWS directly: no route
agent: asking agentgate to restart the prod service api

agentgate: this request is waiting for a person. AWS is unchanged.
    tool: ecs.restart_service v1
    target: prod/123456789012/eu-west-1
Approve it? [y/N]
```

That is part of the real output. The gateway in the demo is the real program. The agent and AWS are stand-ins, so it needs no AWS account.

## Run it

You need the Go version named in `go.mod`. The gateway reads `awsgw.yaml` from the working directory.

```sh
cp example.awsgw.yaml awsgw.yaml
go run ./cmd/agentgate tools list
```

That lists the fourteen tools in [`tools/`](tools/) with their risk class. It needs no AWS account.

For an agent in a container or sandbox, run the gateway outside it and give the agent only its token. [`README-M6.md`](README-M6.md) has the steps:

```sh
agentgate serve --http
```

There are also two local modes, for trying the tools on your own machine. Use the HTTP mode whenever the agent must be kept apart from the gateway. One is MCP over stdio:

```sh
agentgate serve --stdio
```

The other is a CLI adapter onto the same pipeline:

```sh
agentgate tools list
agentgate tools show ec2.describe_instances
agentgate tools call sts.whoami --json '{}'
agentgate tools call ec2.describe_instances --file args.json
```

With no installed binary, use `go run ./cmd/agentgate` in place of `agentgate`.

Agents should not call `aws` directly. They should use MCP where available, or `agentgate tools call` as the CLI fallback.

A call that reaches AWS needs more: a read-only role and a mutate role in the target account, both named in `awsgw.yaml`, and AWS credentials for the gateway. The steps are written for an operator in [`README-M4.md`](README-M4.md) (read-only role) and [`README-M5.md`](README-M5.md) (mutate role and approvals).

## How it works

1. The agent calls a tool from the catalogue in [`tools/`](tools/). An unknown tool is denied.
2. The request is recorded, then its arguments are checked against the tool's schema. Arguments that fail are rejected, not repaired.
3. The policy engine answers allow, deny or require approval. An error while evaluating is a deny.
4. A call that needs approval waits. A person resolves it with `agentgate approvals approve` or `deny`. An agent connected over HTTP is never asked. Over stdio, the prompt can also appear in an MCP client that supports elicitation.
5. The broker gets credentials from STS for that one call. The session policy limits them to the tool's actions and region.
6. The executor runs the call and returns a compact result.

What the baseline policy answers, by the tool's risk class:

| Risk class | Account mapped as `dev` | Any other account |
| --- | --- | --- |
| `read_only` | allow | allow |
| `mutating` | allow | require approval |
| `destructive`, `privileged` | require approval | require approval |

The guardrails are checked first and cannot be overridden. A tool that holds an IAM permission other than `Get*` or `List*` is denied. So is a call that targets the gateway's own account, when one is set in the config, and a tool with an unknown risk class.

The specs and the config file call the binary `awsgw`. It is the same program.

## Status

| Part | Today |
| --- | --- |
| Audit log with a hash chain, and `audit verify` | Built. Covered by acceptance tests. |
| MCP server over stdio, and the tool catalogue | Built. Covered by acceptance tests. |
| Policy engine | Built. Covered by acceptance tests and Rego tests. |
| Credential broker and the read-only tools | Built. Covered by acceptance tests, which need no AWS account. |
| Approvals and the first mutating tools | Built. Covered by acceptance tests. |
| CLI adapter, `agentgate tools` | Built. Uses the same pipeline as MCP. |
| MCP over HTTP with a token per agent, and approvals the agent cannot answer | Built. Covered by acceptance tests. |
| Gateway container, and the demo with a separate agent container | Built. Each has a script that checks it. |

The source for this table is [`specs/README.md`](specs/README.md).

## Scope

- **AWS, through fourteen catalogued tools.** Each tool declares its risk class and the permissions it needs. The approval and audit steps are cloud-neutral; the keys, the tools and the target fields are AWS.
- **An agent in a container or sandbox, connected over HTTP with its own token.** The demo runs this set-up end to end.
- **One gateway on one machine.** The catalogue, the policy files and the SQLite audit store sit beside it.
- **Each role serves one AWS account.** A call that names any other account is refused, and a session policy narrows every call to the tool's actions and region.
- **A person approves at the gateway's command line**, with `agentgate approvals approve` or `deny`.
- **Running it yourself:** [`docs/running-safely.md`](docs/running-safely.md) says what to set up around the gateway, and [`docs/SECURITY.md`](docs/SECURITY.md) says what to protect and where the trust boundaries are.

## Work on it

```sh
make check
```

`make check` runs format, vet, build, lint with the layering rules, the tests with the race detector, the acceptance tests and the Rego policy tests. It needs `golangci-lint` v2 on the PATH. CI runs the same command and needs no AWS credentials.

Coding agents: read [`AGENTS.md`](AGENTS.md) first. It has the commands, the layering rules, the security rules and the scope of the current work.

## Related

- [`docs/design.md`](docs/design.md): the target design this build works towards.
- [`docs/SECURITY.md`](docs/SECURITY.md): what must be protected and what must never happen.
- [`specs/`](specs/): one binding spec for each piece of work.
- [`schemas/`](schemas/): the source of truth for shared data shapes.
- [`docs/phase-1-build-plan.md`](docs/phase-1-build-plan.md) and [`docs/phase-2-build-plan.md`](docs/phase-2-build-plan.md): the plan, as context.

## Licence

[Apache 2.0](LICENSE)
