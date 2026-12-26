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
  <a href="#limits">Limits</a> ·
  <a href="AGENTS.md">For agents</a>
</p>

**Status:** works on one machine, tested against faked AWS. No run against a real AWS account is recorded. The remote mode is not built. See [Limits](#limits).

**Stack:** Go 1.26, the MCP Go SDK, embedded Open Policy Agent (Rego), SQLite, AWS SDK for Go v2.

The design gives agents no cloud credentials: they call catalogued tools over MCP, and the gateway checks policy, asks a person to approve mutating actions outside accounts mapped as `dev`, runs the call with short-lived scoped credentials, and records a hash-chained audit trail.

> [!WARNING]
> Today the gateway runs as the same OS user as the agent. An agent with a shell can approve its own request, and "agents hold no cloud credentials" is a deployment rule, not something the code enforces. See [Limits](#limits).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/flow-dark.svg">
    <img src="docs/flow-light.svg" width="540" alt="Animated diagram. On the left the agent, which holds no AWS keys, sends a tool call. In the middle agentgate passes it through six steps: catalogue, schema, policy, approval, keys and run. An unknown tool, bad arguments, a denial, and an approval that is refused or gets no answer each go back to the agent as a refusal. At the approval step a person answers yes or no. At the keys step AWS STS gives short-lived keys for that one call. At the run step the AWS service runs the call and the result goes back to the agent. A note in the picture says this is the design, and that today the agent and the gateway share one machine.">
  </picture>
</p>

The picture shows the design. The dots are illustrations, not a replay of real calls. The same six steps are listed under [How it works](#how-it-works).

## What it shows

- **One request pipeline.** The MCP server and the CLI adapter both hand every call to [`internal/invoke/service.go`](internal/invoke/service.go). The `depguard` rules in [`.golangci.yml`](.golangci.yml) check the layering on every run of `make check`.
- **Policy as tested Rego.** An embedded Open Policy Agent evaluates [`policies/guardrails.rego`](policies/guardrails.rego) and then [`policies/baseline.rego`](policies/baseline.rego). The default answer is deny.
- **Approval on frozen arguments.** A call that needs approval is parked with its arguments frozen until a person approves or denies it, or it expires. See [`internal/approval/approval.go`](internal/approval/approval.go).
- **Short-lived, narrowed credentials.** The broker assumes a role through STS for 15 minutes at most, with a session policy built from the tool's declared permissions. See [`internal/broker/broker.go`](internal/broker/broker.go).
- **A hash-chained audit log.** The request, the policy decision and the execution each write an event to SQLite, and `agentgate audit verify` checks the chain. See [`internal/audit/verify.go`](internal/audit/verify.go).

## Run it

You need the Go version named in `go.mod`. The gateway reads `awsgw.yaml` from the working directory.

```sh
cp example.awsgw.yaml awsgw.yaml
go run ./cmd/agentgate tools list
```

That lists the fourteen tools in [`tools/`](tools/) with their risk class. It needs no AWS account.

Agent access is MCP-first:

```sh
agentgate serve --stdio
```

For local shell-oriented agents, the same invocation pipeline is also exposed through a CLI adapter:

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
4. A call that needs approval waits. A person resolves it with `agentgate approvals approve` or `deny`, or through an in-band prompt in an MCP client that supports elicitation.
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
| Credential broker and the read-only tools | Built. Tested against a fake STS and fake AWS clients. The one-time demo against a real account is still an operator step. |
| Approvals and the first mutating tools | Built. Covered by acceptance tests. The two manual demos, with a real agent client and a real account, are still operator steps. |
| CLI adapter, `agentgate tools` | Built. Uses the same pipeline as MCP. |
| Remote mode: Postgres, MCP over HTTP with a token per agent, Docker Compose, Terraform | Not built. It is the next piece of work. |
| Later work: identity, policy change management, a second version of approvals, a deeper catalogue, hardening, evidence | Not specified yet. |

The source for this table is [`specs/README.md`](specs/README.md).

## Limits

[`docs/limitations.md`](docs/limitations.md) lists thirteen gaps, each checked against the code. These matter most:

- **No run against a real AWS account is recorded.** The test suite fakes STS and every AWS client.
- **The gateway and the agent share a machine.** `agentgate approvals approve` has no authentication, so an agent with a shell can approve its own request.
- **The agent's environment can hold the gateway's AWS credentials.** A stdio server is a child of the agent client and inherits its environment.
- **Anyone who can write the SQLite file can approve a call or rebuild the audit chain.** The chain is plain SHA-256 with no key, and nothing stores its head outside the database.
- **Policy and catalogue load from files the agent may be able to edit.** Their hashes are in the audit log but are not compared with a pinned value.
- **Mutating tools in a `dev` account run with no approval.**
- **Session policies limit actions and region, not resources.** Every tool declares `resource_arns: "*"`.
- **Each role serves one AWS account.** A call that names any other account is refused.
- **Four failure paths write no audit event for the failure.**

The four limits that come from sharing a machine hold until the gateway runs as a separate service, under another user or on another host, with its own credentials and an approver identity the agent cannot use. That is not built.

## Work on it

```sh
make check
```

`make check` runs format, vet, build, lint with the layering rules, the tests with the race detector, the acceptance tests and the Rego policy tests. It needs `golangci-lint` v2 on the PATH. CI runs the same command and needs no AWS credentials.

Coding agents: read [`AGENTS.md`](AGENTS.md) first. It has the commands, the layering rules, the security rules and the scope of the current work.

## Related

- [`docs/design.md`](docs/design.md): the target design. It includes controls that are not built yet.
- [`docs/SECURITY.md`](docs/SECURITY.md): what must be protected and what must never happen.
- [`specs/`](specs/): one binding spec for each piece of work.
- [`schemas/`](schemas/): the source of truth for shared data shapes.
- [`docs/phase-1-build-plan.md`](docs/phase-1-build-plan.md) and [`docs/phase-2-build-plan.md`](docs/phase-2-build-plan.md): the plan, as context.

## Licence

[Apache 2.0](LICENSE)
