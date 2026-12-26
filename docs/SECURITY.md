# Security notes

One page. It tells an agent and a reviewer what matters in this repo. The full list of gaps is `docs/limitations.md`. The target design is in `docs/design.md`, section 11.

## What is worth protecting

- AWS credentials: the gateway's own, and the short-lived STS credentials the broker issues.
- The audit log. It is the record of what each agent asked for and what happened.
- Approval state: a person's yes to one frozen set of arguments.
- The policy files in `policies/` and the tool catalogue in `tools/`. They decide what an agent may do.

## Who might attack, and how

- An agent steered by a prompt injection in code, tickets or logs it reads. It asks for a destructive tool, probes the policy, or tries to get credentials into its context.
- An agent with a shell on the same machine as the gateway. It can reach the database, the policy files and the approval command.
- A change to this repo that widens a tool definition, loosens a policy, or adds a second way to run a call.

## What must never happen

- A credential, STS response or session token appears in a log, an audit payload, an MCP response, an error message or a test fixture.
- A state change happens without an audit event in the same transaction.
- A row in `audit_events` is updated or deleted, in code, tests or migrations.
- An unknown tool, an unknown agent, a failed policy load or an evaluation error resolves to anything but DENY.
- A mutating call outside a dev account, or any destructive or privileged call, runs without an approval.
- An agent connected over HTTP is sent an approval prompt.
- A CLI, MCP or HTTP path runs a call without going through `internal/invoke`.
- A test calls real AWS.

## Where the trust boundaries are

- Agent to gateway. Everything from the agent is untrusted, including well-formed requests. Tool arguments, config and tool YAML are validated against their schemas and rejected if they fail.
- Gateway to AWS. Calls run with short-lived credentials. A session policy limits them to the tool's actions and region.
- In the local modes, `serve --stdio` and `tools call`, the gateway runs as the same OS user as the agent. The first boundary is then a deployment rule. The code does not enforce it.
- In `serve --http`, an agent is whoever holds a token listed in config. agentgate assumes that agent runs in a container or sandbox, with no cloud login and no way to run commands as the gateway's user. Making that true is up to the operator. The code does not check it.

## Known gaps

`docs/limitations.md` lists sixteen, each checked against the code. These matter most for a change here:

- An agent with a shell can approve its own request. `approvals approve` has no authentication.
- Over stdio, an agent that speaks MCP itself can answer an in-band approval prompt. Over HTTP it is never sent one.
- Anyone who can write the SQLite file can approve a call or rebuild the audit chain.
- Policy and catalogue load from files the agent may be able to edit.
- Session policies limit actions and region, not resources.
- The repo records no run against a real AWS account.
- No branch rule protects `main`.
