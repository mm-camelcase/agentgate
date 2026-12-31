# Running agentgate safely

This page says what to set up around the gateway so that its controls hold.
There are sixteen points. Each was checked against the code.

`docs/design.md` describes the target design, which goes further. Where the
two differ, this page describes the code.

## Keep the agent apart from the gateway

**Run the agent in a container or sandbox**, with no cloud login, connected
over HTTP with `agentgate serve --http`. The agent then reaches a gateway it
did not start and holds only its own token. The gateway takes this separation
as given: setting it up is your part. `deploy/demo` shows the whole set-up,
with stand-ins for the agent and AWS.

The first five points are what "apart" means.

1. **Run the gateway as a user the agent cannot become.** The command
   `agentgate approvals approve <id>` asks for no sign-in of its own. It
   acts for whoever runs it and records `resolved_by` as the `user_id` from
   config. Keep it in the hands of the people who approve: anyone who can run
   it as the gateway's user can approve. An agent connected over HTTP is
   never sent an approval prompt, whatever the policy says, and a test checks
   that.

2. **Give AWS credentials to the gateway and none to the agent.** Nothing
   sent to an HTTP agent contains a credential, and a test checks that. Keep
   the agent's own user free of AWS logins such as a `~/.aws` folder. Those
   are outside the gateway's control.

3. **Make the database file writable by the gateway's user only.** Approval
   state is the `approvals.status` column in SQLite. A parked call runs when
   its row says `approved`, with or without an `APPROVAL_RESOLVED` event, and
   its frozen arguments are checked against the digest stored in the same
   row, not against the audited `APPROVAL_PENDING` event. The file's
   permissions are what protect an approval, so set them yourself.

4. **Make the policy and catalogue directories writable by the gateway's user
   only.** `policies_dir` and `tools_dir` default to relative directories, so
   set them to paths you control. An edit takes effect at the next start. Each
   time it starts, the gateway writes the hash of each to the audit log, in
   the `POLICY_LOADED` and `CATALOG_LOADED` events. Compare them with the
   hashes you expect: the gateway records them and leaves the comparison to
   you.

5. **Keep a copy of the audit head hash outside the database.**
   `audit verify` prints it. The chain is plain SHA-256 with no key, so it
   shows an edit to any event. Someone who can write the database could
   rebuild the chain, or drop its newest events, and it would still verify.
   A head hash stored where the gateway's user cannot write shows both. The
   append-only rule is held by a test that scans the source, and the database
   does not enforce it. Arguments of mutating and destructive calls are in
   the chain as a digest.

**Use the two local modes for trying the tools.** `agentgate serve --stdio`
and `agentgate tools call` run the gateway as the agent's own user, usually in
a process the agent started. The five points above then rest on that user
alone:

- Over stdio, an `in_band` approval is a prompt sent to the agent's own MCP
  client, which an agent that speaks MCP can answer itself. The baseline
  policy uses `in_band` for every mutating tool.
- `tools call` loads AWS credentials through the default chain inside the
  process the agent launched, and a stdio server inherits the environment of
  the agent client that started it.
- Every `tools call` is a new start, so an edit to a policy file takes effect
  on the next call.

The HTTP mode started by the agent's own user is in the same position. Start
it as another user or on another host.

**In a container, keep the agent's user away from Docker.** `deploy/compose`
runs the gateway in its own container. That keeps the two apart when the
agent's user cannot use Docker or `sudo` on the host and cannot edit the
mounted config. Supply the gateway's AWS credentials yourself: the Compose
file sets none.

## Policy

6. **Map an account as `dev` only where a change with no approval is
   acceptable.** The baseline policy (`policies/baseline.rego`) allows a
   `mutating` tool when the target account is mapped to `dev`. Approval is
   required for mutating tools in any other account, and for `destructive`
   and `privileged` tools everywhere.

7. **Rely on rate limits and the prior-denial count within a session.** Both
   are counted per session. The CLI opens a new session for every call, so
   neither has any effect there.

## Credential scope

8. **Put each role in the account its calls name.** The broker only assumes a
   role that lives in the account the call names. There is one read-only role
   and one mutate role in config, so a call that names any other account is
   refused. If policy asks for approval, the call is parked and approved
   first and refused afterwards. A tool with no `account` argument is refused
   unless `default_account` names the role's account.

9. **Scope the roles to the resources the agent should reach.** The session
   policy limits each call to the tool's actions and region. Every tool in
   `tools/` declares `resource_arns: "*"`, so within those actions the role's
   own permissions decide which resources a call can reach.

## Tools

10. **Approve `cloudformation.update_stack` only for a template URL you
    control.** The approver sees the URL, not the template, and the content
    behind a URL can change after approval. The tool allows
    `CAPABILITY_NAMED_IAM`. If the stack has a service role, CloudFormation
    makes its changes with that role, outside the session policy and outside
    the IAM guardrail, so check the stack's service role before you approve.

11. **Keep secrets out of the logs an agent can tail.** `logs.tail` returns
    raw log messages. Besides the paths a tool lists, redaction replaces
    values under keys whose names look secret (`password`, `secret`, `token`,
    `credential`, `key_material`, `private`) and AWS access key IDs inside
    strings. Any other secret in a log line reaches the model.

## Reading the audit log

12. **Four failures leave no event of their own.** Arguments that do not
    parse as JSON are rejected before `REQUEST_RECEIVED` is written. The
    other three return `approval_error` after the request and the policy
    decision are recorded: a failure to park an approval, a failure of the
    in-band approval prompt, and a failure while waiting for the approval,
    for example when the client disconnects.

## Your first calls to AWS

13. **Start with a read-only tool.** The test
    suite uses stand-ins for STS and every AWS client, so it proves the
    gateway's own logic and needs no account. Your first calls prove your
    roles and credentials. `README-M4.md` has the role set-up.

## The HTTP listener

14. **Listen on a loopback address, or put TLS in front.** The listener
    speaks plain HTTP, so agent tokens cross the network in clear text. For
    an agent on another host, use an encrypted tunnel or a TLS proxy.

15. **To revoke a token, remove it from config and restart the gateway.**
    Tokens stay valid until then.

16. **Make the port reachable by your agents only.** Each refused request
    writes a `SESSION_REJECTED` event with no rate limit, so anyone who can
    reach the port can make the audit log grow.
