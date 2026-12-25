# Limitations

This file lists what the current build does not protect against. Each point
was checked against the code. It is a list of gaps, not a plan.

`docs/design.md` describes the target design. Its threat table includes
controls that are not built yet. Where the two disagree, this file describes
the code.

## The gateway and the agent share a machine

The local modes in this repository are `agentgate serve --stdio` and
`agentgate tools call`. In both, the gateway runs as the same OS user as the
agent, usually in a process the agent started. The first five limits follow
from that.

1. **An agent with a shell can approve its own request.**
   `agentgate approvals approve <id>` has no authentication. It records
   `resolved_by` as the `user_id` from config, whoever ran the command. An
   agent on the same machine can run it, including for out-of-band approvals.

2. **The agent's environment can hold the gateway's AWS credentials.**
   `tools call` loads AWS credentials through the default chain inside the
   process the agent launched. A stdio server is a child of the agent client
   and inherits its environment. "Agents hold no cloud credentials" is a
   deployment rule in these modes. The code does not enforce it.

3. **Approval state is read from a table that can be edited.** A parked call
   waits on `approvals.status` in SQLite. Anyone who can write the database
   file can set a row to `approved`, and no `APPROVAL_RESOLVED` event is
   needed for the call to run. The frozen arguments are checked against the
   digest stored in the same row, not against the audited
   `APPROVAL_PENDING` event.

4. **Policy and catalogue are loaded from files the agent may be able to
   edit.** `policies_dir` and `tools_dir` default to relative directories.
   Their hashes are written to the audit log but are not compared with a
   pinned value. An edit takes effect at the next start, and every
   `tools call` is a new start.

5. **The audit chain shows edits. It does not survive a rewrite.** The chain
   is plain SHA-256 with no key. Anyone who can write the database can
   rebuild a valid chain. Deleting the newest events leaves a chain that
   still verifies. `audit verify` prints the head hash, but nothing stores
   it outside the database. The append-only rule is a source scan in a test,
   not a database constraint. Arguments of mutating and destructive calls
   are in the chain only as a digest.

These five hold until the gateway runs as a separate service, under another
user or on another host, with its own credentials and an approver identity
the agent cannot use.

## Policy

6. **Mutating tools in a dev account run with no approval.** The baseline
   policy (`policies/baseline.rego`) allows a `mutating` tool when the target
   account is mapped to `dev`. Approval is required for mutating tools in any
   other account, and for `destructive` and `privileged` tools everywhere.

7. **Rate limits and the prior-denial count are per session.** The CLI opens
   a new session for every call, so neither has any effect there.

## Credential scope

8. **Each role serves one AWS account.** The broker only assumes a role that
   lives in the account the call names. There is one read-only role and one
   mutate role in config, so a call that names any other account is refused.
   If policy asks for approval, the call is parked and approved first and
   refused afterwards. A tool with no `account` argument is refused unless
   `default_account` names the role's account.

9. **Session policies do not narrow resources.** Every tool in `tools/`
   declares `resource_arns: "*"`. The session policy limits actions and
   region. Within those, a call can reach any resource the role can.

## Tools

10. **`cloudformation.update_stack` accepts any template URL.** The approver
    sees the URL, not the template, and the content behind the URL can change
    after approval. The tool allows `CAPABILITY_NAMED_IAM`. If the stack has
    a service role, CloudFormation makes its changes with that role, outside
    the session policy and outside the IAM guardrail.

11. **Output redaction is narrow.** `logs.tail` returns raw log messages.
    Besides the paths a tool lists, redaction replaces values under keys
    whose names look secret (`password`, `secret`, `token`, `credential`,
    `key_material`, `private`) and AWS access key IDs inside strings. Any
    other secret in a log line reaches the model.

## Audit gaps

12. **Four failure paths write no audit event for the failure.** Arguments
    that do not parse as JSON are rejected before `REQUEST_RECEIVED` is
    written. The other three return `approval_error` after the request and
    the policy decision are recorded, with no event for the error itself: a
    failure to park an approval, a failure of the in-band approval prompt,
    and a failure while waiting for the approval, for example when the
    client disconnects.

## Evidence

13. **The repository records no run against a real AWS account.** The test
    suite fakes STS and every AWS client.
