# M5 manual verification

> Status: automated acceptance is green. The two manual demos below still
> need to be run by the operator against Claude Code/Codex and a real AWS
> account.

## 1. Configure roles

Keep the M4 readonly role and add a separate mutate role:

```yaml
aws:
  readonly_role_arn: arn:aws:iam::<ACCOUNT>:role/awsgw-readonly
  mutate_role_arn: arn:aws:iam::<ACCOUNT>:role/awsgw-mutate
  sts_region: eu-west-1
```

Both roles must live in the account the calls name, so `<PROD_ACCOUNT>` in
the demos below is the same account as `<ACCOUNT>` here. The broker refuses to
assume a role in any other account, approved or not. Map that account as
`prod`, or leave it unmapped, under `accounts:` so that mutating calls need
approval.

With that mapping, the mutate role is only assumed after an approval resolves
to `approved`. In an account mapped as `dev`, the baseline policy allows
mutating calls without approval. The broker still applies the tool's declared permissions as an inline session
policy, and the audit event records only role ARN, TTL, and scope digest.

## 2. Two-terminal CLI approval demo

Terminal A:

```sh
go run ./cmd/agentgate serve --stdio
```

Claude/Codex prompt:

```text
User: restart ECS service api in account <PROD_ACCOUNT>, eu-west-1
Agent: calls ecs.restart_service
awsgw: parks the invocation and waits
```

Terminal B:

```sh
go run ./cmd/agentgate approvals list
go run ./cmd/agentgate approvals show <approval_id>
go run ./cmd/agentgate approvals approve <approval_id> --reason "operator approved restart"
go run ./cmd/agentgate audit verify
```

Expected: Terminal A completes after approval, `CREDENTIAL_ISSUED` shows the
mutate role, and the audit chain verifies.

## 3. In-band elicitation demo

Use a client that advertises MCP elicitation support. For an `in_band`
approval, the gateway sends a form with `action: approve|deny` and `reason`.
The presentation is rendered from the frozen canonical approval row and its
`presented_digest` is recorded on `APPROVAL_RESOLVED`.

Expected transcript:

```text
User: restart ECS service api in account <PROD_ACCOUNT>, eu-west-1
Agent: calls ecs.restart_service
Client: displays approval prompt with frozen args and expiry
User: approve, reason "operator approved restart"
awsgw: executes through awsgw-mutate
```

## Notes recorded per the spec's open decisions

- D5.1 -> (a) tools/call blocks until approval resolves.
- D5.2 -> SDK supports server-to-client progress notifications only when the
  caller supplies a progress token. The implementation ships without synthetic
  keep-alives for callers that do not request progress.
- D5.3 -> no `--as`; approvals use config `user_id`.
