# M5 manual verification

> The acceptance tests cover approvals. The two demos below run
> them with Claude Code or Codex as the client and an AWS account of your
> own.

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
mutating calls without approval. The broker still applies the tool's declared
permissions as an inline session policy, and the audit event records only role
ARN, TTL, and scope digest.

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
approval, the gateway sends a prompt with an optional `reason` field. Accept
approves the call. Decline, or closing the prompt, refuses it.
A prompt nobody answers ends at the approval's expiry: the agent is told
`approval_expired` and the gateway withdraws the prompt.
The presentation is rendered from the frozen canonical approval row and its
`presented_digest` is recorded on `APPROVAL_RESOLVED`.

The prompt is three lines, so the whole change sits in the part of the
dialog a client shows first: the tool and its target, the arguments, and the
expiry.

```text
Approve s3.put_lifecycle_rule v1 on prod / <ACCOUNT> / eu-west-1?
args: bucket="awsgw-demo-<ACCOUNT>-euw1" expiration_days=7 prefix="tmp/" rule_id="expire-tmp"
expires_at: 2027-01-01T18:40:47.560857832Z
```

Argument values are printed as JSON in printable ASCII. A value chosen by the
agent cannot add a line to the prompt or hide what it says.

Expected transcript:

```text
User: restart ECS service api in account <PROD_ACCOUNT>, eu-west-1
Agent: calls ecs.restart_service
Client: displays approval prompt with frozen args and expiry
User: approve, reason "operator approved restart"
awsgw: executes through awsgw-mutate
```

## 4. Recorded run, 1 January 2027

One run against a real AWS account in eu-west-1, mapped as `prod`. Claude
Code was the agent over stdio, so each approval arrived as a form in the
chat. `awsgw-mutate` was cut down to the lifecycle actions on one demo
bucket.

### Approved

```text
User:        Add a lifecycle rule to the bucket awsgw-demo-<ACCOUNT>-euw1 in
             eu-west-1: id expire-tmp, prefix tmp/, expire after 7 days.
Claude:      calls s3.put_lifecycle_rule
Claude Code: MCP server "awsgw" requests your input
             Approval requested: {"args":{"account":"<ACCOUNT>","bucket":"awsgw-demo-<ACCOUNT>-euw1",…
             action: approve    reason: test
User:        Accept
awsgw:       runs the call through awsgw-mutate
Claude:      I added the lifecycle rule expire-tmp to awsgw-demo-<ACCOUNT>-euw1
             in eu-west-1. The tool reports 1 lifecycle rule on the bucket
             after the change.
```

The gateway's audit log, from `agentgate audit list`:

```text
37  18:25:47Z  REQUEST_RECEIVED     claude-code  01MB980DGVP2TGZGG9CPTQWXB6
38  18:25:47Z  DECISION             awsgw        01MB980DGVP2TGZGG9CPTQWXB6   require_approval, in_band
39  18:25:47Z  APPROVAL_PENDING     awsgw        01MB980DGVP2TGZGG9CPTQWXB6   frozen args 92b11118…, expires 18:40:47Z
40  18:26:30Z  APPROVAL_RESOLVED    awsgw        01MB980DGVP2TGZGG9CPTQWXB6   resolved_by mark, presented 54d519aa…
41  18:26:30Z  CREDENTIAL_ISSUED    awsgw        01MB980DGVP2TGZGG9CPTQWXB6   awsgw-mutate, ttl 900
42  18:26:30Z  EXECUTION_STARTED    awsgw        01MB980DGVP2TGZGG9CPTQWXB6
43  18:26:30Z  EXECUTION_COMPLETED  awsgw        01MB980DGVP2TGZGG9CPTQWXB6
```

CloudTrail for the same call, from `aws cloudtrail lookup-events`:

```text
18:26:30Z  sts  AssumeRole  role/awsgw-mutate  durationSeconds=900
           roleSessionName=01MB980DGVP2TGZGG9CPTQWXB6
           policy={"Statement":[{"Action":["s3:PutLifecycleConfiguration","s3:GetLifecycleConfiguration"],"Condition":{"StringEquals":{"aws:RequestedRegion":["eu-west-1"]}},"Effect":"Allow","Resource":["*"]}],"Version":"2012-10-17"}
18:26:31Z  s3   PutBucketLifecycle  by assumed-role/awsgw-mutate/01MB980DGVP2TGZGG9CPTQWXB6
           Rule: ID expire-tmp, Prefix tmp/, Expiration 7 days, Enabled
```

No credential existed until the approval resolved: `CREDENTIAL_ISSUED` and
the `AssumeRole` in CloudTrail both come after `APPROVAL_RESOLVED`. The
mutate role was assumed under the approval's ID, so the change in S3 traces
back to the person who approved it.

### Refused

```text
User:        Add another rule to the same bucket: id expire-logs, prefix
             logs/, expire after 30 days.
Claude:      calls s3.put_lifecycle_rule
Claude Code: MCP server "awsgw" requests your input
User:        Decline
Claude:      The expire-logs rule was not added: the call came back with
             approval_denied. I haven't retried it.
```

```text
44  18:28:01Z  REQUEST_RECEIVED   claude-code  01MB984GK4KP9TXV63VJBH6RKS
45  18:28:01Z  DECISION           awsgw        01MB984GK4KP9TXV63VJBH6RKS   require_approval, in_band
46  18:28:01Z  APPROVAL_PENDING   awsgw        01MB984GK4KP9TXV63VJBH6RKS
47  18:28:15Z  APPROVAL_RESOLVED  awsgw        01MB984GK4KP9TXV63VJBH6RKS   denied, resolved_by mark
```

The log stops there: no `CREDENTIAL_ISSUED`, and CloudTrail has no
`AssumeRole` with that session name. The bucket still held the one approved
rule, and `agentgate audit verify` reported `chain OK: 47 events`.

## Notes recorded per the spec's open decisions

- D5.1 -> (a) tools/call blocks until approval resolves.
- D5.2 -> SDK supports server-to-client progress notifications only when the
  caller supplies a progress token. The implementation ships without synthetic
  keep-alives for callers that do not request progress.
- D5.3 -> no `--as`; approvals use config `user_id`.
