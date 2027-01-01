# M4 manual verification

> The acceptance tests cover this path with stand-ins for STS and AWS. The
> steps below run it once against an AWS account of your own, with your own
> credentials.

## 1. Create the readonly role (once)

Create `awsgw-readonly` in the target account. Trust policy — let YOUR
principal (the identity the gateway runs as: your SSO role, user, or an
instance role) assume it:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"AWS": "arn:aws:iam::<ACCOUNT>:user/<you-or-gateway-principal>"},
    "Action": "sts:AssumeRole"
  }]
}
```

Attach `ReadOnlyAccess` (or tighter). The inline session policy the gateway
generates per call narrows every credential to the tool's declared
permissions anyway — the role is the outer bound, the session policy the
inner one.

Optional hardening: add a `Condition` requiring an `sts:ExternalId` and set
`aws.external_id` in `awsgw.yaml`.

## 2. Configure

```yaml
default_account: "<ACCOUNT>"
aws:
  readonly_role_arn: arn:aws:iam::<ACCOUNT>:role/awsgw-readonly
  sts_region: eu-west-1
```

The role must live in the account your calls name. The broker refuses to
assume a role whose ARN account differs from the call's target account. The
agent sees `broker_error` and the `EXECUTION_FAILED` audit event carries the
reason. A tool with no `account` argument (`sts.whoami`) takes its target from
`default_account`, so set that to the same account.

Run the gateway where the AWS default credential chain works (env vars, SSO
profile, or instance role). **Claude Code's own environment gets NO AWS
credentials** — remove any profile/env vars from the shell it runs in; the
`.mcp.json` from README-M2 is unchanged.

## 3. Demo

```text
User: what EC2 instances are running in account <ACCOUNT>, eu-west-1?
Claude: calls ec2.describe_instances
awsgw: {"instances":[{"instance_id":"i-…","state":"running",…}]}   # real data

User: what's my daily spend been this week?
Claude: calls cost.get_daily_spend
awsgw: {"daily":[{"date":"2026-07-06","amount":"…"}]}
```

Then join the trails:

```sh
go run ./cmd/agentgate audit list --type CREDENTIAL_ISSUED --json   # note scope_digest, ttl 900
go run ./cmd/agentgate audit verify
```

In CloudTrail, find the `AssumeRole` event for role `awsgw-readonly`: the
**session name is the invocation's correlation_id** from the audit log —
that's the cross-system join the design promises (design §10.1).

## 4. Recorded run, 1 January 2027

One run against a real AWS account in eu-west-1. Claude Code was the agent,
connected over HTTP with a token and no AWS credentials. The gateway ran as
its own process with the operator's sign-in. `awsgw-readonly` was cut down to
two read actions on one demo bucket.

```text
User:   Who am I in AWS? Then tell me whether versioning is on for the
        bucket awsgw-demo-<ACCOUNT>-euw1 in eu-west-1.
Claude: calls sts.whoami, then s3.get_bucket_info
awsgw:  {"account":"<ACCOUNT>","arn":"arn:aws:sts::<ACCOUNT>:assumed-role/awsgw-readonly/01MB979M04HEW22KTHM7MTKP9J",…}
awsgw:  {"bucket":"awsgw-demo-<ACCOUNT>-euw1","region":"eu-west-1","versioning":"Disabled"}
```

The gateway's audit log for the two calls, from `agentgate audit list`:

```text
6   18:13:20Z  REQUEST_RECEIVED     claude-code  01MB979M04HEW22KTHM7MTKP9J
7   18:13:20Z  DECISION             awsgw        01MB979M04HEW22KTHM7MTKP9J   allow
8   18:13:21Z  CREDENTIAL_ISSUED    awsgw        01MB979M04HEW22KTHM7MTKP9J   awsgw-readonly, ttl 900
9   18:13:21Z  EXECUTION_STARTED    awsgw        01MB979M04HEW22KTHM7MTKP9J
10  18:13:21Z  EXECUTION_COMPLETED  awsgw        01MB979M04HEW22KTHM7MTKP9J
11  18:13:24Z  REQUEST_RECEIVED     claude-code  01MB979R6Y30ZNRM48TBDQK30A
12  18:13:24Z  DECISION             awsgw        01MB979R6Y30ZNRM48TBDQK30A   allow
13  18:13:24Z  CREDENTIAL_ISSUED    awsgw        01MB979R6Y30ZNRM48TBDQK30A   awsgw-readonly, ttl 900
14  18:13:24Z  EXECUTION_STARTED    awsgw        01MB979R6Y30ZNRM48TBDQK30A
15  18:13:25Z  EXECUTION_COMPLETED  awsgw        01MB979R6Y30ZNRM48TBDQK30A
```

CloudTrail for the same two calls, from `aws cloudtrail lookup-events`:

```text
18:13:21Z  sts  AssumeRole  role/awsgw-readonly  durationSeconds=900
           roleSessionName=01MB979M04HEW22KTHM7MTKP9J
           policy={"Statement":[{"Action":["sts:GetCallerIdentity"],"Effect":"Allow","Resource":["*"]}],"Version":"2012-10-17"}
18:13:25Z  sts  AssumeRole  role/awsgw-readonly  durationSeconds=900
           roleSessionName=01MB979R6Y30ZNRM48TBDQK30A
           policy={"Statement":[{"Action":["s3:GetBucketLocation","s3:GetBucketVersioning"],"Condition":{"StringEquals":{"aws:RequestedRegion":["eu-west-1"]}},"Effect":"Allow","Resource":["*"]}],"Version":"2012-10-17"}
```

The session name AWS recorded is the correlation ID in the audit log, so one
ID finds the call on both sides. Each credential lasted 15 minutes and
carried a policy for that one tool's actions and nothing else.

The role is the outer bound. `agentgate tools call s3.list_buckets` got a
credential scoped to `s3:ListAllMyBuckets`, and AWS refused the call because
the demo role does not grant that action. The caller saw `aws_error` and the
audit log recorded `EXECUTION_FAILED`.

## Notes recorded per the spec's open decisions

- D4.1 → (a) hand-written executor per tool (registry in `internal/exec`).
- D4.2 → (a) `target.region` for regional services; global endpoints
  (`sts`, `iam`, `ce`, `s3.ListBuckets`) run in `aws.sts_region` and skip
  the implicit region condition (amendment noted in the spec).
- D4.3 → (a) curated compact output shapes; the redactor is the backstop.
