# M4 manual verification

> Status: automated acceptance (fake STS/AWS) is green. The one-time demo
> against a real AWS account below is the remaining Definition-of-done step —
> it needs real credentials and must be run by the operator.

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
that's the cross-system join the design promises (design §10.1). Screenshot
it and drop it here.

## Notes recorded per the spec's open decisions

- D4.1 → (a) hand-written executor per tool (registry in `internal/exec`).
- D4.2 → (a) `target.region` for regional services; global endpoints
  (`sts`, `iam`, `ce`, `s3.ListBuckets`) run in `aws.sts_region` and skip
  the implicit region condition (amendment noted in the spec).
- D4.3 → (a) curated compact output shapes; the redactor is the backstop.
