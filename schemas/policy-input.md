# Schema: Policy Input & Decision (source of truth)

## PolicyInput — the document handed to Rego as `input`

```json
{
  "agent":   { "id": "claude-code-mark", "platform": "claude-code" },
  "user":    { "id": "mark" },
  "session": { "id": "<ulid>", "opened_at": "<rfc3339>", "prior_denials": 0 },
  "tool":    { "name": "ec2.describe_instances", "version": 3,
               "risk_class": "read_only",
               "permissions": ["ec2:DescribeInstances"] },
  "target":  { "account": "123456789012", "region": "eu-west-1",
               "env": "dev" },
  "args_digest": "<sha256 hex of canonical args>",
  "now": "<rfc3339>"
}
```

`target.account/region` come from validated tool args when the tool declares
them, else from config defaults. `target.env` comes from the account→env map
in `awsgw.yaml` (`accounts: {"123456789012": {env: dev}}`); unmapped account
=> `env: "unknown"`, which baseline policy treats as prod-equivalent.

## Decision — what the engine returns

```json
{
  "effect": "deny" | "allow" | "require_approval",
  "reason_class": "not_permitted" | "risk_class_gate" | "guardrail" | "ok",
  "obligations": {
    "credential_ttl_seconds": 900,
    "restrict_regions": ["eu-west-1"],
    "approval_channel": "in_band" | "out_of_band"
  },
  "policy_bundle_hash": "<sha256 of the loaded policies/ dir>"
}
```

Rules of interpretation (enforced in Go, not trusted from Rego):
- Missing/undefined result, Rego runtime error, or malformed Decision => DENY,
  reason_class `guardrail`, audited as DECISION with `error_class`.
- The agent-facing message on deny contains ONLY reason_class. Full decision
  goes to audit.
- Platform guardrails live in `policies/guardrails.rego`; tenant baseline in
  `policies/baseline.rego`. Guardrail deny cannot be overridden: Go combines as
  `guardrail_deny || (baseline decision)`.
