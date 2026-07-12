# M3 manual verification

Create `awsgw.yaml` from the example (it maps `123456789012` to dev and
`210987654321` to prod):

```sh
cp example.awsgw.yaml awsgw.yaml
```

Run the policy bundle's Rego tests:

```sh
go run ./cmd/agentgate policy test
```

Expected: one `PASS` line per test, exit 0.

Claude Code MCP config is unchanged from M2 (`serve --stdio`). Expected
transcript — the same request, gated purely by policy data:

```text
User: restart service api (cluster demo) in account 123456789012, eu-west-1
Claude: calls ecs.restart_service
awsgw: {"stub":true,"tool":"ecs.restart_service","echo_digest":"..."}   # dev => allowed

User: same restart in account 210987654321
Claude: calls ecs.restart_service
awsgw: risk_class_gate                                                  # prod => approval required (queue lands in M5)

User: describe instances in account 210987654321
Claude: calls ec2.describe_instances
awsgw: {"stub":true,...}                                                # read-only => allowed everywhere
```

Then inspect the audit log:

```sh
go run ./cmd/agentgate audit list --type DECISION --json
go run ./cmd/agentgate audit verify
```

Expected: a DECISION with `effect: allow` and one with
`effect: require_approval`, both carrying the same 64-hex
`policy_bundle_hash` (and matching the POLICY_LOADED event), obligations
recorded on the gated decision, and `chain OK`.
