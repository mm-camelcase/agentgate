# Spec M3 — Policy Engine (embedded OPA)

## Goal
Replace the M2 allowlist stub with a real policy engine: embedded OPA
evaluating Rego from a `policies/` dir against the `PolicyInput` defined in
`schemas/policy-input.md`. Baseline behaviour: read-only tools allow;
mutating tools allow in dev but require approval elsewhere; privileged and
destructive tools require approval everywhere; platform guardrails deny
non-overridably. Same request allowed in dev and gated in prod, purely by
policy data. Execution remains STUBBED (real AWS is M4); `require_approval`
returns an error to the agent (the parked-approval flow is M5) — M3's job is
producing and auditing the right *decision*.

## In scope

- `internal/policy`: `Engine` implementing `core.PolicyEngine` on
  `github.com/open-policy-agent/opa` (embedded library, v1 API; policies are
  Rego v1 syntax). Constructor `New(dir string, cfg Data)` where `Data`
  carries config-derived policy data (see below).
  - Load every `*.rego` under the dir (non-recursive), including `*_test.rego`
    files — one bundle, compiled once at startup. Any parse/compile error, or
    an empty dir, fails startup (deny-by-default: no policy, no gateway).
  - `BundleHash() string`: SHA-256 hex over the loaded files, computed as
    sha256 of the concatenation, in filename byte-order, of
    `<filename>\n<file bytes>\x00` for each file. This is the
    `policy_bundle_hash` on every Decision and DECISION audit event.
  - Config-derived data is injected as Rego data under `data.awsgw_config`:
    `{"gateway_account": "<12 digits or empty>"}`. Policies read it from
    there; it is NOT part of PolicyInput.
  - `Evaluate` semantics (Go-enforced, per schemas/policy-input.md):
    1. Query `data.awsgw.guardrails.deny_reasons` (set/array of strings).
       Non-empty => `{effect: deny, reason_class: "guardrail"}`. Guardrail
       deny cannot be overridden by anything in baseline.
    2. Else query `data.awsgw.baseline.decision` (object). Validate strictly
       in Go: `effect` ∈ {allow, deny, require_approval}; `reason_class`
       non-empty string; `obligations` optional, only the keys in
       schemas/policy-input.md, correct types. Valid => return it (with
       PolicyBundleHash filled in by Go — never trusted from Rego).
    3. Undefined result, Rego runtime error, or malformed decision =>
       `{effect: deny, reason_class: "guardrail", error_class:
       "policy_error"}` (use error_class `malformed_decision` when the shape
       was wrong rather than evaluation failing). Evaluate returns this
       Decision with a nil error — errors never bypass the deny.
- `policies/` seed bundle (ship in repo; this is the tenant-editable data):
  - `guardrails.rego` (`package awsgw.guardrails`): `deny_reasons` contains a
    reason when (a) any tool permission is an `iam:` action whose verb does
    not start with `Get` or `List` (read-only IAM stays possible for M4's
    `iam.get_role`); (b) `input.target.account` equals
    `data.awsgw_config.gateway_account` and that value is non-empty (the
    gateway's own account is never a target); (c) `input.tool.risk_class` is
    not one of the four known classes.
  - `baseline.rego` (`package awsgw.baseline`): `decision` yields
    - read_only => allow, reason_class `ok`, obligations
      `{credential_ttl_seconds: 900}`;
    - mutating and `input.target.env == "dev"` => allow, reason_class `ok`,
      obligations `{credential_ttl_seconds: 900}`;
    - mutating otherwise (staging/prod/unknown) => require_approval,
      reason_class `risk_class_gate`, obligations
      `{approval_channel: "in_band"}`;
    - privileged or destructive => require_approval, reason_class
      `risk_class_gate`, obligations `{approval_channel: "out_of_band"}`.
  - `guardrails_test.rego`, `baseline_test.rego`: Rego unit tests covering
    every branch above (at least: iam write denied, iam read not denied,
    gateway account denied, all four risk classes × dev/prod env). These run
    via `agentgate policy test` and must pass.
- Config additions (strict decoding, `m2_allowlist` REMOVED):
  - `policies_dir` (default `policies`),
  - `gateway_account` (optional; if set, must match `^[0-9]{12}$`),
  - `accounts`: map of account ID => `{env: dev|staging|prod}` per
    schemas/policy-input.md,
  - `default_account`, `default_region` (optional strings; used for target
    resolution when a tool's args don't carry them).
- `internal/mcp` changes:
  - Target resolution: after schema validation, read string properties
    `account` and `region` from the validated args when present, else use
    config defaults (empty if unset). `target.env` = `accounts[account].env`,
    else `"unknown"`. This replaces the hardcoded `env: "unknown"`.
  - Session denial tracking: the gateway counts DECISION effects != allow per
    session and passes it as `session.prior_denials` on subsequent
    evaluations (schema field goes live).
  - tools/call: `require_approval` => audited DECISION, then MCP error result
    whose message is the reason_class ONLY (no approval queue yet — M5).
  - tools/list: expose tools whose decision (evaluated with defaults-only
    target and empty args_digest) is allow OR require_approval; hide denied
    tools. Rationale: a require_approval tool is invocable — it just pauses;
    design §12 only hides tools the agent can never use.
  - The synthesized rate-limit deny Decision uses the engine's real
    `BundleHash()` instead of `"stub"`.
- `cmd/agentgate`: new subcommand `policy test [--dir D] [-v]` running the
  bundle's Rego tests via OPA's tester (`v1/tester` Runner). Output: one line
  per test `PASS|FAIL <package>.<name>`; exit 0 all pass, exit 1 any
  fail/error, exit 2 load/compile failure. `serve --stdio` loads the engine
  at startup and emits POLICY_LOADED (payload: `{policy_bundle_hash,
  file_count}`) right after CATALOG_LOADED; load failure aborts startup
  before SESSION events can exist.
- Delete `internal/policy/stub`. M2 acceptance tests keep their scenarios but
  swap the stub for a *test-local* allowlist PolicyEngine defined inside
  `m2_test.go` (the M2 pipeline behaviours they prove — filtering, deny
  audit, rate limit — are unchanged).

## Out of scope
Approval queue/elicitation (M5), credentials/AWS (M4), obligations
*enforcement* (recorded only; enforced from M4), policy dry-run/replay
modes, `policy eval` CLI, watching/reloading policies at runtime, Postgres.

## Acceptance tests (internal/accept/m3_test.go)
Build the server exactly as `serve` does (real catalog + real engine from the
repo's `policies/` dir unless a test says otherwise; in-memory MCP client).
1. **Read-only allows**: dev-mapped account calling `ec2.describe_instances`
   => stub result; DECISION(allow) audited with reason_class `ok` and a
   64-hex `policy_bundle_hash` equal to the engine's BundleHash.
2. **Env gate (the M3 demo)**: `ecs.restart_service` with a dev-mapped
   account => allow; the byte-identical call with an unmapped account =>
   error result containing `risk_class_gate` and nothing else about policy;
   DECISION(require_approval) audited with obligations
   `{approval_channel: "in_band"}`; no EXECUTION events for the gated call.
3. **Guardrail — IAM write**: temp tools dir with an `iam.delete_role`
   (mutating, permission `iam:DeleteRole`) => deny with reason `guardrail`
   even with a dev account; DECISION(deny) audited; `iam.get_role`-shaped
   read permissions are NOT denied (asserted via the engine directly).
4. **Guardrail — own account**: config gateway_account = target account =>
   read_only tool denied `guardrail`.
5. **Fail closed on bad bundle**: policies dir with a syntax error =>
   `policy.New` errors; empty policies dir => errors.
6. **Malformed decision => deny**: fixture bundle whose baseline returns
   `{"effect": "yolo"}` => Evaluate yields deny/guardrail with error_class
   `malformed_decision`; a bundle with no decision rule => error_class
   `policy_error`. Both audited as DECISION when driven through tools/call.
7. **List filtering**: catalogue containing read_only + mutating +
   iam-write-guardrailed tools => tools/list returns the first two, not the
   third.
8. **prior_denials propagates**: fixture bundle that allows a read_only tool
   only when `input.session.prior_denials > 0`: first call denied, second
   call (same session) allowed.
9. **POLICY_LOADED**: startup wiring emits it with the bundle hash;
   `policy test` on the repo bundle exits 0; on a fixture with one failing
   test exits 1 and names it.

## Manual verification (README-M3.md)
`awsgw.yaml` with two accounts mapped dev/prod; transcript: Claude Code
restarts a service in the dev account (allowed, stubbed) and the same in the
prod account (risk_class_gate); `agentgate policy test` output; audit list
showing both DECISIONs with the same policy_bundle_hash.

## Definition of done
`make check` green including M1+M2+M3 acceptance suites; Rego tests pass via
`agentgate policy test`; stub package gone; no config key `m2_allowlist`
anywhere; DECISION audit events never contain raw args or credentials.
