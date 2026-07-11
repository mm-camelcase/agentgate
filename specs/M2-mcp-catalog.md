# Spec M2 — MCP Server + Tool Catalogue (stubbed execution)

## Goal
Claude Code (and Codex CLI) can connect to `awsgw serve --stdio`, list tools
loaded from `tools/*.yaml`, and invoke them. Args are schema-validated.
Execution is STUBBED (canned responses). Every request is audited. A stub
policy engine denies everything except tools explicitly listed in config —
this proves the deny-by-default wiring before real policy exists in M3.

## In scope
- `internal/catalog`: implement `Catalog` per contracts.go.
  - Load every `*.yaml` in the configured tools dir; validate each file against
    `schemas/tool-definition.schema.json` (embed the schema with go:embed);
    duplicate (tool,version) => load error; on any file error, fail startup
    (deny-by-default: a broken catalogue never half-loads).
  - `ValidateArgs`: compile each tool's input_schema at load time
    (santhosh-tekuri/jsonschema/v6); force additionalProperties:false when the
    tool author omitted it; validation errors return a single-line message
    listing offending fields, no schema internals.
  - Emit CATALOG_LOADED audit event with `{tool_count, catalog_digest}`.
- `internal/policy/stub`: implements `PolicyEngine`. Reads config key
  `m2_allowlist: [tool names]`. Listed tool => allow; else deny with
  reason_class `not_permitted`. (Deleted in M3.)
- `internal/mcp`: MCP server on the official Go SDK.
  - Transport: stdio (`--stdio`). One MCP connection == one session:
    SESSION_OPENED on initialize (actor from config `agent_id`, `user_id`),
    SESSION_CLOSED on disconnect.
  - tools/list: expose ONLY tools the stub policy allows (policy-filtered
    catalogue view, per design §12). Map tool input_schema into the MCP tool
    schema field; name format `<tool>` (versions not exposed to agents; the
    gateway pins the highest loaded version and records it in audit).
  - tools/call pipeline, in order, each step audited:
    1. REQUEST_RECEIVED (subject: tool, version; payload: args_digest only —
       raw args go in payload.args ONLY if risk_class == read_only).
    2. Schema-validate args => on failure REQUEST_REJECTED_SCHEMA + MCP error
       result (isError:true, message: validation summary).
    3. PolicyEngine.Evaluate => DECISION audited. Deny => MCP error result
       with reason_class only.
    4. Stub execute: return `{"stub": true, "tool": <name>, "echo_digest":
       <args_digest>}` as the tool result; EXECUTION_STARTED/COMPLETED audited
       with duration and output_bytes.
  - Rate limit: constraints.rate_per_session_per_min enforced with a token
    bucket per (session, tool); exceeded => deny, reason_class `not_permitted`,
    audited as DECISION with error_class `rate_limited`.
- `tools/` seed files (write these): `sts.whoami.yaml`, `s3.list_buckets.yaml`,
  `ec2.describe_instances.yaml` (read_only) and `ecs.restart_service.yaml`
  (mutating) — realistic input schemas and AWS bindings per the schema file,
  even though execution is stubbed.
- Config additions (strict): `agent_id`, `user_id`, `tools_dir`,
  `m2_allowlist`.

## Out of scope
Real AWS calls, credentials, approvals, elicitation, HTTP transport, Rego,
sessions beyond one-per-connection, Postgres.

## Acceptance tests (internal/accept/m2_test.go)
Use the SDK's in-memory client/server transport; no subprocesses.
1. **List is policy-filtered**: allowlist = [sts.whoami]; tools/list returns
   exactly one tool.
2. **Happy path**: call sts.whoami with {} => stub result; audit contains, in
   order for one correlation_id: REQUEST_RECEIVED, DECISION(allow),
   EXECUTION_STARTED, EXECUTION_COMPLETED; chain verifies.
3. **Schema rejection**: call ec2.describe_instances with
   {"account":"notanaccount"} => isError result naming field `account`;
   REQUEST_REJECTED_SCHEMA audited; no DECISION or EXECUTION events.
4. **Deny path**: tool not in allowlist => error result containing
   `not_permitted` and nothing else about policy; DECISION(deny) audited.
5. **Unknown tool**: call name not in catalogue => error result; audited
   REQUEST_RECEIVED then DECISION(deny, error_class unknown_tool).
6. **Rate limit**: set rate 3/min on a tool, call 4× => 4th is denied with
   error_class rate_limited.
7. **No secret leakage shape**: for the mutating tool, REQUEST_RECEIVED payload
   contains args_digest and NOT raw args.
8. **Broken catalogue fails closed**: temp dir with one invalid YAML => server
   refuses to start; no partial CATALOG_LOADED event.
9. **Session bookkeeping**: connect, call once, disconnect => SESSION_OPENED
   and SESSION_CLOSED present with same session_id as the call's events.

## Manual verification (README-M2.md)
`.mcp.json` snippet for Claude Code; transcript of asking Claude Code to
"list my S3 buckets" (stub reply) and "restart service X" (denied —
not in allowlist); `awsgw audit list` output showing both, `verify` OK.

## Definition of done
`make check` green including all nine acceptance tests; manual verification
performed against real Claude Code at least once and transcript captured.
