package accept_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/open-policy-agent/opa/v1/tester"

	"github.com/mm-camelcase/agentgate/internal/audit"
	"github.com/mm-camelcase/agentgate/internal/catalog"
	"github.com/mm-camelcase/agentgate/internal/config"
	"github.com/mm-camelcase/agentgate/internal/core"
	gatewaymcp "github.com/mm-camelcase/agentgate/internal/mcp"
	"github.com/mm-camelcase/agentgate/internal/policy"
)

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

const (
	devAccount      = "123456789012"
	unmappedAccount = "999999999999"
	gatewayAccount  = "111111111111"
)

func TestM3ReadOnlyAllows(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newM3Harness(t, m3Options{})
	defer h.close(t)

	result, err := h.clientSession.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "ec2.describe_instances",
		Arguments: map[string]any{"account": devAccount, "region": "eu-west-1"},
	})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	if result.IsError {
		t.Fatalf("CallTool() IsError = true: %s", callText(result))
	}

	events := eventsForTool(t, h.store, "ec2.describe_instances", "DECISION")
	got := eventTypes(events)
	want := []string{"REQUEST_RECEIVED", "DECISION", "EXECUTION_STARTED", "EXECUTION_COMPLETED"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("event types = %v, want %v", got, want)
	}
	decision := events[1].Payload
	if decision["effect"] != "allow" || decision["reason_class"] != "ok" {
		t.Fatalf("DECISION payload = %#v, want allow/ok", decision)
	}
	hash, _ := decision["policy_bundle_hash"].(string)
	if !hex64.MatchString(hash) || hash != h.engine.BundleHash() {
		t.Fatalf("policy_bundle_hash = %q, want engine bundle hash %q", hash, h.engine.BundleHash())
	}

	verify, err := h.store.Verify(ctx, 1)
	if err != nil || !verify.OK {
		t.Fatalf("Verify() = %#v err %v, want OK", verify, err)
	}
}

func TestM3EnvGate(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newM3Harness(t, m3Options{})
	defer h.close(t)

	args := map[string]any{"region": "eu-west-1", "cluster": "demo", "service": "api"}

	args["account"] = devAccount
	result, err := h.clientSession.CallTool(ctx, &sdkmcp.CallToolParams{Name: "ecs.restart_service", Arguments: args})
	if err != nil {
		t.Fatalf("CallTool(dev) error = %v", err)
	}
	if result.IsError {
		t.Fatalf("CallTool(dev) IsError = true: %s", callText(result))
	}

	args["account"] = unmappedAccount
	result, err = h.clientSession.CallTool(ctx, &sdkmcp.CallToolParams{Name: "ecs.restart_service", Arguments: args})
	if err != nil {
		t.Fatalf("CallTool(unmapped) error = %v", err)
	}
	text := callText(result)
	if !result.IsError || !strings.Contains(text, "risk_class_gate") {
		t.Fatalf("CallTool(unmapped) = IsError %v text %q, want risk_class_gate", result.IsError, text)
	}
	if strings.Contains(text, "baseline") || strings.Contains(text, "require_approval") {
		t.Fatalf("CallTool(unmapped) text %q leaks policy internals", text)
	}

	events := eventsForTool(t, h.store, "ecs.restart_service", "DECISION")
	got := eventTypes(events)
	want := []string{"REQUEST_RECEIVED", "DECISION"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("gated call event types = %v, want %v (no EXECUTION)", got, want)
	}
	decision := events[1].Payload
	if decision["effect"] != "require_approval" {
		t.Fatalf("DECISION payload = %#v, want require_approval", decision)
	}
	obligations, _ := decision["obligations"].(map[string]any)
	if obligations["approval_channel"] != "in_band" {
		t.Fatalf("DECISION obligations = %#v, want approval_channel in_band", obligations)
	}
}

func TestM3GuardrailIAMWrite(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	toolsDir := writeToolsDir(t, map[string]string{
		"iam.delete_role.yaml": iamDeleteRoleYAML,
		"sts.whoami.yaml":      stsWhoamiYAML(60),
	})
	h := newM3Harness(t, m3Options{toolsDir: toolsDir})
	defer h.close(t)

	result, err := h.clientSession.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "iam.delete_role",
		Arguments: map[string]any{"account": devAccount, "region": "eu-west-1", "role_name": "demo"},
	})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	if !result.IsError || callText(result) != stoppedBeforeRun("guardrail") {
		t.Fatalf("CallTool() = IsError %v text %q, want guardrail deny and the not-executed note", result.IsError, callText(result))
	}
	events := eventsForTool(t, h.store, "iam.delete_role", "DECISION")
	if events[len(events)-1].Payload["effect"] != "deny" {
		t.Fatalf("DECISION payload = %#v, want deny", events[len(events)-1].Payload)
	}

	// Read-only IAM permissions must NOT trip the guardrail.
	decision, err := h.engine.Evaluate(ctx, core.PolicyInput{
		Tool: core.PolicyTool{
			Name:        "iam.get_role",
			Version:     1,
			RiskClass:   core.RiskClassReadOnly,
			Permissions: []string{"iam:GetRole", "iam:ListRolePolicies"},
		},
		Target: core.PolicyTarget{Account: devAccount, Env: "dev"},
	})
	if err != nil {
		t.Fatalf("Evaluate(iam read) error = %v", err)
	}
	if decision.Effect != core.DecisionAllow {
		t.Fatalf("Evaluate(iam read) = %#v, want allow", decision)
	}
}

func TestM3GuardrailOwnAccount(t *testing.T) {
	t.Parallel()

	h := newM3Harness(t, m3Options{gatewayAccount: gatewayAccount})
	defer h.close(t)

	result, err := h.clientSession.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "ec2.describe_instances",
		Arguments: map[string]any{"account": gatewayAccount, "region": "eu-west-1"},
	})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	if !result.IsError || !strings.Contains(callText(result), "guardrail") {
		t.Fatalf("CallTool() = IsError %v text %q, want guardrail deny", result.IsError, callText(result))
	}
}

func TestM3FailClosedOnBadBundle(t *testing.T) {
	t.Parallel()

	broken := writePoliciesDir(t, map[string]string{
		"guardrails.rego": "package awsgw.guardrails\n\nthis is not rego\n",
	})
	if _, err := policy.New(broken, policy.Data{}); err == nil {
		t.Fatal("policy.New(broken) error = nil, want parse error")
	}
	if _, err := policy.New(t.TempDir(), policy.Data{}); err == nil {
		t.Fatal("policy.New(empty) error = nil, want empty-bundle error")
	}
}

func TestM3MalformedDecisionDenies(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	malformed := writePoliciesDir(t, map[string]string{
		"guardrails.rego": emptyGuardrailsRego,
		"baseline.rego":   "package awsgw.baseline\n\ndecision := {\"effect\": \"yolo\", \"reason_class\": \"ok\"}\n",
	})
	h := newM3Harness(t, m3Options{policiesDir: malformed})
	defer h.close(t)

	result, err := h.clientSession.CallTool(ctx, &sdkmcp.CallToolParams{Name: "sts.whoami", Arguments: map[string]any{}})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	if !result.IsError || !strings.Contains(callText(result), "guardrail") {
		t.Fatalf("CallTool() = IsError %v text %q, want guardrail deny", result.IsError, callText(result))
	}
	events := eventsForTool(t, h.store, "sts.whoami", "DECISION")
	decision := events[len(events)-1].Payload
	if decision["effect"] != "deny" || decision["error_class"] != "malformed_decision" {
		t.Fatalf("DECISION payload = %#v, want deny/malformed_decision", decision)
	}

	// A bundle with no decision rule at all resolves to policy_error.
	noDecision, err := policy.New(writePoliciesDir(t, map[string]string{
		"guardrails.rego": emptyGuardrailsRego,
	}), policy.Data{})
	if err != nil {
		t.Fatalf("policy.New(no baseline) error = %v", err)
	}
	got, err := noDecision.Evaluate(ctx, core.PolicyInput{
		Tool:   core.PolicyTool{Name: "sts.whoami", RiskClass: core.RiskClassReadOnly},
		Target: core.PolicyTarget{Env: "dev"},
	})
	if err != nil {
		t.Fatalf("Evaluate() error = %v", err)
	}
	if got.Effect != core.DecisionDeny || got.ErrorClass != "policy_error" {
		t.Fatalf("Evaluate() = %#v, want deny/policy_error", got)
	}
}

func TestM3ListFiltering(t *testing.T) {
	t.Parallel()

	toolsDir := writeToolsDir(t, map[string]string{
		"iam.delete_role.yaml": iamDeleteRoleYAML,
		"sts.whoami.yaml":      stsWhoamiYAML(60),
		"ecs.restart.yaml":     readRepoTool(t, "ecs.restart_service.yaml"),
	})
	h := newM3Harness(t, m3Options{toolsDir: toolsDir})
	defer h.close(t)

	result, err := h.clientSession.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools() error = %v", err)
	}
	names := map[string]bool{}
	for _, tool := range result.Tools {
		names[tool.Name] = true
	}
	if !names["sts.whoami"] || !names["ecs.restart_service"] {
		t.Fatalf("ListTools() = %v, want read_only and mutating tools listed", names)
	}
	if names["iam.delete_role"] {
		t.Fatalf("ListTools() = %v, guardrail-denied tool must be hidden", names)
	}
}

func TestM3PriorDenialsPropagates(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	policiesDir := writePoliciesDir(t, map[string]string{
		"guardrails.rego": emptyGuardrailsRego,
		"baseline.rego": `package awsgw.baseline

default decision := {"effect": "deny", "reason_class": "not_permitted"}

decision := {"effect": "allow", "reason_class": "ok"} if {
	input.session.prior_denials > 0
}
`,
	})
	h := newM3Harness(t, m3Options{policiesDir: policiesDir})
	defer h.close(t)

	first, err := h.clientSession.CallTool(ctx, &sdkmcp.CallToolParams{Name: "sts.whoami", Arguments: map[string]any{}})
	if err != nil {
		t.Fatalf("CallTool(first) error = %v", err)
	}
	if !first.IsError {
		t.Fatal("first call should be denied (prior_denials == 0)")
	}
	second, err := h.clientSession.CallTool(ctx, &sdkmcp.CallToolParams{Name: "sts.whoami", Arguments: map[string]any{}})
	if err != nil {
		t.Fatalf("CallTool(second) error = %v", err)
	}
	if second.IsError {
		t.Fatalf("second call should be allowed (prior_denials == 1): %s", callText(second))
	}
}

func TestM3PolicyLoadedAndRegoTests(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newM3Harness(t, m3Options{})
	defer h.close(t)

	var loaded core.AuditEvent
	for _, event := range allEvents(t, h.store) {
		if event.EventType == "POLICY_LOADED" {
			loaded = event
		}
	}
	if loaded.EventID == "" {
		t.Fatal("no POLICY_LOADED event at startup")
	}
	if loaded.Payload["policy_bundle_hash"] != h.engine.BundleHash() {
		t.Fatalf("POLICY_LOADED payload = %#v, want bundle hash %q", loaded.Payload, h.engine.BundleHash())
	}

	// The shipped bundle's Rego tests all pass.
	passes, failures := runRegoTests(t, ctx, filepath.Join(repoRoot(t), "policies"))
	if passes == 0 || len(failures) > 0 {
		t.Fatalf("repo bundle rego tests: passes=%d failures=%v", passes, failures)
	}

	// A failing test is detected and named.
	failingDir := writePoliciesDir(t, map[string]string{
		"guardrails.rego": emptyGuardrailsRego,
		"failing_test.rego": `package awsgw.failing_test

test_always_fails if {
	1 == 2
}
`,
	})
	_, failures = runRegoTests(t, ctx, failingDir)
	if len(failures) != 1 || !strings.Contains(failures[0], "test_always_fails") {
		t.Fatalf("failing bundle rego tests: failures=%v, want exactly test_always_fails", failures)
	}
}

func runRegoTests(t *testing.T, ctx context.Context, dir string) (int, []string) {
	t.Helper()

	modules, store, err := tester.Load([]string{dir}, nil)
	if err != nil {
		t.Fatalf("tester.Load(%s) error = %v", dir, err)
	}
	txn, err := store.NewTransaction(ctx)
	if err != nil {
		t.Fatalf("NewTransaction() error = %v", err)
	}
	defer store.Abort(ctx, txn)

	results, err := tester.NewRunner().SetStore(store).SetModules(modules).RunTests(ctx, txn)
	if err != nil {
		t.Fatalf("RunTests() error = %v", err)
	}
	passes := 0
	var failures []string
	for result := range results {
		if result.Pass() {
			passes++
		} else {
			failures = append(failures, result.Package+"."+result.Name)
		}
	}
	return passes, failures
}

type m3Options struct {
	toolsDir       string
	policiesDir    string
	gatewayAccount string
}

type m3Harness struct {
	*m2Harness
	engine *policy.Engine
}

// newM3Harness builds the server exactly as `serve --stdio` does: real
// catalogue, real OPA engine, CATALOG_LOADED and POLICY_LOADED audited.
func newM3Harness(t *testing.T, opts m3Options) *m3Harness {
	t.Helper()

	ctx := context.Background()
	store, _ := newStore(t)
	clock := core.NewFakeClock(time.Date(2026, 7, 12, 9, 0, 0, 0, time.UTC), time.Millisecond)
	auditor := audit.NewAuditor(store, clock)

	toolsDir := opts.toolsDir
	if toolsDir == "" {
		toolsDir = seedToolsDir(t)
	}
	policiesDir := opts.policiesDir
	if policiesDir == "" {
		policiesDir = filepath.Join(repoRoot(t), "policies")
	}

	cat, err := catalog.New()
	if err != nil {
		t.Fatalf("catalog.New() error = %v", err)
	}
	if err := cat.Load(toolsDir); err != nil {
		t.Fatalf("Catalog.Load() error = %v", err)
	}
	if _, err := auditor.Record(ctx, core.AuditEvent{
		EventType: "CATALOG_LOADED",
		ActorKind: core.ActorKindSystem,
		ActorID:   "awsgw",
		Payload:   map[string]any{"tool_count": len(cat.Tools()), "catalog_digest": cat.Digest()},
	}); err != nil {
		t.Fatalf("record CATALOG_LOADED: %v", err)
	}

	engine, err := policy.New(policiesDir, policy.Data{GatewayAccount: opts.gatewayAccount})
	if err != nil {
		t.Fatalf("policy.New() error = %v", err)
	}
	if _, err := auditor.Record(ctx, core.AuditEvent{
		EventType: "POLICY_LOADED",
		ActorKind: core.ActorKindSystem,
		ActorID:   "awsgw",
		Payload:   map[string]any{"policy_bundle_hash": engine.BundleHash(), "policies_dir": policiesDir},
	}); err != nil {
		t.Fatalf("record POLICY_LOADED: %v", err)
	}

	cfg := config.Config{
		DataDir:        t.TempDir(),
		LogLevel:       "error",
		AgentID:        "claude-code-test",
		UserID:         "mark-test",
		ToolsDir:       toolsDir,
		PoliciesDir:    policiesDir,
		GatewayAccount: opts.gatewayAccount,
		Accounts:       map[string]config.AccountConfig{devAccount: {Env: "dev"}},
	}
	server, err := gatewaymcp.NewServer(cfg, cat, engine, stubBroker{}, stubExecutor{}, auditor, clock)
	if err != nil {
		t.Fatalf("mcp.NewServer() error = %v", err)
	}

	serverTransport, clientTransport := sdkmcp.NewInMemoryTransports()
	serverSession, err := server.Connect(ctx, serverTransport)
	if err != nil {
		t.Fatalf("server.Connect() error = %v", err)
	}
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "accept-test", Version: "v0"}, nil)
	clientSession, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("client.Connect() error = %v", err)
	}

	h := &m3Harness{
		m2Harness: &m2Harness{store: store, clientSession: clientSession, serverSession: serverSession},
		engine:    engine,
	}
	t.Cleanup(func() { h.close(t) })
	return h
}

func writeToolsDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatalf("write tool %s: %v", name, err)
		}
	}
	return dir
}

func writePoliciesDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatalf("write policy %s: %v", name, err)
		}
	}
	return dir
}

func readRepoTool(t *testing.T, name string) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(repoRoot(t), "tools", name))
	if err != nil {
		t.Fatalf("read repo tool %s: %v", name, err)
	}
	return string(content)
}

const emptyGuardrailsRego = `package awsgw.guardrails

deny_reasons contains "never" if {
	input.never == true
}
`

const iamDeleteRoleYAML = `tool: iam.delete_role
version: 1
title: Delete IAM role
description: Deletes an IAM role (guardrail test fixture).
risk_class: mutating
input_schema:
  type: object
  required:
    - account
    - region
    - role_name
  properties:
    account:
      type: string
      pattern: "^[0-9]{12}$"
    region:
      type: string
      pattern: "^[a-z]{2}-[a-z]+-[0-9]$"
    role_name:
      type: string
      minLength: 1
bindings:
  aws:
    operation: iam.DeleteRole
    permissions:
      - iam:DeleteRole
constraints:
  timeout_seconds: 30
  rate_per_session_per_min: 10
`
