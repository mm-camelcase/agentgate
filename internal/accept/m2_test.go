package accept_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mm-camelcase/agentgate/internal/audit"
	"github.com/mm-camelcase/agentgate/internal/catalog"
	"github.com/mm-camelcase/agentgate/internal/config"
	"github.com/mm-camelcase/agentgate/internal/core"
	gatewaymcp "github.com/mm-camelcase/agentgate/internal/mcp"
	"github.com/mm-camelcase/agentgate/internal/store/sqlite"
)

// allowlistEngine reproduces the deleted M2 policy stub so the M2 pipeline
// scenarios (list filtering, deny audit, rate limit) stay verbatim; real
// policy behaviour is covered by the M3 suite.
type allowlistEngine struct {
	allow map[string]struct{}
}

func newAllowlistEngine(allowlist []string) *allowlistEngine {
	allow := make(map[string]struct{}, len(allowlist))
	for _, tool := range allowlist {
		allow[tool] = struct{}{}
	}
	return &allowlistEngine{allow: allow}
}

func (e *allowlistEngine) Evaluate(_ context.Context, in core.PolicyInput) (core.Decision, error) {
	if _, ok := e.allow[in.Tool.Name]; ok {
		return core.Decision{Effect: core.DecisionAllow, ReasonClass: "ok", PolicyBundleHash: "stub"}, nil
	}
	return core.Decision{Effect: core.DecisionDeny, ReasonClass: "not_permitted", PolicyBundleHash: "stub"}, nil
}

// stubBroker and stubExecutor reproduce the M2 stubbed-execution shape so
// the M2/M3 pipeline scenarios stay verbatim (granted by specs/M4). The
// broker emits no CREDENTIAL_ISSUED, preserving those suites' event orders;
// real broker/executor behaviour is covered by the M4 suite.
type stubBroker struct{}

func (stubBroker) Credentials(context.Context, core.Invocation, core.Decision) (aws.CredentialsProvider, error) {
	return aws.AnonymousCredentials{}, nil
}

type stubExecutor struct{}

func (stubExecutor) Execute(_ context.Context, inv core.Invocation, _ aws.CredentialsProvider) (core.ExecResult, error) {
	raw, err := json.Marshal(map[string]any{
		"stub":        true,
		"tool":        inv.Tool.Tool,
		"echo_digest": inv.ArgsDigest,
	})
	if err != nil {
		return core.ExecResult{}, err
	}
	return core.ExecResult{Output: raw, OutputBytes: len(raw)}, nil
}

func TestM2ListIsPolicyFiltered(t *testing.T) {
	t.Parallel()

	h := newM2Harness(t, seedToolsDir(t), []string{"sts.whoami"})
	defer h.close(t)

	result, err := h.clientSession.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools() error = %v", err)
	}
	if len(result.Tools) != 1 || result.Tools[0].Name != "sts.whoami" {
		t.Fatalf("ListTools() = %#v, want exactly sts.whoami", result.Tools)
	}
}

func TestM2HappyPath(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newM2Harness(t, seedToolsDir(t), []string{"sts.whoami"})
	defer h.close(t)

	result, err := h.clientSession.CallTool(ctx, &sdkmcp.CallToolParams{Name: "sts.whoami", Arguments: map[string]any{}})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	if result.IsError {
		t.Fatalf("CallTool() IsError = true: %s", callText(result))
	}
	if !strings.Contains(callText(result), `"stub":true`) || !strings.Contains(callText(result), `"tool":"sts.whoami"`) {
		t.Fatalf("CallTool() text = %q, want stub sts.whoami result", callText(result))
	}

	events := eventsForTool(t, h.store, "sts.whoami", "REQUEST_RECEIVED")
	got := eventTypes(events)
	want := []string{"REQUEST_RECEIVED", "DECISION", "EXECUTION_STARTED", "EXECUTION_COMPLETED"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("event types = %v, want %v", got, want)
	}
	if events[1].Payload["effect"] != "allow" {
		t.Fatalf("DECISION payload = %#v, want allow", events[1].Payload)
	}

	verify, err := h.store.Verify(ctx, 1)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if !verify.OK {
		t.Fatalf("Verify() = %#v, want OK", verify)
	}
}

func TestM2SchemaRejection(t *testing.T) {
	t.Parallel()

	h := newM2Harness(t, seedToolsDir(t), []string{"ec2.describe_instances"})
	defer h.close(t)

	result, err := h.clientSession.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "ec2.describe_instances",
		Arguments: map[string]any{
			"account": "notanaccount",
			"region":  "eu-west-1",
		},
	})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	if !result.IsError || !strings.Contains(callText(result), "account") {
		t.Fatalf("CallTool() = IsError %v text %q, want error naming account", result.IsError, callText(result))
	}

	events := eventsForTool(t, h.store, "ec2.describe_instances", "REQUEST_REJECTED_SCHEMA")
	got := eventTypes(events)
	want := []string{"REQUEST_RECEIVED", "REQUEST_REJECTED_SCHEMA"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("event types = %v, want %v", got, want)
	}
}

func TestM2DenyPath(t *testing.T) {
	t.Parallel()

	h := newM2Harness(t, seedToolsDir(t), []string{"sts.whoami"})
	defer h.close(t)

	result, err := h.clientSession.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "s3.list_buckets",
		Arguments: map[string]any{
			"account": "123456789012",
			"region":  "eu-west-1",
		},
	})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	if !result.IsError || callText(result) != stoppedBeforeRun("not_permitted") {
		t.Fatalf("CallTool() = IsError %v text %q, want not_permitted and the not-executed note", result.IsError, callText(result))
	}

	events := eventsForTool(t, h.store, "s3.list_buckets", "DECISION")
	got := eventTypes(events)
	want := []string{"REQUEST_RECEIVED", "DECISION"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("event types = %v, want %v", got, want)
	}
	if events[1].Payload["effect"] != "deny" || events[1].Payload["reason_class"] != "not_permitted" {
		t.Fatalf("DECISION payload = %#v, want deny not_permitted", events[1].Payload)
	}
}

func TestM2UnknownTool(t *testing.T) {
	t.Parallel()

	h := newM2Harness(t, seedToolsDir(t), []string{"sts.whoami"})
	defer h.close(t)

	result, err := h.clientSession.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "no.such_tool",
		Arguments: map[string]any{},
	})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	if !result.IsError {
		t.Fatalf("CallTool() IsError = false, want true")
	}

	events := eventsForTool(t, h.store, "no.such_tool", "DECISION")
	got := eventTypes(events)
	want := []string{"REQUEST_RECEIVED", "DECISION"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("event types = %v, want %v", got, want)
	}
	if events[1].Payload["error_class"] != "unknown_tool" {
		t.Fatalf("DECISION payload = %#v, want unknown_tool", events[1].Payload)
	}
}

func TestM2RateLimit(t *testing.T) {
	t.Parallel()

	toolsDir := tempToolsDir(t, stsWhoamiYAML(3))
	h := newM2Harness(t, toolsDir, []string{"sts.whoami"})
	defer h.close(t)

	var last *sdkmcp.CallToolResult
	for i := 0; i < 4; i++ {
		result, err := h.clientSession.CallTool(context.Background(), &sdkmcp.CallToolParams{
			Name:      "sts.whoami",
			Arguments: map[string]any{},
		})
		if err != nil {
			t.Fatalf("CallTool(%d) error = %v", i, err)
		}
		last = result
	}
	if last == nil || !last.IsError || !strings.Contains(callText(last), "not_permitted") {
		t.Fatalf("4th CallTool() = %#v text %q, want rate-limited tool error", last, callText(last))
	}

	events := allEvents(t, h.store)
	var rateLimited core.AuditEvent
	for _, event := range events {
		if event.EventType == "DECISION" && event.Payload["error_class"] == "rate_limited" {
			rateLimited = event
		}
	}
	if rateLimited.EventID == "" {
		t.Fatalf("no DECISION with error_class rate_limited in events: %v", eventTypes(events))
	}
}

func TestM2NoSecretLeakageShape(t *testing.T) {
	t.Parallel()

	h := newM2Harness(t, seedToolsDir(t), []string{"ecs.restart_service"})
	defer h.close(t)

	_, err := h.clientSession.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "ecs.restart_service",
		Arguments: map[string]any{
			"account": "123456789012",
			"region":  "eu-west-1",
			"cluster": "prod-cluster",
			"service": "api",
		},
	})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}

	events := eventsForTool(t, h.store, "ecs.restart_service", "REQUEST_RECEIVED")
	payload := events[0].Payload
	if payload["args_digest"] == "" {
		t.Fatalf("REQUEST_RECEIVED payload = %#v, want args_digest", payload)
	}
	if _, ok := payload["args"]; ok {
		t.Fatalf("REQUEST_RECEIVED payload = %#v, mutating tool must not include raw args", payload)
	}
}

func TestM2BrokenCatalogueFailsClosed(t *testing.T) {
	t.Parallel()

	store, _ := newStore(t)
	toolsDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(toolsDir, "bad.yaml"), []byte("tool: nope\n"), 0o600); err != nil {
		t.Fatalf("write bad tool: %v", err)
	}

	cat, err := catalog.New()
	if err != nil {
		t.Fatalf("catalog.New() error = %v", err)
	}
	if err := cat.Load(toolsDir); err == nil {
		t.Fatal("Catalog.Load() error = nil, want invalid catalogue error")
	}

	events := allEvents(t, store)
	for _, event := range events {
		if event.EventType == "CATALOG_LOADED" {
			t.Fatalf("unexpected CATALOG_LOADED event after broken catalogue: %#v", event)
		}
	}
}

func TestM2SessionBookkeeping(t *testing.T) {
	t.Parallel()

	h := newM2Harness(t, seedToolsDir(t), []string{"sts.whoami"})

	_, err := h.clientSession.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "sts.whoami",
		Arguments: map[string]any{},
	})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	h.close(t)

	events := allEvents(t, h.store)
	callEvents := eventsForToolFromEvents(t, events, "sts.whoami", "REQUEST_RECEIVED")
	sessionID := callEvents[0].SessionID
	if sessionID == "" {
		t.Fatal("call event session_id is empty")
	}

	var opened, closed bool
	for _, event := range events {
		if event.SessionID != sessionID {
			continue
		}
		switch event.EventType {
		case "SESSION_OPENED":
			opened = true
		case "SESSION_CLOSED":
			closed = true
		}
	}
	if !opened || !closed {
		t.Fatalf("session events for %s: opened=%v closed=%v all=%v", sessionID, opened, closed, eventTypes(events))
	}
}

type m2Harness struct {
	store         *sqlite.Store
	clientSession *sdkmcp.ClientSession
	serverSession *gatewaymcp.Session
	closed        bool
}

func newM2Harness(t *testing.T, toolsDir string, allowlist []string) *m2Harness {
	t.Helper()

	ctx := context.Background()
	store, _ := newStore(t)
	clock := core.NewFakeClock(time.Date(2026, 7, 11, 13, 0, 0, 0, time.UTC), time.Millisecond)
	auditor := audit.NewAuditor(store, clock)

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
		Subject:   map[string]any{},
		Payload: map[string]any{
			"tool_count":     len(cat.Tools()),
			"catalog_digest": cat.Digest(),
		},
	}); err != nil {
		t.Fatalf("record CATALOG_LOADED: %v", err)
	}

	cfg := config.Config{
		DataDir:  t.TempDir(),
		LogLevel: "error",
		AgentID:  "codex-test",
		UserID:   "mark-test",
		ToolsDir: toolsDir,
	}
	server, err := gatewaymcp.NewServer(cfg, cat, newAllowlistEngine(allowlist), stubBroker{}, stubExecutor{}, auditor, clock)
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

	h := &m2Harness{
		store:         store,
		clientSession: clientSession,
		serverSession: serverSession,
	}
	t.Cleanup(func() {
		h.close(t)
	})
	return h
}

func (h *m2Harness) close(t *testing.T) {
	t.Helper()
	if h.closed {
		return
	}
	h.closed = true
	if h.clientSession != nil {
		if err := h.clientSession.Close(); err != nil {
			t.Errorf("clientSession.Close() error = %v", err)
		}
	}
	if h.serverSession != nil {
		err := h.serverSession.Wait(context.Background())
		if err != nil && !strings.Contains(err.Error(), "connection closed") && !strings.Contains(err.Error(), "closed pipe") {
			t.Errorf("serverSession.Wait() error = %v", err)
		}
	}
}

func seedToolsDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(repoRoot(t), "tools")
}

func tempToolsDir(t *testing.T, toolYAML string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sts.whoami.yaml"), []byte(toolYAML), 0o600); err != nil {
		t.Fatalf("write temp tool: %v", err)
	}
	return dir
}

func stsWhoamiYAML(rate int) string {
	return fmt.Sprintf(`tool: sts.whoami
version: 1
title: Current AWS identity
risk_class: read_only
input_schema:
  type: object
  properties: {}
bindings:
  aws:
    operation: sts.GetCallerIdentity
    permissions:
      - sts:GetCallerIdentity
constraints:
  timeout_seconds: 10
  rate_per_session_per_min: %d
`, rate)
}

func callText(result *sdkmcp.CallToolResult) string {
	if result == nil || len(result.Content) == 0 {
		return ""
	}
	text, ok := result.Content[0].(*sdkmcp.TextContent)
	if !ok {
		return fmt.Sprintf("%#v", result.Content[0])
	}
	return text.Text
}

// stoppedBeforeRun is the error an agent sees when the gateway stops a request
// before the tool runs: the class, then a fixed line saying nothing ran.
func stoppedBeforeRun(class string) string {
	return class + "\nnot_executed: the gateway stopped this request before the tool ran"
}

func eventsForTool(t *testing.T, store *sqlite.Store, tool string, markerEvent string) []core.AuditEvent {
	t.Helper()
	return eventsForToolFromEvents(t, allEvents(t, store), tool, markerEvent)
}

func eventsForToolFromEvents(t *testing.T, events []core.AuditEvent, tool string, markerEvent string) []core.AuditEvent {
	t.Helper()
	var correlationID string
	for i := len(events) - 1; i >= 0; i-- {
		event := events[i]
		if event.EventType == markerEvent && event.Subject["tool"] == tool {
			correlationID = event.CorrelationID
			break
		}
	}
	if correlationID == "" {
		t.Fatalf("no %s event found for tool %s in event types %v", markerEvent, tool, eventTypes(events))
	}

	var out []core.AuditEvent
	for _, event := range events {
		if event.CorrelationID == correlationID {
			out = append(out, event)
		}
	}
	return out
}

func allEvents(t *testing.T, store *sqlite.Store) []core.AuditEvent {
	t.Helper()
	events, err := store.AuditEvents(context.Background(), 1)
	if err != nil {
		t.Fatalf("AuditEvents() error = %v", err)
	}
	return events
}

func eventTypes(events []core.AuditEvent) []string {
	types := make([]string, len(events))
	for i, event := range events {
		types[i] = event.EventType
	}
	return types
}
