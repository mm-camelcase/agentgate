package invoke

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/mm-camelcase/agentgate/internal/audit"
	"github.com/mm-camelcase/agentgate/internal/config"
	"github.com/mm-camelcase/agentgate/internal/core"
	"github.com/mm-camelcase/agentgate/internal/store/sqlite"
)

type testCatalog struct {
	tools []core.ToolDef
}

func (c testCatalog) Load(string) error     { return nil }
func (c testCatalog) Tools() []core.ToolDef { return c.tools }
func (c testCatalog) Get(name string, version int) (core.ToolDef, bool) {
	for _, tool := range c.tools {
		if tool.Tool == name && tool.Version == version {
			return tool, true
		}
	}
	return core.ToolDef{}, false
}
func (c testCatalog) ValidateArgs(core.ToolDef, json.RawMessage) error { return nil }

type allowPolicy struct{}

func (allowPolicy) Evaluate(context.Context, core.PolicyInput) (core.Decision, error) {
	return core.Decision{
		Effect:           core.DecisionAllow,
		ReasonClass:      "ok",
		PolicyBundleHash: "test-policy",
	}, nil
}

func (allowPolicy) BundleHash() string { return "test-policy" }

type testBroker struct{}

func (testBroker) Credentials(context.Context, core.Invocation, core.Decision) (aws.CredentialsProvider, error) {
	return aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: "TESTFAKEKEYID"}, nil
	}), nil
}

type testExecutor struct{}

func (testExecutor) Execute(_ context.Context, inv core.Invocation, _ aws.CredentialsProvider) (core.ExecResult, error) {
	raw, err := json.Marshal(map[string]any{"tool": inv.Tool.Tool, "args_digest": inv.ArgsDigest})
	if err != nil {
		return core.ExecResult{}, err
	}
	return core.ExecResult{Output: raw, OutputBytes: len(raw)}, nil
}

func TestServiceInvokeAllowAuditsAndExecutes(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := sqlite.Open(ctx, t.TempDir()+"/awsgw.db")
	if err != nil {
		t.Fatalf("sqlite.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	clock := core.NewFakeClock(time.Date(2026, 8, 10, 12, 0, 0, 0, time.UTC), time.Millisecond)
	svc, err := New(Options{
		Config: config.Config{
			AgentID: "cli-test",
			UserID:  "mark-test",
			Accounts: map[string]config.AccountConfig{
				"123456789012": {Env: "dev"},
			},
		},
		Catalog: testCatalog{tools: []core.ToolDef{{
			Tool:      "sts.whoami",
			Version:   1,
			Title:     "Current AWS identity",
			RiskClass: core.RiskClassReadOnly,
			Bindings: core.ToolBindings{AWS: &core.AWSBinding{
				Operation:   "sts.GetCallerIdentity",
				Permissions: []string{"sts:GetCallerIdentity"},
			}},
		}}},
		Policy:   allowPolicy{},
		Broker:   testBroker{},
		Executor: testExecutor{},
		Auditor:  audit.NewAuditor(store, clock),
		Clock:    clock,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	sessionID, err := svc.NewSessionID()
	if err != nil {
		t.Fatalf("NewSessionID() error = %v", err)
	}
	if err := svc.OpenSession(ctx, sessionID, "cli"); err != nil {
		t.Fatalf("OpenSession() error = %v", err)
	}
	result, err := svc.Invoke(ctx, InvokeRequest{
		SessionID: sessionID,
		Platform:  "cli",
		ToolName:  "sts.whoami",
		Args:      json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatalf("Invoke() error = %v", err)
	}
	if result.IsError {
		t.Fatalf("Invoke() error result = %s", result.ErrorMessage)
	}
	if err := svc.CloseSession(ctx, sessionID, "cli"); err != nil {
		t.Fatalf("CloseSession() error = %v", err)
	}

	events, err := store.QueryAudit(ctx, core.AuditQuery{})
	if err != nil {
		t.Fatalf("QueryAudit() error = %v", err)
	}
	got := make([]string, 0, len(events))
	for _, event := range events {
		got = append(got, event.EventType)
	}
	want := []string{"SESSION_OPENED", "REQUEST_RECEIVED", "DECISION", "EXECUTION_STARTED", "EXECUTION_COMPLETED", "SESSION_CLOSED"}
	if len(got) != len(want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("events = %v, want %v", got, want)
		}
	}
}

func TestErrorTextSaysWhenTheToolDidNotRun(t *testing.T) {
	t.Parallel()

	stopped := notExecuted("broker_error")
	want := "broker_error\nnot_executed: the gateway stopped this request before the tool ran"
	if got := stopped.ErrorText(); got != want {
		t.Fatalf("ErrorText() = %q, want %q", got, want)
	}

	// Once the tool has started the call may have taken effect, so the
	// gateway does not claim that nothing ran.
	failed := executionFailed("aws_error")
	if got := failed.ErrorText(); got != "aws_error" {
		t.Fatalf("ErrorText() = %q, want the class alone", got)
	}
}
