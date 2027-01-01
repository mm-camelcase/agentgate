package accept_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mm-camelcase/agentgate/internal/broker"
	"github.com/mm-camelcase/agentgate/internal/core"
)

// Account binding (specs/M4-broker-execution.md, "Account binding"). The
// target account comes from the agent's arguments and decides the
// environment, and with it whether a human must approve. The role the broker
// assumes comes from config. These tests pin the rule that joins the two: no
// credentials unless the role lives in the account the invocation targets.
//
// In the shared M5 harness the read-only role lives in devAccount and the
// mutate role lives in prodAccount.

// TestAccountBindingMismatchDeniedBeforeAssumeRole is the bypass, closed. The
// first case is the one that mattered: baseline policy allows a mutating tool
// in a dev account with no approval, so an agent that named the dev account
// used to be handed the one configured mutate role, wherever it lived.
func TestAccountBindingMismatchDeniedBeforeAssumeRole(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		tool        string
		args        map[string]any
		wantMessage []string
	}{
		{
			name:        "mutating call names the dev account, mutate role is in prod",
			tool:        "ecs.restart_service",
			args:        restartArgs(devAccount),
			wantMessage: []string{"account binding", "target account " + devAccount, mutateRoleARN},
		},
		{
			name:        "read-only call names the prod account, read-only role is in dev",
			tool:        "ec2.describe_instances",
			args:        map[string]any{"account": prodAccount, "region": "eu-west-1"},
			wantMessage: []string{"account binding", "target account " + prodAccount, readonlyRoleARN},
		},
		{
			name:        "tool takes no account argument and no default_account is set",
			tool:        "sts.whoami",
			args:        map[string]any{},
			wantMessage: []string{"account binding", "names no target account", readonlyRoleARN},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			h := newM5Harness(t, m5Options{})

			result, err := h.clientSession.CallTool(ctx, &sdkmcp.CallToolParams{Name: tc.tool, Arguments: tc.args})
			if err != nil {
				t.Fatalf("CallTool() error = %v", err)
			}
			if !result.IsError || callText(result) != stoppedBeforeRun("broker_error") {
				t.Fatalf("CallTool() = IsError %v text %q, want broker_error only", result.IsError, callText(result))
			}
			if _, calls := h.sts.snapshot(); calls != 0 {
				t.Fatalf("AssumeRole calls = %d, want 0 (refused before STS)", calls)
			}
			if h.executor.count() != 0 {
				t.Fatalf("executor calls = %d, want 0", h.executor.count())
			}

			// Policy said allow with no approval: this is the path that used
			// to reach AWS. The refusal is the broker's, and it is audited.
			approvals, err := h.store.ListApprovals(ctx, "", 10)
			if err != nil {
				t.Fatalf("ListApprovals() error = %v", err)
			}
			if len(approvals) != 0 {
				t.Fatalf("approvals = %#v, want none", approvals)
			}
			events := eventsForTool(t, h.store, tc.tool, "DECISION")
			want := []string{"REQUEST_RECEIVED", "DECISION", "EXECUTION_FAILED"}
			if fmt.Sprint(eventTypes(events)) != fmt.Sprint(want) {
				t.Fatalf("event types = %v, want %v", eventTypes(events), want)
			}
			if events[1].Subject["effect"] != string(core.DecisionAllow) {
				t.Fatalf("DECISION subject = %#v, want effect allow", events[1].Subject)
			}
			assertBindingRefusalAudited(t, events[2], tc.wantMessage)
			assertNoCredentialIssued(t, h)
		})
	}
}

// TestAccountBindingApprovalDoesNotOverrideMismatch: a human approving the
// call does not make the role's account match the one the approver was shown.
func TestAccountBindingApprovalDoesNotOverrideMismatch(t *testing.T) {
	t.Parallel()

	h := newM5Harness(t, m5Options{})
	ch := h.callAsync("ecs.restart_service", restartArgs(unmappedAccount))
	approval := h.pendingApproval(t)
	if approval.Target.Account != unmappedAccount {
		t.Fatalf("approval target = %#v, want account %s", approval.Target, unmappedAccount)
	}
	if _, err := h.coord.Resolve(context.Background(), approval.ApprovalID, core.ApprovalStatusApproved, "ok", ""); err != nil {
		t.Fatalf("Resolve(approved) error = %v", err)
	}
	h.ticks <- time.Now()

	result := receiveToolResult(t, ch)
	if !result.IsError || callText(result) != stoppedBeforeRun("broker_error") {
		t.Fatalf("CallTool() = IsError %v text %q, want broker_error only", result.IsError, callText(result))
	}
	if _, calls := h.sts.snapshot(); calls != 0 {
		t.Fatalf("AssumeRole calls = %d, want 0 (refused before STS)", calls)
	}
	if h.executor.count() != 0 {
		t.Fatalf("executor calls = %d, want 0", h.executor.count())
	}
	events := eventsForTool(t, h.store, "ecs.restart_service", "APPROVAL_PENDING")
	want := []string{"REQUEST_RECEIVED", "DECISION", "APPROVAL_PENDING", "APPROVAL_RESOLVED", "EXECUTION_FAILED"}
	if fmt.Sprint(eventTypes(events)) != fmt.Sprint(want) {
		t.Fatalf("event types = %v, want %v", eventTypes(events), want)
	}
	assertBindingRefusalAudited(t, events[4], []string{"account binding", "target account " + unmappedAccount, mutateRoleARN})
	assertNoCredentialIssued(t, h)
}

// TestAccountBindingMatchingAccountWorksAsBefore: with the mutate role in the
// dev account, a mutating call that names the dev account runs exactly as it
// did before the binding existed. Policy is unchanged, so it needs no approval.
func TestAccountBindingMatchingAccountWorksAsBefore(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	devMutateRoleARN := "arn:aws:iam::" + devAccount + ":role/awsgw-mutate"
	h := newM5Harness(t, m5Options{mutateRoleARN: devMutateRoleARN})

	result, err := h.clientSession.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "ecs.restart_service",
		Arguments: restartArgs(devAccount),
	})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	if result.IsError {
		t.Fatalf("CallTool() IsError: %s", callText(result))
	}
	input, calls := h.sts.snapshot()
	if calls != 1 || input == nil {
		t.Fatalf("AssumeRole calls = %d, want 1", calls)
	}
	if aws.ToString(input.RoleArn) != devMutateRoleARN {
		t.Fatalf("RoleArn = %q, want %s", aws.ToString(input.RoleArn), devMutateRoleARN)
	}
	if h.executor.count() != 1 {
		t.Fatalf("executor calls = %d, want 1", h.executor.count())
	}
	approvals, err := h.store.ListApprovals(ctx, "", 10)
	if err != nil {
		t.Fatalf("ListApprovals() error = %v", err)
	}
	if len(approvals) != 0 {
		t.Fatalf("approvals = %#v, want none for mutating allow in dev", approvals)
	}
	events := eventsForTool(t, h.store, "ecs.restart_service", "DECISION")
	want := []string{"REQUEST_RECEIVED", "DECISION", "CREDENTIAL_ISSUED", "EXECUTION_STARTED", "EXECUTION_COMPLETED"}
	if fmt.Sprint(eventTypes(events)) != fmt.Sprint(want) {
		t.Fatalf("event types = %v, want %v", eventTypes(events), want)
	}
	if events[2].Subject["role_arn"] != devMutateRoleARN {
		t.Fatalf("CREDENTIAL_ISSUED subject = %#v, want the dev mutate role", events[2].Subject)
	}
	verify, err := h.store.Verify(ctx, 1)
	if err != nil || !verify.OK {
		t.Fatalf("Verify() = %#v err %v, want OK", verify, err)
	}
}

// TestAccountBindingSessionInAnotherAccountDiscarded covers the second half of
// the binding. The role ARN names the target account, but the identity STS
// reports for the new session does not. The credentials are never handed on.
func TestAccountBindingSessionInAnotherAccountDiscarded(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newM5Harness(t, m5Options{assumedAccount: gatewayAccount})

	result, err := h.clientSession.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "ec2.describe_instances",
		Arguments: map[string]any{"account": devAccount, "region": "eu-west-1"},
	})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	if !result.IsError || callText(result) != stoppedBeforeRun("broker_error") {
		t.Fatalf("CallTool() = IsError %v text %q, want broker_error only", result.IsError, callText(result))
	}
	if _, calls := h.sts.snapshot(); calls != 1 {
		t.Fatalf("AssumeRole calls = %d, want 1 (the role ARN itself was bound)", calls)
	}
	if h.executor.count() != 0 {
		t.Fatalf("executor calls = %d, want 0", h.executor.count())
	}
	events := eventsForTool(t, h.store, "ec2.describe_instances", "DECISION")
	want := []string{"REQUEST_RECEIVED", "DECISION", "EXECUTION_FAILED"}
	if fmt.Sprint(eventTypes(events)) != fmt.Sprint(want) {
		t.Fatalf("event types = %v, want %v", eventTypes(events), want)
	}
	assertBindingRefusalAudited(t, events[2], []string{"account binding", "not in target account " + devAccount, "credentials discarded"})
	assertNoCredentialIssued(t, h)
}

// TestAccountBindingBrokerContract calls the broker directly, as the M4 suite
// does, to pin the contract without the pipeline in between.
func TestAccountBindingBrokerContract(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		target    core.PolicyTarget
		wantBound bool
	}{
		{name: "target is the role's account", target: core.PolicyTarget{Account: devAccount, Region: "eu-west-1", Env: "dev"}, wantBound: true},
		{name: "target is another account", target: core.PolicyTarget{Account: prodAccount, Region: "eu-west-1", Env: "prod"}},
		{name: "target names no account", target: core.PolicyTarget{Region: "eu-west-1", Env: "unknown"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newM4Harness(t, m4Options{})
			_, err := h.broker.Credentials(context.Background(), core.Invocation{
				CorrelationID: "01TESTACCOUNTBINDINGAAAAAA",
				Tool:          h.mustTool(t, "ec2.describe_instances"),
				Target:        tc.target,
			}, core.Decision{Effect: core.DecisionAllow, ReasonClass: "ok"})

			_, calls := h.sts.snapshot()
			issued := 0
			for _, event := range allEvents(t, h.store) {
				if event.EventType == "CREDENTIAL_ISSUED" {
					issued++
				}
			}
			if tc.wantBound {
				if err != nil || calls != 1 || issued != 1 {
					t.Fatalf("Credentials() error = %v, AssumeRole calls = %d, CREDENTIAL_ISSUED = %d, want nil, 1, 1", err, calls, issued)
				}
				return
			}
			if !errors.Is(err, broker.ErrAccountBinding) {
				t.Fatalf("Credentials() error = %v, want ErrAccountBinding", err)
			}
			if calls != 0 || issued != 0 {
				t.Fatalf("AssumeRole calls = %d, CREDENTIAL_ISSUED = %d, want 0, 0", calls, issued)
			}
		})
	}
}

func assertBindingRefusalAudited(t *testing.T, failed core.AuditEvent, wantMessage []string) {
	t.Helper()
	if failed.EventType != "EXECUTION_FAILED" || failed.Subject["error_class"] != "broker_error" {
		t.Fatalf("event = %s subject %#v, want EXECUTION_FAILED with broker_error", failed.EventType, failed.Subject)
	}
	message, _ := failed.Payload["message"].(string)
	for _, want := range wantMessage {
		if !strings.Contains(message, want) {
			t.Fatalf("EXECUTION_FAILED message = %q, want it to contain %q", message, want)
		}
	}
}

// assertNoCredentialIssued checks that nothing after the refusal suggests a
// credential was issued or used, that no fake credential material reached the
// trail (security rule 1), and that the chain still verifies.
func assertNoCredentialIssued(t *testing.T, h *m5Harness) {
	t.Helper()
	events := allEvents(t, h.store)
	for _, event := range events {
		if event.EventType == "CREDENTIAL_ISSUED" || event.EventType == "EXECUTION_STARTED" {
			t.Fatalf("unexpected %s after an account binding refusal", event.EventType)
		}
	}
	trail, err := json.Marshal(events)
	if err != nil {
		t.Fatalf("marshal trail: %v", err)
	}
	for _, secret := range []string{fakeAccessKeyID, fakeSecretKey, fakeSession} {
		if strings.Contains(string(trail), secret) {
			t.Fatalf("audit trail contains credential material %q", secret)
		}
	}
	verify, err := h.store.Verify(context.Background(), 1)
	if err != nil || !verify.OK {
		t.Fatalf("Verify() = %#v err %v, want OK", verify, err)
	}
}
