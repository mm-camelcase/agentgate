package mcp

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mm-camelcase/agentgate/internal/audit"
	"github.com/mm-camelcase/agentgate/internal/core"
)

func promptApproval(args string) core.Approval {
	return core.Approval{
		ApprovalID:    "01MB980DGVP2TGZGG9CPTQWXB6",
		Tool:          "s3.put_lifecycle_rule",
		ToolVersion:   1,
		ArgsCanonical: json.RawMessage(args),
		Target:        core.PolicyTarget{Account: "123456789012", Region: "eu-west-1", Env: "prod"},
		ExpiresAt:     time.Date(2027, 1, 1, 18, 40, 47, 560857832, time.UTC),
	}
}

func TestApprovalMessageFitsThreeLines(t *testing.T) {
	t.Parallel()

	approval := promptApproval(`{"rule_id":"expire-tmp","prefix":"tmp/","expiration_days":7,` +
		`"bucket":"demo-bucket","account":"123456789012","region":"eu-west-1"}`)
	_, _, message, err := approvalPresentation(approval)
	if err != nil {
		t.Fatalf("approvalPresentation() error = %v", err)
	}
	want := strings.Join([]string{
		"Approve s3.put_lifecycle_rule v1 on prod / 123456789012 / eu-west-1?",
		`args: bucket="demo-bucket" expiration_days=7 prefix="tmp/" rule_id="expire-tmp"`,
		"expires_at: 2027-01-01T18:40:47.560857832Z",
	}, "\n")
	if message != want {
		t.Fatalf("message =\n%s\nwant\n%s", message, want)
	}
}

// An account or region argument is left out of the args line only when it
// says what the target line already says.
func TestApprovalMessageShowsAnArgumentThatDiffersFromTheTarget(t *testing.T) {
	t.Parallel()

	_, _, message, err := approvalPresentation(promptApproval(`{"account":"999999999999","region":"eu-west-1"}`))
	if err != nil {
		t.Fatalf("approvalPresentation() error = %v", err)
	}
	if got, want := strings.Split(message, "\n")[1], `args: account="999999999999"`; got != want {
		t.Fatalf("args line = %q, want %q", got, want)
	}
}

// An argument is chosen by the agent. Whatever it holds, it must stay on the
// args line, in printable ASCII, so it cannot pass itself off as another line
// of the prompt or hide what it says.
func TestApprovalMessageKeepsArgumentsOnTheArgsLine(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args string
		want string
	}{
		{
			name: "newline in a value",
			args: `{"bucket":"b\ntarget: dev / 000000000000 / eu-west-1"}`,
			want: `args: bucket="b\ntarget: dev / 000000000000 / eu-west-1"`,
		},
		{
			name: "right-to-left override in a value",
			args: "{\"prefix\":\"tmp/\u202egol\"}",
			want: `args: prefix="tmp/\u202egol"`,
		},
		{
			name: "look-alike letter in a value",
			args: "{\"bucket\":\"pr\u043ed\"}",
			want: `args: bucket="pr\u043ed"`,
		},
		{
			name: "character outside the basic plane",
			args: "{\"prefix\":\"\U0001F600\"}",
			want: `args: prefix="\ud83d\ude00"`,
		},
		{
			name: "newline in a key",
			args: `{"a\nexpires_at: never":1}`,
			want: `args: "a\nexpires_at: never"=1`,
		},
		{
			name: "nested value stays on the args line",
			args: `{"parameters":{"b":[1,2],"a":"x"}}`,
			want: `args: parameters={"a":"x","b":[1,2]}`,
		},
		{
			name: "large number is shown exactly",
			args: `{"count":12345678901234567890}`,
			want: "args: count=12345678901234567890",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, _, message, err := approvalPresentation(promptApproval(tc.args))
			if err != nil {
				t.Fatalf("approvalPresentation() error = %v", err)
			}
			lines := strings.Split(message, "\n")
			if len(lines) != 3 {
				t.Fatalf("message has %d lines, want 3:\n%s", len(lines), message)
			}
			if lines[1] != tc.want {
				t.Fatalf("args line = %q, want %q", lines[1], tc.want)
			}
			for _, r := range message {
				if r != '\n' && (r < 0x20 || r > 0x7e) {
					t.Fatalf("message holds %U, want printable ASCII only:\n%s", r, message)
				}
			}
		})
	}
}

func TestApprovalMessageWithNoArguments(t *testing.T) {
	t.Parallel()

	_, _, message, err := approvalPresentation(promptApproval(`{}`))
	if err != nil {
		t.Fatalf("approvalPresentation() error = %v", err)
	}
	if !strings.Contains(message, "\nargs: none\n") {
		t.Fatalf("message = %q, want an explicit empty args line", message)
	}
}

// The digest is of the content shown, not of its layout. It must match a
// digest worked out from the frozen row alone, and change when the row does.
func TestApprovalPresentedDigestComesFromTheFrozenRow(t *testing.T) {
	t.Parallel()

	approval := promptApproval(`{"bucket":"demo-bucket","expiration_days":7}`)
	_, digest, _, err := approvalPresentation(approval)
	if err != nil {
		t.Fatalf("approvalPresentation() error = %v", err)
	}
	want, err := audit.PayloadDigest(map[string]any{
		"tool":            "s3.put_lifecycle_rule",
		"tool_version":    1,
		"target":          map[string]any{"account": "123456789012", "region": "eu-west-1", "env": "prod"},
		"args":            map[string]any{"bucket": "demo-bucket", "expiration_days": 7},
		"expires_at":      "2027-01-01T18:40:47.560857832Z",
		"response_schema": approvalResponseSchema(),
	})
	if err != nil {
		t.Fatalf("PayloadDigest() error = %v", err)
	}
	if digest != want {
		t.Fatalf("presented digest = %s, want %s", digest, want)
	}

	_, changed, _, err := approvalPresentation(promptApproval(`{"bucket":"demo-bucket","expiration_days":8}`))
	if err != nil {
		t.Fatalf("approvalPresentation() error = %v", err)
	}
	if changed == digest {
		t.Fatalf("presented digest did not change with the arguments")
	}
}

// Accept approves and everything else refuses. An answer in the shape of the
// old form, which had an action field, approves only when that field says so.
func TestElicitOutcome(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		result     *sdk.ElicitResult
		wantStatus core.ApprovalStatus
		wantReason string
	}{
		{"accept with no reason", &sdk.ElicitResult{Action: "accept"}, core.ApprovalStatusApproved, ""},
		{"accept with a reason", &sdk.ElicitResult{Action: "accept", Content: map[string]any{"reason": "looks safe"}}, core.ApprovalStatusApproved, "looks safe"},
		{"decline", &sdk.ElicitResult{Action: "decline"}, core.ApprovalStatusDenied, "decline"},
		{"cancel", &sdk.ElicitResult{Action: "cancel"}, core.ApprovalStatusDenied, "cancel"},
		{"unknown action from the client", &sdk.ElicitResult{Action: "maybe"}, core.ApprovalStatusDenied, "maybe"},
		{"no answer", nil, core.ApprovalStatusDenied, "no answer"},
		{"old form, approve", &sdk.ElicitResult{Action: "accept", Content: map[string]any{"action": "approve", "reason": "ok"}}, core.ApprovalStatusApproved, "ok"},
		{"old form, deny with a reason", &sdk.ElicitResult{Action: "accept", Content: map[string]any{"action": "deny", "reason": "not today"}}, core.ApprovalStatusDenied, "not today"},
		{"old form, deny with no reason", &sdk.ElicitResult{Action: "accept", Content: map[string]any{"action": "deny"}}, core.ApprovalStatusDenied, "denied in-band"},
		{"old form, action is not a string", &sdk.ElicitResult{Action: "accept", Content: map[string]any{"action": 1}}, core.ApprovalStatusDenied, "denied in-band"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			status, reason := elicitOutcome(tc.result)
			if status != tc.wantStatus || reason != tc.wantReason {
				t.Fatalf("elicitOutcome() = %s, %q; want %s, %q", status, reason, tc.wantStatus, tc.wantReason)
			}
		})
	}
}

func TestApprovalFormAsksOnlyForAReason(t *testing.T) {
	t.Parallel()

	schema := approvalResponseSchema()
	properties, _ := schema["properties"].(map[string]any)
	if _, ok := properties["reason"]; !ok || len(properties) != 1 {
		t.Fatalf("form fields = %v, want reason only", properties)
	}
	if _, required := schema["required"]; required {
		t.Fatalf("form requires %v, want nothing required", schema["required"])
	}
}
