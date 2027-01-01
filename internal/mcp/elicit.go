package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mm-camelcase/agentgate/internal/audit"
	"github.com/mm-camelcase/agentgate/internal/core"
)

func (g *Server) tryElicitApproval(ctx context.Context, session *sdk.ServerSession, approval core.Approval) error {
	presentation, presentedDigest, message, err := approvalPresentation(approval)
	if err != nil {
		return err
	}
	_ = presentation // kept explicit: message is the rendered presentation.
	result, err := session.Elicit(ctx, &sdk.ElicitParams{
		Mode:            "form",
		Message:         message,
		RequestedSchema: approvalResponseSchema(),
	})
	if err != nil {
		return err
	}

	status, reason := elicitOutcome(result)
	_, err = g.approvals.Resolve(ctx, approval.ApprovalID, status, reason, presentedDigest)
	if errors.Is(err, core.ErrApprovalConflict) {
		return nil
	}
	return err
}

// elicitOutcome reads the approver's answer. Accept approves and anything
// else refuses, with the optional reason from the form.
//
// The form once carried an `action` field as well. An answer that still sends
// one is honoured only when it says "approve": a client or hook written for
// the old form must not turn its "deny" into an approval by pressing Accept.
func elicitOutcome(result *sdk.ElicitResult) (core.ApprovalStatus, string) {
	if result == nil {
		return core.ApprovalStatusDenied, "no answer"
	}
	if result.Action != "accept" {
		return core.ApprovalStatusDenied, result.Action
	}
	reason, _ := result.Content["reason"].(string)
	if action, present := result.Content["action"]; present && action != "approve" {
		if strings.TrimSpace(reason) == "" {
			reason = "denied in-band"
		}
		return core.ApprovalStatusDenied, reason
	}
	return core.ApprovalStatusApproved, reason
}

func approvalPresentation(approval core.Approval) (map[string]any, string, string, error) {
	var args any
	if err := json.Unmarshal(approval.ArgsCanonical, &args); err != nil {
		return nil, "", "", fmt.Errorf("decode frozen args for approval presentation: %w", err)
	}
	schema := approvalResponseSchema()
	presentation := map[string]any{
		"tool":            approval.Tool,
		"tool_version":    approval.ToolVersion,
		"target":          mustJSONMap(approval.Target),
		"args":            args,
		"expires_at":      approval.ExpiresAt.UTC().Format(time.RFC3339Nano),
		"response_schema": schema,
	}
	presentedDigest, err := audit.PayloadDigest(presentation)
	if err != nil {
		return nil, "", "", fmt.Errorf("digest approval presentation: %w", err)
	}
	message, err := approvalMessage(approval)
	if err != nil {
		return nil, "", "", fmt.Errorf("render approval presentation: %w", err)
	}
	return presentation, presentedDigest, message, nil
}

// approvalMessage renders the presentation in three lines: the tool and its
// target, then the arguments, then the expiry. Clients show only the first
// few lines of a prompt, so the whole change has to sit in them. It shows
// every value the digest covers and nothing else, all of it from the frozen
// approval row. An account or region argument that repeats the target is
// shown once, in the target.
//
// Argument values are printed as JSON escaped to ASCII. A value can therefore
// not start a line of its own, and cannot hide or reorder text with control
// characters or look-alike letters.
func approvalMessage(approval core.Approval) (string, error) {
	canonical, err := audit.CanonicalJSONRaw(approval.ArgsCanonical)
	if err != nil {
		return "", fmt.Errorf("canonical frozen args: %w", err)
	}
	var args map[string]json.RawMessage
	if err := json.Unmarshal(canonical, &args); err != nil {
		return "", fmt.Errorf("decode frozen args: %w", err)
	}
	inTarget := map[string]string{"account": approval.Target.Account, "region": approval.Target.Region}
	pairs := make([]string, 0, len(args))
	for key, value := range args {
		if shown, ok := inTarget[key]; ok && sameJSONString(value, shown) {
			continue
		}
		pairs = append(pairs, plainOrQuoted(key)+"="+asciiJSON(value))
	}
	sort.Strings(pairs)
	if len(pairs) == 0 {
		pairs = append(pairs, "none")
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Approve %s v%d on %s / %s / %s?\n", plainOrQuoted(approval.Tool), approval.ToolVersion,
		plainOrQuoted(approval.Target.Env), plainOrQuoted(approval.Target.Account), plainOrQuoted(approval.Target.Region))
	fmt.Fprintf(&b, "args: %s\n", strings.Join(pairs, " "))
	fmt.Fprintf(&b, "expires_at: %s", approval.ExpiresAt.UTC().Format(time.RFC3339Nano))
	return b.String(), nil
}

// sameJSONString reports whether raw is the JSON string for want.
func sameJSONString(raw json.RawMessage, want string) bool {
	var got string
	if err := json.Unmarshal(raw, &got); err != nil {
		return false
	}
	return got == want
}

// plainOrQuoted returns a label as it is when it is made of letters, digits
// and ".", "_", "-" or ":" only, and as an ASCII JSON string otherwise.
func plainOrQuoted(label string) string {
	plain := label != ""
	for _, r := range label {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '_', r == '-', r == ':':
		default:
			plain = false
		}
	}
	if plain {
		return label
	}
	quoted, err := json.Marshal(label)
	if err != nil {
		return `""`
	}
	return asciiJSON(quoted)
}

// asciiJSON rewrites compact JSON so that it holds printable ASCII only.
// Every other character becomes a \u escape, which JSON reads back as the
// same character.
func asciiJSON(raw []byte) string {
	var b strings.Builder
	for _, r := range string(raw) {
		switch {
		case r >= 0x20 && r < 0x7f:
			b.WriteRune(r)
		case r > 0xffff:
			high, low := utf16.EncodeRune(r)
			fmt.Fprintf(&b, `\u%04x\u%04x`, high, low)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
}

// approvalResponseSchema is the form under the prompt: an optional reason.
// The client's own Accept and Decline are the decision.
func approvalResponseSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"reason": map[string]any{
				"type":      "string",
				"maxLength": 1000,
			},
		},
	}
}

func mustJSONMap(v any) map[string]any {
	raw, err := json.Marshal(v)
	if err != nil {
		return map[string]any{"marshal_error": err.Error()}
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return map[string]any{"unmarshal_error": err.Error()}
	}
	return out
}
