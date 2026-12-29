package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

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

	if result.Action != "accept" {
		_, err := g.approvals.Resolve(ctx, approval.ApprovalID, core.ApprovalStatusDenied, result.Action, presentedDigest)
		if errors.Is(err, core.ErrApprovalConflict) {
			return nil
		}
		return err
	}

	action, _ := result.Content["action"].(string)
	reason, _ := result.Content["reason"].(string)
	switch action {
	case "approve":
		_, err := g.approvals.Resolve(ctx, approval.ApprovalID, core.ApprovalStatusApproved, reason, presentedDigest)
		if errors.Is(err, core.ErrApprovalConflict) {
			return nil
		}
		return err
	case "deny":
		if strings.TrimSpace(reason) == "" {
			reason = "denied in-band"
		}
		_, err := g.approvals.Resolve(ctx, approval.ApprovalID, core.ApprovalStatusDenied, reason, presentedDigest)
		if errors.Is(err, core.ErrApprovalConflict) {
			return nil
		}
		return err
	default:
		return fmt.Errorf("unsupported approval action %q", action)
	}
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
	canonical, err := audit.CanonicalJSON(presentation)
	if err != nil {
		return nil, "", "", fmt.Errorf("render approval presentation: %w", err)
	}
	return presentation, presentedDigest, "Approval requested:\n" + string(canonical), nil
}

func approvalResponseSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"action": map[string]any{
				"type": "string",
				"enum": []string{"approve", "deny"},
			},
			"reason": map[string]any{
				"type":      "string",
				"maxLength": 1000,
			},
		},
		"required": []string{"action"},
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
