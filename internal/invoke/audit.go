package invoke

import (
	"context"
	"encoding/json"
	"time"

	"github.com/mm-camelcase/agentgate/internal/core"
)

func (s *Service) recordRequestReceived(ctx context.Context, sessionID, correlationID string, tool core.ToolDef, rawArgs json.RawMessage, argsDigest string) error {
	payload := map[string]any{"args_digest": argsDigest}
	if tool.RiskClass == core.RiskClassReadOnly {
		var args any
		if err := json.Unmarshal(rawArgs, &args); err == nil {
			payload["args"] = args
		}
	}
	_, err := s.auditor.Record(ctx, core.AuditEvent{
		EventType:     "REQUEST_RECEIVED",
		CorrelationID: correlationID,
		SessionID:     sessionID,
		ActorKind:     core.ActorKindAgent,
		ActorID:       s.identity.AgentID,
		Subject:       toolSubject(tool),
		Payload:       payload,
	})
	return err
}

func (s *Service) recordSchemaRejected(ctx context.Context, sessionID, correlationID string, tool core.ToolDef, validationErr error) error {
	_, err := s.auditor.Record(ctx, core.AuditEvent{
		EventType:     "REQUEST_REJECTED_SCHEMA",
		CorrelationID: correlationID,
		SessionID:     sessionID,
		ActorKind:     core.ActorKindSystem,
		ActorID:       "awsgw",
		Subject:       toolSubject(tool),
		Payload: map[string]any{
			"message": validationErr.Error(),
		},
	})
	return err
}

func (s *Service) recordDecision(ctx context.Context, sessionID, correlationID string, tool core.ToolDef, decision core.Decision) error {
	_, err := s.auditor.Record(ctx, core.AuditEvent{
		EventType:     "DECISION",
		CorrelationID: correlationID,
		SessionID:     sessionID,
		ActorKind:     core.ActorKindSystem,
		ActorID:       "awsgw",
		Subject: map[string]any{
			"tool":               tool.Tool,
			"tool_version":       tool.Version,
			"effect":             string(decision.Effect),
			"policy_bundle_hash": decision.PolicyBundleHash,
		},
		Payload: mustJSONMap(decision),
	})
	if err == nil && decision.Effect != core.DecisionAllow {
		s.mu.Lock()
		s.sessionDenials[sessionID]++
		s.mu.Unlock()
	}
	return err
}

func (s *Service) recordExecutionStarted(ctx context.Context, sessionID, correlationID string, tool core.ToolDef) error {
	_, err := s.auditor.Record(ctx, core.AuditEvent{
		EventType:     "EXECUTION_STARTED",
		CorrelationID: correlationID,
		SessionID:     sessionID,
		ActorKind:     core.ActorKindSystem,
		ActorID:       "awsgw",
		Subject:       toolSubject(tool),
		Payload:       map[string]any{},
	})
	return err
}

func (s *Service) recordExecutionFailed(ctx context.Context, sessionID, correlationID string, tool core.ToolDef, errorClass string, execErr error) error {
	message := execErr.Error()
	if len(message) > 500 {
		message = message[:500]
	}
	subject := toolSubject(tool)
	subject["error_class"] = errorClass
	_, err := s.auditor.Record(ctx, core.AuditEvent{
		EventType:     "EXECUTION_FAILED",
		CorrelationID: correlationID,
		SessionID:     sessionID,
		ActorKind:     core.ActorKindSystem,
		ActorID:       "awsgw",
		Subject:       subject,
		Payload: map[string]any{
			"error_class": errorClass,
			"message":     message,
		},
	})
	return err
}

func (s *Service) recordExecutionCompleted(ctx context.Context, sessionID, correlationID string, tool core.ToolDef, duration time.Duration, outputBytes int, outputDigest string) error {
	payload := map[string]any{
		"duration_ms":   duration.Milliseconds(),
		"output_bytes":  outputBytes,
		"output_digest": outputDigest,
	}
	subject := toolSubject(tool)
	subject["duration_ms"] = duration.Milliseconds()
	subject["output_bytes"] = outputBytes
	_, err := s.auditor.Record(ctx, core.AuditEvent{
		EventType:     "EXECUTION_COMPLETED",
		CorrelationID: correlationID,
		SessionID:     sessionID,
		ActorKind:     core.ActorKindSystem,
		ActorID:       "awsgw",
		Subject:       subject,
		Payload:       payload,
	})
	return err
}

func toolSubject(tool core.ToolDef) map[string]any {
	return map[string]any{
		"tool":         tool.Tool,
		"tool_version": tool.Version,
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
