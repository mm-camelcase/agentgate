package invoke

import (
	"encoding/json"
	"time"

	"github.com/mm-camelcase/agentgate/internal/core"
)

func (s *Service) policyInput(sessionID, platform string, tool core.ToolDef, argsDigest string, rawArgs json.RawMessage) core.PolicyInput {
	openedAt := s.clock.Now().UTC()
	s.mu.Lock()
	if t, ok := s.sessionOpened[sessionID]; ok {
		openedAt = t
	}
	priorDenials := s.sessionDenials[sessionID]
	s.mu.Unlock()

	return core.PolicyInput{
		Agent: core.PolicyAgent{
			ID:       s.identity.AgentID,
			Platform: platform,
		},
		User: core.PolicyUser{ID: s.identity.UserID},
		Session: core.PolicySession{
			ID:           sessionID,
			OpenedAt:     openedAt.Format(time.RFC3339Nano),
			PriorDenials: priorDenials,
		},
		Tool: core.PolicyTool{
			Name:        tool.Tool,
			Version:     tool.Version,
			RiskClass:   tool.RiskClass,
			Permissions: permissions(tool),
		},
		Target:     s.resolveTarget(rawArgs),
		ArgsDigest: argsDigest,
		Now:        s.clock.Now().UTC().Format(time.RFC3339Nano),
	}
}

func (s *Service) resolveTarget(rawArgs json.RawMessage) core.PolicyTarget {
	account := s.cfg.DefaultAccount
	region := s.cfg.DefaultRegion
	if len(rawArgs) > 0 {
		var args map[string]any
		if err := json.Unmarshal(rawArgs, &args); err == nil {
			if v, ok := args["account"].(string); ok && v != "" {
				account = v
			}
			if v, ok := args["region"].(string); ok && v != "" {
				region = v
			}
		}
	}
	return core.PolicyTarget{
		Account: account,
		Region:  region,
		Env:     s.cfg.EnvForAccount(account),
	}
}

func permissions(tool core.ToolDef) []string {
	if tool.Bindings.AWS == nil {
		return nil
	}
	return append([]string(nil), tool.Bindings.AWS.Permissions...)
}
