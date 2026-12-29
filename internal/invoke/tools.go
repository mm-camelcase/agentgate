package invoke

import (
	"context"

	"github.com/mm-camelcase/agentgate/internal/core"
)

func (s *Service) ListTools(ctx context.Context, sessionID, platform string) ([]core.ToolDef, error) {
	out := []core.ToolDef{}
	for _, tool := range HighestTools(s.catalog.Tools()) {
		decision, err := s.policy.Evaluate(ctx, s.policyInput(sessionID, platform, tool, "", nil))
		if err == nil && (decision.Effect == core.DecisionAllow || decision.Effect == core.DecisionRequireApproval) {
			out = append(out, tool)
		}
	}
	return out, nil
}

func (s *Service) Tool(name string) (core.ToolDef, bool) {
	return s.highestTool(name)
}

func (s *Service) highestTool(name string) (core.ToolDef, bool) {
	var best core.ToolDef
	found := false
	for _, tool := range s.catalog.Tools() {
		if tool.Tool != name {
			continue
		}
		if !found || tool.Version > best.Version {
			best = tool
			found = true
		}
	}
	return best, found
}

func HighestTools(tools []core.ToolDef) []core.ToolDef {
	byName := map[string]core.ToolDef{}
	for _, tool := range tools {
		current, ok := byName[tool.Tool]
		if !ok || tool.Version > current.Version {
			byName[tool.Tool] = tool
		}
	}

	out := make([]core.ToolDef, 0, len(byName))
	for _, tool := range byName {
		out = append(out, tool)
	}
	return out
}
