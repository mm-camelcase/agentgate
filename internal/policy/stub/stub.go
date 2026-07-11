package stub

import (
	"context"

	"github.com/mm-camelcase/agentgate/internal/core"
)

const PolicyBundleHash = "stub"

type Engine struct {
	allow map[string]struct{}
}

func New(allowlist []string) *Engine {
	allow := make(map[string]struct{}, len(allowlist))
	for _, tool := range allowlist {
		allow[tool] = struct{}{}
	}
	return &Engine{allow: allow}
}

func (e *Engine) Evaluate(_ context.Context, in core.PolicyInput) (core.Decision, error) {
	if _, ok := e.allow[in.Tool.Name]; ok {
		return core.Decision{
			Effect:           core.DecisionAllow,
			ReasonClass:      "ok",
			PolicyBundleHash: PolicyBundleHash,
		}, nil
	}
	return core.Decision{
		Effect:           core.DecisionDeny,
		ReasonClass:      "not_permitted",
		PolicyBundleHash: PolicyBundleHash,
	}, nil
}
