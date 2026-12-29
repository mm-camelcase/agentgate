package invoke

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/mm-camelcase/agentgate/internal/audit"
	"github.com/mm-camelcase/agentgate/internal/core"
)

func InvocationFromApproval(approval core.Approval, tool core.ToolDef) (core.Invocation, error) {
	if approval.Tool != tool.Tool || approval.ToolVersion != tool.Version {
		return core.Invocation{}, fmt.Errorf("approval tool %s v%d does not match handler tool %s v%d", approval.Tool, approval.ToolVersion, tool.Tool, tool.Version)
	}
	canonicalArgs, err := audit.CanonicalJSONRaw(approval.ArgsCanonical)
	if err != nil {
		return core.Invocation{}, fmt.Errorf("canonical frozen args: %w", err)
	}
	argsDigest, err := audit.PayloadDigestRaw(canonicalArgs)
	if err != nil {
		return core.Invocation{}, fmt.Errorf("digest frozen args: %w", err)
	}
	if argsDigest != approval.ArgsDigest {
		return core.Invocation{}, fmt.Errorf("frozen args digest mismatch")
	}
	return core.Invocation{
		CorrelationID: approval.ApprovalID,
		SessionID:     approval.SessionID,
		Tool:          tool,
		Args:          json.RawMessage(canonicalArgs),
		ArgsDigest:    argsDigest,
		Target:        approval.Target,
	}, nil
}

func IsApprovalFallback(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	return strings.Contains(message, "does not support elicitation") ||
		strings.Contains(message, `does not support "form" elicitation`)
}
