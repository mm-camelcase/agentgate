package invoke

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"

	gatewayapproval "github.com/mm-camelcase/agentgate/internal/approval"
	"github.com/mm-camelcase/agentgate/internal/audit"
	"github.com/mm-camelcase/agentgate/internal/config"
	"github.com/mm-camelcase/agentgate/internal/core"
	gatewayexec "github.com/mm-camelcase/agentgate/internal/exec"
)

type Service struct {
	cfg       config.Config
	catalog   core.Catalog
	policy    core.PolicyEngine
	broker    core.Broker
	executor  core.Executor
	approvals *gatewayapproval.Coordinator
	auditor   *audit.Auditor
	clock     core.Clock

	policyHash string
	identity   Identity

	*sessions
}

// Identity is the agent a request is made as, and the user it acts for. It
// comes from config (stdio, CLI) or from the authenticated token (HTTP). It is
// never read from the request itself.
type Identity struct {
	AgentID string
	UserID  string
}

// sessions is the state every identity view of one Service shares.
type sessions struct {
	mu             sync.Mutex
	entropy        io.Reader
	sessionOpened  map[string]time.Time
	sessionLimiter map[string]*rateCounter
	sessionDenials map[string]int
}

type Options struct {
	Config    config.Config
	Catalog   core.Catalog
	Policy    core.PolicyEngine
	Broker    core.Broker
	Executor  core.Executor
	Approvals *gatewayapproval.Coordinator
	Auditor   *audit.Auditor
	Clock     core.Clock
}

type InvokeRequest struct {
	SessionID  string
	Platform   string
	ToolName   string
	Args       json.RawMessage
	OnApproval func(context.Context, core.Approval) error
	// OutOfBand parks every approval out of band, whatever channel the policy
	// allows. Set it when the agent controls the client a prompt would go to.
	OutOfBand bool
}

type Result struct {
	Output       json.RawMessage
	Structured   any
	IsError      bool
	ErrorMessage string
}

type rateCounter struct {
	window time.Time
	count  int
}

func New(opts Options) (*Service, error) {
	if opts.Catalog == nil || opts.Policy == nil || opts.Auditor == nil {
		return nil, errors.New("new invoke service: catalog, policy, and auditor are required")
	}
	if opts.Clock == nil {
		opts.Clock = core.RealClock{}
	}
	policyHash := "unknown"
	if hasher, ok := opts.Policy.(interface{ BundleHash() string }); ok {
		policyHash = hasher.BundleHash()
	}
	return &Service{
		cfg:        opts.Config,
		catalog:    opts.Catalog,
		policy:     opts.Policy,
		broker:     opts.Broker,
		executor:   opts.Executor,
		approvals:  opts.Approvals,
		auditor:    opts.Auditor,
		clock:      opts.Clock,
		policyHash: policyHash,
		identity:   Identity{AgentID: opts.Config.AgentID, UserID: opts.Config.UserID},
		sessions: &sessions{
			entropy:        ulid.Monotonic(rand.Reader, 0),
			sessionOpened:  map[string]time.Time{},
			sessionLimiter: map[string]*rateCounter{},
			sessionDenials: map[string]int{},
		},
	}, nil
}

// ForIdentity returns a view of the same service that audits and evaluates
// policy as identity. There is no fallback to the config-wide agent: an
// incomplete identity is an error.
func (s *Service) ForIdentity(identity Identity) (*Service, error) {
	if identity.AgentID == "" || identity.UserID == "" {
		return nil, errors.New("invoke service: identity needs an agent ID and a user ID")
	}
	view := *s
	view.identity = identity
	return &view, nil
}

func (s *Service) NewSessionID() (string, error) {
	return s.newULID()
}

func (s *Service) OpenSession(ctx context.Context, sessionID, platform string) error {
	if sessionID == "" {
		return errors.New("open session: session_id is required")
	}
	openedAt := s.clock.Now().UTC()
	s.mu.Lock()
	s.sessionOpened[sessionID] = openedAt
	s.mu.Unlock()

	_, err := s.auditor.Record(ctx, core.AuditEvent{
		EventType: "SESSION_OPENED",
		SessionID: sessionID,
		ActorKind: core.ActorKindAgent,
		ActorID:   s.identity.AgentID,
		Subject: map[string]any{
			"session_id": sessionID,
		},
		Payload: map[string]any{
			"agent_id": s.identity.AgentID,
			"user_id":  s.identity.UserID,
			"platform": platform,
		},
	})
	return err
}

func (s *Service) CloseSession(ctx context.Context, sessionID, platform string) error {
	s.mu.Lock()
	delete(s.sessionOpened, sessionID)
	delete(s.sessionDenials, sessionID)
	for key := range s.sessionLimiter {
		if strings.HasPrefix(key, sessionID+":") {
			delete(s.sessionLimiter, key)
		}
	}
	s.mu.Unlock()

	_, err := s.auditor.Record(ctx, core.AuditEvent{
		EventType: "SESSION_CLOSED",
		SessionID: sessionID,
		ActorKind: core.ActorKindAgent,
		ActorID:   s.identity.AgentID,
		Subject: map[string]any{
			"session_id": sessionID,
		},
		Payload: map[string]any{
			"agent_id": s.identity.AgentID,
			"user_id":  s.identity.UserID,
			"platform": platform,
		},
	})
	return err
}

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

func (s *Service) Invoke(ctx context.Context, req InvokeRequest) (Result, error) {
	start := s.clock.Now().UTC()
	correlationID, err := s.newULID()
	if err != nil {
		return Result{}, err
	}
	rawArgs := req.Args
	if len(rawArgs) == 0 {
		rawArgs = json.RawMessage(`{}`)
	}

	tool, ok := s.highestTool(req.ToolName)
	if !ok {
		return s.unknownTool(ctx, req.SessionID, correlationID, req.ToolName, rawArgs)
	}
	argsDigest, err := audit.PayloadDigestRaw(rawArgs)
	if err != nil {
		return errorResult("invalid arguments"), nil
	}

	if err := s.recordRequestReceived(ctx, req.SessionID, correlationID, tool, rawArgs, argsDigest); err != nil {
		return Result{}, err
	}
	if err := s.catalog.ValidateArgs(tool, rawArgs); err != nil {
		if recordErr := s.recordSchemaRejected(ctx, req.SessionID, correlationID, tool, err); recordErr != nil {
			return Result{}, recordErr
		}
		return errorResult(err.Error()), nil
	}
	if !s.allowRate(req.SessionID, tool) {
		decision := core.Decision{
			Effect:           core.DecisionDeny,
			ReasonClass:      "not_permitted",
			PolicyBundleHash: s.policyHash,
			ErrorClass:       "rate_limited",
		}
		if err := s.recordDecision(ctx, req.SessionID, correlationID, tool, decision); err != nil {
			return Result{}, err
		}
		return errorResult(decision.ReasonClass), nil
	}

	decision, err := s.policy.Evaluate(ctx, s.policyInput(req.SessionID, req.Platform, tool, argsDigest, rawArgs))
	if err != nil {
		decision = core.Decision{
			Effect:           core.DecisionDeny,
			ReasonClass:      "guardrail",
			PolicyBundleHash: s.policyHash,
			ErrorClass:       "policy_error",
		}
	}
	if err := s.recordDecision(ctx, req.SessionID, correlationID, tool, decision); err != nil {
		return Result{}, err
	}

	inv := core.Invocation{
		CorrelationID: correlationID,
		SessionID:     req.SessionID,
		Tool:          tool,
		Args:          rawArgs,
		ArgsDigest:    argsDigest,
		Target:        s.resolveTarget(rawArgs),
	}

	switch decision.Effect {
	case core.DecisionAllow:
		return s.executeInvocation(ctx, start, inv, decision)
	case core.DecisionRequireApproval:
		if s.approvals == nil {
			return errorResult(decision.ReasonClass), nil
		}
		if req.OutOfBand {
			decision.Obligations.ApprovalChannel = string(core.ApprovalChannelOutOfBand)
		}
		parked, err := s.approvals.Park(ctx, inv, decision)
		if err != nil {
			return errorResult("approval_error"), nil
		}
		if req.OnApproval != nil {
			if err := req.OnApproval(ctx, parked); err != nil && !IsApprovalFallback(err) {
				return errorResult("approval_error"), nil
			}
		}
		resolved, err := s.approvals.Await(ctx, parked.ApprovalID)
		if err != nil {
			return errorResult("approval_error"), nil
		}
		switch resolved.Status {
		case core.ApprovalStatusApproved:
			frozenInv, err := InvocationFromApproval(resolved, tool)
			if err != nil {
				if recordErr := s.recordExecutionFailed(ctx, req.SessionID, correlationID, tool, "frozen_args_mismatch", err); recordErr != nil {
					return Result{}, recordErr
				}
				return errorResult("frozen_args_mismatch"), nil
			}
			return s.executeInvocation(ctx, start, frozenInv, decision)
		case core.ApprovalStatusExpired:
			return errorResult("approval_expired"), nil
		default:
			return errorResult("approval_denied"), nil
		}
	default:
		return errorResult(decision.ReasonClass), nil
	}
}

func (s *Service) executeInvocation(ctx context.Context, start time.Time, inv core.Invocation, decision core.Decision) (Result, error) {
	if s.broker == nil || s.executor == nil {
		err := errors.New("broker and executor are required")
		if recordErr := s.recordExecutionFailed(ctx, inv.SessionID, inv.CorrelationID, inv.Tool, "broker_error", err); recordErr != nil {
			return Result{}, recordErr
		}
		return errorResult("broker_error"), nil
	}
	creds, err := s.broker.Credentials(ctx, inv, decision)
	if err != nil {
		if recordErr := s.recordExecutionFailed(ctx, inv.SessionID, inv.CorrelationID, inv.Tool, "broker_error", err); recordErr != nil {
			return Result{}, recordErr
		}
		return errorResult("broker_error"), nil
	}

	if err := s.recordExecutionStarted(ctx, inv.SessionID, inv.CorrelationID, inv.Tool); err != nil {
		return Result{}, err
	}
	result, err := s.executor.Execute(ctx, inv, creds)
	if err != nil {
		errorClass := classifyExecError(err)
		if recordErr := s.recordExecutionFailed(ctx, inv.SessionID, inv.CorrelationID, inv.Tool, errorClass, err); recordErr != nil {
			return Result{}, recordErr
		}
		return errorResult(errorClass), nil
	}

	duration := s.clock.Now().UTC().Sub(start)
	outputDigest, digestErr := audit.PayloadDigestRaw(result.Output)
	if digestErr != nil {
		outputDigest = ""
	}
	if err := s.recordExecutionCompleted(ctx, inv.SessionID, inv.CorrelationID, inv.Tool, duration, result.OutputBytes, outputDigest); err != nil {
		return Result{}, err
	}

	var structured any
	if err := json.Unmarshal(result.Output, &structured); err != nil {
		structured = nil
	}
	return Result{Output: result.Output, Structured: structured}, nil
}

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

func (s *Service) unknownTool(ctx context.Context, sessionID, correlationID, name string, rawArgs json.RawMessage) (Result, error) {
	argsDigest, err := audit.PayloadDigestRaw(rawArgs)
	if err != nil {
		argsDigest = ""
	}
	tool := core.ToolDef{Tool: name}
	if err := s.recordRequestReceived(ctx, sessionID, correlationID, tool, rawArgs, argsDigest); err != nil {
		return Result{}, err
	}
	decision := core.Decision{
		Effect:           core.DecisionDeny,
		ReasonClass:      "not_permitted",
		PolicyBundleHash: s.policyHash,
		ErrorClass:       "unknown_tool",
	}
	if err := s.recordDecision(ctx, sessionID, correlationID, tool, decision); err != nil {
		return Result{}, err
	}
	return errorResult(decision.ReasonClass), nil
}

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

func (s *Service) allowRate(sessionID string, tool core.ToolDef) bool {
	limit := tool.Constraints.RatePerSessionPerMin
	if limit <= 0 {
		limit = 60
	}
	now := s.clock.Now().UTC().Truncate(time.Minute)
	key := sessionID + ":" + tool.Tool

	s.mu.Lock()
	defer s.mu.Unlock()

	counter := s.sessionLimiter[key]
	if counter == nil || !counter.window.Equal(now) {
		counter = &rateCounter{window: now}
		s.sessionLimiter[key] = counter
	}
	if counter.count >= limit {
		return false
	}
	counter.count++
	return true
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

func (s *Service) newULID() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	id, err := ulid.New(ulid.Timestamp(s.clock.Now()), s.entropy)
	if err != nil {
		return "", fmt.Errorf("generate ulid: %w", err)
	}
	return id.String(), nil
}

func errorResult(message string) Result {
	return Result{IsError: true, ErrorMessage: message}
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

func classifyExecError(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, gatewayexec.ErrNoExecutor):
		return "no_executor"
	default:
		return "aws_error"
	}
}

func permissions(tool core.ToolDef) []string {
	if tool.Bindings.AWS == nil {
		return nil
	}
	return append([]string(nil), tool.Bindings.AWS.Permissions...)
}
