package invoke

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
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
	// NotExecuted is set on an error returned before the tool ran.
	NotExecuted bool
}

// NotExecutedNote is the second line of an error returned before the tool
// ran. It is fixed text: the class on the first line is still all the
// agent learns about the reason.
const NotExecutedNote = "not_executed: the gateway stopped this request before the tool ran"

// ErrorText is the error as the agent sees it: the class, and for a request
// that stopped before the tool ran the note that says so. Without it an agent
// cannot tell a call that did not start from one that may have taken effect.
func (r Result) ErrorText() string {
	if r.NotExecuted {
		return r.ErrorMessage + "\n" + NotExecutedNote
	}
	return r.ErrorMessage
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
		return notExecuted("invalid arguments"), nil
	}

	if err := s.recordRequestReceived(ctx, req.SessionID, correlationID, tool, rawArgs, argsDigest); err != nil {
		return Result{}, err
	}
	if err := s.catalog.ValidateArgs(tool, rawArgs); err != nil {
		if recordErr := s.recordSchemaRejected(ctx, req.SessionID, correlationID, tool, err); recordErr != nil {
			return Result{}, recordErr
		}
		return notExecuted(err.Error()), nil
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
		return notExecuted(decision.ReasonClass), nil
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
			return notExecuted(decision.ReasonClass), nil
		}
		if req.OutOfBand {
			decision.Obligations.ApprovalChannel = string(core.ApprovalChannelOutOfBand)
		}
		parked, err := s.approvals.Park(ctx, inv, decision)
		if err != nil {
			return notExecuted("approval_error"), nil
		}
		resolved, err := s.awaitApproval(ctx, req, parked)
		if err != nil {
			return notExecuted("approval_error"), nil
		}
		switch resolved.Status {
		case core.ApprovalStatusApproved:
			frozenInv, err := InvocationFromApproval(resolved, tool)
			if err != nil {
				if recordErr := s.recordExecutionFailed(ctx, req.SessionID, correlationID, tool, "frozen_args_mismatch", err); recordErr != nil {
					return Result{}, recordErr
				}
				return notExecuted("frozen_args_mismatch"), nil
			}
			return s.executeInvocation(ctx, start, frozenInv, decision)
		case core.ApprovalStatusExpired:
			return notExecuted("approval_expired"), nil
		default:
			return notExecuted("approval_denied"), nil
		}
	default:
		return notExecuted(decision.ReasonClass), nil
	}
}

// awaitApproval waits until the approval is settled. The in-band prompt, when
// there is one, runs beside the wait and not before it: an unanswered prompt
// then ends at the approval's deadline, and a decision made from the CLI ends
// the call while the prompt is still open. The prompt is withdrawn either way.
func (s *Service) awaitApproval(ctx context.Context, req InvokeRequest, parked core.Approval) (core.Approval, error) {
	if req.OnApproval == nil || parked.Channel != core.ApprovalChannelInBand {
		return s.approvals.Await(ctx, parked.ApprovalID)
	}

	promptCtx, withdrawPrompt := context.WithCancel(ctx)
	defer withdrawPrompt()
	waitCtx, stopWait := context.WithCancel(ctx)
	defer stopWait()

	prompted := make(chan error, 1)
	go func() {
		err := req.OnApproval(promptCtx, parked)
		prompted <- err
		// A client that cannot show the prompt leaves the wait undisturbed.
		// Otherwise the prompt has an answer, or failed: stop the wait to act
		// on it now and not at the next poll.
		if !IsApprovalFallback(err) {
			stopWait()
		}
	}()

	resolved, waitErr := s.approvals.Await(waitCtx, parked.ApprovalID)
	withdrawPrompt()
	promptErr := <-prompted
	if waitErr == nil {
		return resolved, nil
	}
	if ctx.Err() != nil {
		return core.Approval{}, waitErr
	}
	if promptErr != nil {
		if IsApprovalFallback(promptErr) {
			return core.Approval{}, waitErr
		}
		return core.Approval{}, promptErr
	}
	// The prompt was answered and its answer is in the store.
	return s.approvals.Await(ctx, parked.ApprovalID)
}

func (s *Service) executeInvocation(ctx context.Context, start time.Time, inv core.Invocation, decision core.Decision) (Result, error) {
	if s.broker == nil || s.executor == nil {
		err := errors.New("broker and executor are required")
		if recordErr := s.recordExecutionFailed(ctx, inv.SessionID, inv.CorrelationID, inv.Tool, "broker_error", err); recordErr != nil {
			return Result{}, recordErr
		}
		return notExecuted("broker_error"), nil
	}
	creds, err := s.broker.Credentials(ctx, inv, decision)
	if err != nil {
		if recordErr := s.recordExecutionFailed(ctx, inv.SessionID, inv.CorrelationID, inv.Tool, "broker_error", err); recordErr != nil {
			return Result{}, recordErr
		}
		return notExecuted("broker_error"), nil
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
		return executionFailed(errorClass), nil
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
	return notExecuted(decision.ReasonClass), nil
}

// notExecuted is an error from a step before the tool runs.
func notExecuted(message string) Result {
	return Result{IsError: true, ErrorMessage: message, NotExecuted: true}
}

// executionFailed is an error from running the tool. The call may have taken
// effect, so it carries no note.
func executionFailed(message string) Result {
	return Result{IsError: true, ErrorMessage: message}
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
