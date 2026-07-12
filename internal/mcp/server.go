package mcp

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

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/oklog/ulid/v2"

	gatewayapproval "github.com/mm-camelcase/agentgate/internal/approval"
	"github.com/mm-camelcase/agentgate/internal/audit"
	"github.com/mm-camelcase/agentgate/internal/config"
	"github.com/mm-camelcase/agentgate/internal/core"
	gatewayexec "github.com/mm-camelcase/agentgate/internal/exec"
)

type Server struct {
	cfg       config.Config
	catalog   core.Catalog
	policy    core.PolicyEngine
	broker    core.Broker
	executor  core.Executor
	approvals *gatewayapproval.Coordinator
	auditor   *audit.Auditor
	clock     core.Clock

	server *sdk.Server

	policyHash string

	mu             sync.Mutex
	entropy        io.Reader
	sessionOpened  map[string]time.Time
	sessionLimiter map[string]*rateCounter
	sessionDenials map[string]int
}

type Session struct {
	inner *sdk.ServerSession
	close func(context.Context) error
}

type rateCounter struct {
	window time.Time
	count  int
}

func NewServer(cfg config.Config, catalog core.Catalog, policy core.PolicyEngine, broker core.Broker, executor core.Executor, auditor *audit.Auditor, clock core.Clock) (*Server, error) {
	return NewServerWithApprovals(cfg, catalog, policy, broker, executor, nil, auditor, clock)
}

func NewServerWithApprovals(cfg config.Config, catalog core.Catalog, policy core.PolicyEngine, broker core.Broker, executor core.Executor, approvals *gatewayapproval.Coordinator, auditor *audit.Auditor, clock core.Clock) (*Server, error) {
	if broker == nil || executor == nil {
		return nil, fmt.Errorf("new mcp server: broker and executor are required")
	}
	g := &Server{
		cfg:            cfg,
		catalog:        catalog,
		policy:         policy,
		broker:         broker,
		executor:       executor,
		approvals:      approvals,
		auditor:        auditor,
		clock:          clock,
		policyHash:     "unknown",
		entropy:        ulid.Monotonic(rand.Reader, 0),
		sessionOpened:  map[string]time.Time{},
		sessionLimiter: map[string]*rateCounter{},
		sessionDenials: map[string]int{},
	}
	if hasher, ok := policy.(interface{ BundleHash() string }); ok {
		g.policyHash = hasher.BundleHash()
	}

	s := sdk.NewServer(&sdk.Implementation{Name: "agentgate", Version: "dev"}, &sdk.ServerOptions{
		InitializedHandler: g.initialized,
	})
	s.AddReceivingMiddleware(g.receivingMiddleware())
	for _, tool := range highestTools(catalog.Tools()) {
		def := tool
		s.AddTool(&sdk.Tool{
			Name:        def.Tool,
			Title:       def.Title,
			Description: def.Description,
			InputSchema: def.InputSchema,
		}, g.toolHandler(def))
	}
	g.server = s
	return g, nil
}

func (g *Server) Connect(ctx context.Context, transport sdk.Transport) (*Session, error) {
	sessionID, err := g.newULID()
	if err != nil {
		return nil, err
	}

	ss, err := g.server.Connect(ctx, &sessionTransport{delegate: transport, sessionID: sessionID}, nil)
	if err != nil {
		return nil, err
	}

	var once sync.Once
	recordClose := func(ctx context.Context) error {
		var recordErr error
		once.Do(func() {
			recordErr = g.recordSessionClosed(ctx, sessionID)
		})
		return recordErr
	}
	return &Session{
		inner: ss,
		close: func(ctx context.Context) error {
			err := ss.Close()
			if recordErr := recordClose(ctx); recordErr != nil && err == nil {
				err = recordErr
			}
			return err
		},
	}, nil
}

func (g *Server) Run(ctx context.Context, transport sdk.Transport) error {
	session, err := g.Connect(ctx, transport)
	if err != nil {
		return err
	}

	done := make(chan error, 1)
	go func() {
		done <- session.Wait(context.Background())
	}()

	select {
	case <-ctx.Done():
		if err := session.Close(context.Background()); err != nil {
			return err
		}
		<-done
		return ctx.Err()
	case err := <-done:
		return err
	}
}

func (s *Session) Close(ctx context.Context) error {
	return s.close(ctx)
}

func (s *Session) Wait(ctx context.Context) error {
	err := s.inner.Wait()
	if recordErr := s.close(ctx); recordErr != nil && err == nil {
		err = recordErr
	}
	return err
}

func (s *Session) ID() string {
	return s.inner.ID()
}

func (g *Server) initialized(ctx context.Context, req *sdk.InitializedRequest) {
	sessionID := req.Session.ID()
	openedAt := g.clock.Now().UTC()
	g.mu.Lock()
	g.sessionOpened[sessionID] = openedAt
	g.mu.Unlock()

	_, err := g.auditor.Record(ctx, core.AuditEvent{
		EventType: "SESSION_OPENED",
		SessionID: sessionID,
		ActorKind: core.ActorKindAgent,
		ActorID:   g.cfg.AgentID,
		Subject: map[string]any{
			"session_id": sessionID,
		},
		Payload: map[string]any{
			"agent_id": g.cfg.AgentID,
			"user_id":  g.cfg.UserID,
		},
	})
	if err != nil {
		_ = req.Session.Close()
	}
}

func (g *Server) recordSessionClosed(ctx context.Context, sessionID string) error {
	g.mu.Lock()
	delete(g.sessionOpened, sessionID)
	delete(g.sessionDenials, sessionID)
	for key := range g.sessionLimiter {
		if strings.HasPrefix(key, sessionID+":") {
			delete(g.sessionLimiter, key)
		}
	}
	g.mu.Unlock()

	_, err := g.auditor.Record(ctx, core.AuditEvent{
		EventType: "SESSION_CLOSED",
		SessionID: sessionID,
		ActorKind: core.ActorKindAgent,
		ActorID:   g.cfg.AgentID,
		Subject: map[string]any{
			"session_id": sessionID,
		},
		Payload: map[string]any{
			"agent_id": g.cfg.AgentID,
			"user_id":  g.cfg.UserID,
		},
	})
	return err
}

func (g *Server) receivingMiddleware() sdk.Middleware {
	return func(next sdk.MethodHandler) sdk.MethodHandler {
		return func(ctx context.Context, method string, req sdk.Request) (sdk.Result, error) {
			switch method {
			case "tools/list":
				return g.listTools(ctx, next, method, req)
			case "tools/call":
				params, _ := req.GetParams().(*sdk.CallToolParamsRaw)
				if params != nil {
					if _, ok := g.highestTool(params.Name); !ok {
						return g.unknownTool(ctx, req.GetSession().ID(), params)
					}
				}
			}
			return next(ctx, method, req)
		}
	}
}

func (g *Server) listTools(ctx context.Context, next sdk.MethodHandler, method string, req sdk.Request) (sdk.Result, error) {
	result, err := next(ctx, method, req)
	if err != nil {
		return nil, err
	}
	list, ok := result.(*sdk.ListToolsResult)
	if !ok {
		return result, nil
	}

	filtered := &sdk.ListToolsResult{Meta: list.Meta, NextCursor: list.NextCursor, Tools: []*sdk.Tool{}}
	for _, tool := range list.Tools {
		def, ok := g.highestTool(tool.Name)
		if !ok {
			continue
		}
		decision, err := g.policy.Evaluate(ctx, g.policyInput(req.GetSession().ID(), def, "", nil))
		if err == nil && (decision.Effect == core.DecisionAllow || decision.Effect == core.DecisionRequireApproval) {
			filtered.Tools = append(filtered.Tools, tool)
		}
	}
	return filtered, nil
}

func (g *Server) toolHandler(tool core.ToolDef) sdk.ToolHandler {
	return func(ctx context.Context, req *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
		start := g.clock.Now().UTC()
		correlationID, err := g.newULID()
		if err != nil {
			return nil, err
		}
		rawArgs := req.Params.Arguments
		if len(rawArgs) == 0 {
			rawArgs = json.RawMessage(`{}`)
		}
		argsDigest, err := audit.PayloadDigestRaw(rawArgs)
		if err != nil {
			return g.toolError("invalid arguments"), nil
		}

		if err := g.recordRequestReceived(ctx, req.Session.ID(), correlationID, tool, rawArgs, argsDigest); err != nil {
			return nil, err
		}
		if err := g.catalog.ValidateArgs(tool, rawArgs); err != nil {
			if recordErr := g.recordSchemaRejected(ctx, req.Session.ID(), correlationID, tool, err); recordErr != nil {
				return nil, recordErr
			}
			return g.toolError(err.Error()), nil
		}
		if !g.allowRate(req.Session.ID(), tool) {
			decision := core.Decision{
				Effect:           core.DecisionDeny,
				ReasonClass:      "not_permitted",
				PolicyBundleHash: g.policyHash,
				ErrorClass:       "rate_limited",
			}
			if err := g.recordDecision(ctx, req.Session.ID(), correlationID, tool, decision); err != nil {
				return nil, err
			}
			return g.toolError(decision.ReasonClass), nil
		}

		decision, err := g.policy.Evaluate(ctx, g.policyInput(req.Session.ID(), tool, argsDigest, rawArgs))
		if err != nil {
			decision = core.Decision{
				Effect:           core.DecisionDeny,
				ReasonClass:      "guardrail",
				PolicyBundleHash: g.policyHash,
				ErrorClass:       "policy_error",
			}
		}
		if err := g.recordDecision(ctx, req.Session.ID(), correlationID, tool, decision); err != nil {
			return nil, err
		}

		inv := core.Invocation{
			CorrelationID: correlationID,
			SessionID:     req.Session.ID(),
			Tool:          tool,
			Args:          rawArgs,
			ArgsDigest:    argsDigest,
			Target:        g.resolveTarget(rawArgs),
		}

		switch decision.Effect {
		case core.DecisionAllow:
			return g.executeInvocation(ctx, start, inv, decision)
		case core.DecisionRequireApproval:
			if g.approvals == nil {
				return g.toolError(decision.ReasonClass), nil
			}
			parked, err := g.approvals.Park(ctx, inv, decision)
			if err != nil {
				return g.toolError("approval_error"), nil
			}
			if parked.Channel == core.ApprovalChannelInBand {
				if err := g.tryElicitApproval(ctx, req.Session, parked); err != nil && !isApprovalElicitationFallback(err) {
					return g.toolError("approval_error"), nil
				}
			}
			resolved, err := g.approvals.Await(ctx, parked.ApprovalID)
			if err != nil {
				return g.toolError("approval_error"), nil
			}
			switch resolved.Status {
			case core.ApprovalStatusApproved:
				frozenInv, err := invocationFromApproval(resolved, tool)
				if err != nil {
					if recordErr := g.recordExecutionFailed(ctx, req.Session.ID(), correlationID, tool, "frozen_args_mismatch", err); recordErr != nil {
						return nil, recordErr
					}
					return g.toolError("frozen_args_mismatch"), nil
				}
				return g.executeInvocation(ctx, start, frozenInv, decision)
			case core.ApprovalStatusExpired:
				return g.toolError("approval_expired"), nil
			default:
				return g.toolError("approval_denied"), nil
			}
		default:
			return g.toolError(decision.ReasonClass), nil
		}
	}
}

func (g *Server) executeInvocation(ctx context.Context, start time.Time, inv core.Invocation, decision core.Decision) (*sdk.CallToolResult, error) {
	creds, err := g.broker.Credentials(ctx, inv, decision)
	if err != nil {
		if recordErr := g.recordExecutionFailed(ctx, inv.SessionID, inv.CorrelationID, inv.Tool, "broker_error", err); recordErr != nil {
			return nil, recordErr
		}
		return g.toolError("broker_error"), nil
	}

	if err := g.recordExecutionStarted(ctx, inv.SessionID, inv.CorrelationID, inv.Tool); err != nil {
		return nil, err
	}
	result, err := g.executor.Execute(ctx, inv, creds)
	if err != nil {
		errorClass := classifyExecError(err)
		if recordErr := g.recordExecutionFailed(ctx, inv.SessionID, inv.CorrelationID, inv.Tool, errorClass, err); recordErr != nil {
			return nil, recordErr
		}
		return g.toolError(errorClass), nil
	}

	duration := g.clock.Now().UTC().Sub(start)
	outputDigest, digestErr := audit.PayloadDigestRaw(result.Output)
	if digestErr != nil {
		outputDigest = ""
	}
	if err := g.recordExecutionCompleted(ctx, inv.SessionID, inv.CorrelationID, inv.Tool, duration, result.OutputBytes, outputDigest); err != nil {
		return nil, err
	}

	var structured any
	if err := json.Unmarshal(result.Output, &structured); err != nil {
		structured = nil
	}
	return &sdk.CallToolResult{
		Content:           []sdk.Content{&sdk.TextContent{Text: string(result.Output)}},
		StructuredContent: structured,
	}, nil
}

func invocationFromApproval(approval core.Approval, tool core.ToolDef) (core.Invocation, error) {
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

func isApprovalElicitationFallback(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	return strings.Contains(message, "does not support elicitation") ||
		strings.Contains(message, `does not support "form" elicitation`)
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

func (g *Server) unknownTool(ctx context.Context, sessionID string, params *sdk.CallToolParamsRaw) (*sdk.CallToolResult, error) {
	correlationID, err := g.newULID()
	if err != nil {
		return nil, err
	}
	rawArgs := params.Arguments
	if len(rawArgs) == 0 {
		rawArgs = json.RawMessage(`{}`)
	}
	argsDigest, err := audit.PayloadDigestRaw(rawArgs)
	if err != nil {
		argsDigest = ""
	}
	tool := core.ToolDef{Tool: params.Name}
	if err := g.recordRequestReceived(ctx, sessionID, correlationID, tool, rawArgs, argsDigest); err != nil {
		return nil, err
	}
	decision := core.Decision{
		Effect:           core.DecisionDeny,
		ReasonClass:      "not_permitted",
		PolicyBundleHash: g.policyHash,
		ErrorClass:       "unknown_tool",
	}
	if err := g.recordDecision(ctx, sessionID, correlationID, tool, decision); err != nil {
		return nil, err
	}
	return g.toolError(decision.ReasonClass), nil
}

func (g *Server) recordRequestReceived(ctx context.Context, sessionID, correlationID string, tool core.ToolDef, rawArgs json.RawMessage, argsDigest string) error {
	payload := map[string]any{"args_digest": argsDigest}
	if tool.RiskClass == core.RiskClassReadOnly {
		var args any
		if err := json.Unmarshal(rawArgs, &args); err == nil {
			payload["args"] = args
		}
	}
	_, err := g.auditor.Record(ctx, core.AuditEvent{
		EventType:     "REQUEST_RECEIVED",
		CorrelationID: correlationID,
		SessionID:     sessionID,
		ActorKind:     core.ActorKindAgent,
		ActorID:       g.cfg.AgentID,
		Subject:       toolSubject(tool),
		Payload:       payload,
	})
	return err
}

func (g *Server) recordSchemaRejected(ctx context.Context, sessionID, correlationID string, tool core.ToolDef, validationErr error) error {
	_, err := g.auditor.Record(ctx, core.AuditEvent{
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

func (g *Server) recordDecision(ctx context.Context, sessionID, correlationID string, tool core.ToolDef, decision core.Decision) error {
	_, err := g.auditor.Record(ctx, core.AuditEvent{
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
		g.mu.Lock()
		g.sessionDenials[sessionID]++
		g.mu.Unlock()
	}
	return err
}

func (g *Server) recordExecutionStarted(ctx context.Context, sessionID, correlationID string, tool core.ToolDef) error {
	_, err := g.auditor.Record(ctx, core.AuditEvent{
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

func (g *Server) recordExecutionFailed(ctx context.Context, sessionID, correlationID string, tool core.ToolDef, errorClass string, execErr error) error {
	message := execErr.Error()
	if len(message) > 500 {
		message = message[:500]
	}
	subject := toolSubject(tool)
	subject["error_class"] = errorClass
	_, err := g.auditor.Record(ctx, core.AuditEvent{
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

func (g *Server) recordExecutionCompleted(ctx context.Context, sessionID, correlationID string, tool core.ToolDef, duration time.Duration, outputBytes int, outputDigest string) error {
	payload := map[string]any{
		"duration_ms":   duration.Milliseconds(),
		"output_bytes":  outputBytes,
		"output_digest": outputDigest,
	}
	subject := toolSubject(tool)
	subject["duration_ms"] = duration.Milliseconds()
	subject["output_bytes"] = outputBytes
	_, err := g.auditor.Record(ctx, core.AuditEvent{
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

func (g *Server) policyInput(sessionID string, tool core.ToolDef, argsDigest string, rawArgs json.RawMessage) core.PolicyInput {
	openedAt := g.clock.Now().UTC()
	g.mu.Lock()
	if t, ok := g.sessionOpened[sessionID]; ok {
		openedAt = t
	}
	priorDenials := g.sessionDenials[sessionID]
	g.mu.Unlock()

	return core.PolicyInput{
		Agent: core.PolicyAgent{
			ID:       g.cfg.AgentID,
			Platform: "mcp",
		},
		User: core.PolicyUser{ID: g.cfg.UserID},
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
		Target:     g.resolveTarget(rawArgs),
		ArgsDigest: argsDigest,
		Now:        g.clock.Now().UTC().Format(time.RFC3339Nano),
	}
}

// resolveTarget reads account/region from already-validated args when the
// tool declares them, else falls back to config defaults; env comes from the
// account→env map (schemas/policy-input.md).
func (g *Server) resolveTarget(rawArgs json.RawMessage) core.PolicyTarget {
	account := g.cfg.DefaultAccount
	region := g.cfg.DefaultRegion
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
		Env:     g.cfg.EnvForAccount(account),
	}
}

func (g *Server) allowRate(sessionID string, tool core.ToolDef) bool {
	limit := tool.Constraints.RatePerSessionPerMin
	if limit <= 0 {
		limit = 60
	}
	now := g.clock.Now().UTC().Truncate(time.Minute)
	key := sessionID + ":" + tool.Tool

	g.mu.Lock()
	defer g.mu.Unlock()

	counter := g.sessionLimiter[key]
	if counter == nil || !counter.window.Equal(now) {
		counter = &rateCounter{window: now}
		g.sessionLimiter[key] = counter
	}
	if counter.count >= limit {
		return false
	}
	counter.count++
	return true
}

func (g *Server) highestTool(name string) (core.ToolDef, bool) {
	var best core.ToolDef
	found := false
	for _, tool := range g.catalog.Tools() {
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

func (g *Server) newULID() (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	id, err := ulid.New(ulid.Timestamp(g.clock.Now()), g.entropy)
	if err != nil {
		return "", fmt.Errorf("generate ulid: %w", err)
	}
	return id.String(), nil
}

func (g *Server) toolError(message string) *sdk.CallToolResult {
	result := &sdk.CallToolResult{}
	result.SetError(fmt.Errorf("%s", message))
	return result
}

func highestTools(tools []core.ToolDef) []core.ToolDef {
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

func toolSubject(tool core.ToolDef) map[string]any {
	return map[string]any{
		"tool":         tool.Tool,
		"tool_version": tool.Version,
	}
}

func permissions(tool core.ToolDef) []string {
	if tool.Bindings.AWS == nil {
		return nil
	}
	return append([]string(nil), tool.Bindings.AWS.Permissions...)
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

type sessionTransport struct {
	delegate  sdk.Transport
	sessionID string
}

func (t *sessionTransport) Connect(ctx context.Context) (sdk.Connection, error) {
	conn, err := t.delegate.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &sessionConnection{Connection: conn, sessionID: t.sessionID}, nil
}

type sessionConnection struct {
	sdk.Connection
	sessionID string
}

func (c *sessionConnection) SessionID() string {
	return c.sessionID
}
