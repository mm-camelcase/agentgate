package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	gatewayapproval "github.com/mm-camelcase/agentgate/internal/approval"
	"github.com/mm-camelcase/agentgate/internal/audit"
	"github.com/mm-camelcase/agentgate/internal/config"
	"github.com/mm-camelcase/agentgate/internal/core"
	"github.com/mm-camelcase/agentgate/internal/invoke"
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
	invoker   *invoke.Service
	// http is set when this server belongs to an HTTPServer, which then owns
	// session open and close.
	http *HTTPServer

	server *sdk.Server
}

type Session struct {
	inner *sdk.ServerSession
	close func(context.Context) error
}

func NewServer(cfg config.Config, catalog core.Catalog, policy core.PolicyEngine, broker core.Broker, executor core.Executor, auditor *audit.Auditor, clock core.Clock) (*Server, error) {
	return NewServerWithApprovals(cfg, catalog, policy, broker, executor, nil, auditor, clock)
}

func NewServerWithApprovals(cfg config.Config, catalog core.Catalog, policy core.PolicyEngine, broker core.Broker, executor core.Executor, approvals *gatewayapproval.Coordinator, auditor *audit.Auditor, clock core.Clock) (*Server, error) {
	invoker, err := newInvoker(cfg, catalog, policy, broker, executor, approvals, auditor, clock)
	if err != nil {
		return nil, err
	}
	g := &Server{
		cfg:       cfg,
		catalog:   catalog,
		policy:    policy,
		broker:    broker,
		executor:  executor,
		approvals: approvals,
		auditor:   auditor,
		clock:     clock,
		invoker:   invoker,
	}
	g.register(catalog)
	return g, nil
}

func newInvoker(cfg config.Config, catalog core.Catalog, policy core.PolicyEngine, broker core.Broker, executor core.Executor, approvals *gatewayapproval.Coordinator, auditor *audit.Auditor, clock core.Clock) (*invoke.Service, error) {
	if broker == nil || executor == nil {
		return nil, fmt.Errorf("new mcp server: broker and executor are required")
	}
	return invoke.New(invoke.Options{
		Config:    cfg,
		Catalog:   catalog,
		Policy:    policy,
		Broker:    broker,
		Executor:  executor,
		Approvals: approvals,
		Auditor:   auditor,
		Clock:     clock,
	})
}

func (g *Server) register(catalog core.Catalog) {
	options := &sdk.ServerOptions{InitializedHandler: g.initialized}
	if g.http != nil {
		options.GetSessionID = g.http.newSessionID(g)
	}
	s := sdk.NewServer(&sdk.Implementation{Name: "agentgate", Version: "dev"}, options)
	s.AddReceivingMiddleware(g.receivingMiddleware())
	for _, tool := range invoke.HighestTools(catalog.Tools()) {
		def := tool
		s.AddTool(&sdk.Tool{
			Name:        def.Tool,
			Title:       def.Title,
			Description: def.Description,
			InputSchema: def.InputSchema,
		}, g.toolHandler(def))
	}
	g.server = s
}

func (g *Server) Connect(ctx context.Context, transport sdk.Transport) (*Session, error) {
	sessionID, err := g.invoker.NewSessionID()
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

// Wait returns when the session has ended. A client that disconnects cleanly is
// a normal end, not an error.
func (s *Session) Wait(ctx context.Context) error {
	err := s.inner.Wait()
	if isLateWrite(err) {
		err = nil
	}
	if recordErr := s.close(ctx); recordErr != nil && err == nil {
		err = recordErr
	}
	return err
}

// codeServerClosing is the SDK's ErrServerClosing, which it does not export.
const codeServerClosing = -32004

// isLateWrite reports whether the SDK refused a response or notification
// because the client had already gone. The SDK returns a real read failure
// ahead of this one, so on its own it means the read side ended cleanly.
func isLateWrite(err error) bool {
	return errors.Is(err, &jsonrpc.Error{Code: codeServerClosing})
}

func (s *Session) ID() string {
	return s.inner.ID()
}

func (g *Server) initialized(ctx context.Context, req *sdk.InitializedRequest) {
	if g.http != nil {
		if err := g.http.ensureOpen(ctx, g, req.Session); err != nil {
			_ = req.Session.Close()
		}
		return
	}
	sessionID := req.Session.ID()
	if err := g.invoker.OpenSession(ctx, sessionID, "mcp"); err != nil {
		_ = req.Session.Close()
	}
}

func (g *Server) recordSessionClosed(ctx context.Context, sessionID string) error {
	return g.invoker.CloseSession(ctx, sessionID, "mcp")
}

func (g *Server) receivingMiddleware() sdk.Middleware {
	return func(next sdk.MethodHandler) sdk.MethodHandler {
		return func(ctx context.Context, method string, req sdk.Request) (sdk.Result, error) {
			if g.http != nil && strings.HasPrefix(method, "tools/") {
				session, ok := req.GetSession().(*sdk.ServerSession)
				if !ok {
					return nil, errors.New("no gateway session")
				}
				if err := g.http.ensureOpen(ctx, g, session); err != nil {
					return nil, errors.New("no gateway session")
				}
			}
			switch method {
			case "tools/list":
				return g.listTools(ctx, next, method, req)
			case "tools/call":
				params, _ := req.GetParams().(*sdk.CallToolParamsRaw)
				if params != nil {
					if _, ok := g.invoker.Tool(params.Name); !ok {
						result, err := g.invoker.Invoke(ctx, invoke.InvokeRequest{
							SessionID: req.GetSession().ID(),
							Platform:  "mcp",
							ToolName:  params.Name,
							Args:      params.Arguments,
						})
						if err != nil {
							return nil, err
						}
						return g.toolResult(result), nil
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
	allowed, err := g.invoker.ListTools(ctx, req.GetSession().ID(), "mcp")
	if err != nil {
		return nil, err
	}
	allowedByName := map[string]struct{}{}
	for _, tool := range allowed {
		allowedByName[tool.Tool] = struct{}{}
	}
	for _, tool := range list.Tools {
		if _, ok := allowedByName[tool.Name]; ok {
			filtered.Tools = append(filtered.Tools, tool)
		}
	}
	return filtered, nil
}

func (g *Server) toolHandler(tool core.ToolDef) sdk.ToolHandler {
	return func(ctx context.Context, req *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
		rawArgs := req.Params.Arguments
		if len(rawArgs) == 0 {
			rawArgs = json.RawMessage(`{}`)
		}
		result, err := g.invoker.Invoke(ctx, invoke.InvokeRequest{
			SessionID: req.Session.ID(),
			Platform:  "mcp",
			ToolName:  tool.Tool,
			Args:      rawArgs,
			// An HTTP agent owns its MCP client, so it could answer a prompt itself.
			OutOfBand: g.http != nil,
			OnApproval: func(ctx context.Context, approval core.Approval) error {
				if approval.Channel != core.ApprovalChannelInBand {
					return nil
				}
				return g.tryElicitApproval(ctx, req.Session, approval)
			},
		})
		if err != nil {
			return nil, err
		}
		return g.toolResult(result), nil
	}
}

func (g *Server) toolResult(result invoke.Result) *sdk.CallToolResult {
	if result.IsError {
		return g.toolError(result.ErrorMessage)
	}
	return &sdk.CallToolResult{
		Content:           []sdk.Content{&sdk.TextContent{Text: string(result.Output)}},
		StructuredContent: result.Structured,
	}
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

func (g *Server) toolError(message string) *sdk.CallToolResult {
	result := &sdk.CallToolResult{}
	result.SetError(fmt.Errorf("%s", message))
	return result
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
