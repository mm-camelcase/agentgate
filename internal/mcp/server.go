package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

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

func (g *Server) toolError(message string) *sdk.CallToolResult {
	result := &sdk.CallToolResult{}
	result.SetError(fmt.Errorf("%s", message))
	return result
}
