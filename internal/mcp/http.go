package mcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	gatewayapproval "github.com/mm-camelcase/agentgate/internal/approval"
	"github.com/mm-camelcase/agentgate/internal/audit"
	"github.com/mm-camelcase/agentgate/internal/config"
	"github.com/mm-camelcase/agentgate/internal/core"
	"github.com/mm-camelcase/agentgate/internal/invoke"
)

const maxRequestBytes = 1 << 20

var errClosing = errors.New("mcp http server is closing")

// HTTPServer serves MCP over streamable HTTP to the agents named in config.
// Each agent proves who it is with its own bearer token, and every session is
// tied to the agent that opened it.
type HTTPServer struct {
	agents  []httpAgent
	auditor *audit.Auditor
	handler http.Handler

	mu      sync.Mutex
	open    map[string]*openSession
	closing bool
	running sync.WaitGroup
}

type httpAgent struct {
	id          string
	tokenSHA256 [sha256.Size]byte
	gateway     *Server
}

type openSession struct {
	once sync.Once
	err  error
}

type agentKey struct{}

// NewHTTPServer builds the HTTP transport over one shared invocation pipeline,
// so the agents share a policy engine, a broker and an audit chain but never
// an identity.
func NewHTTPServer(cfg config.Config, catalog core.Catalog, policy core.PolicyEngine, broker core.Broker, executor core.Executor, approvals *gatewayapproval.Coordinator, auditor *audit.Auditor, clock core.Clock) (*HTTPServer, error) {
	if len(cfg.Agents) == 0 {
		return nil, errors.New("new mcp http server: config lists no agents")
	}
	invoker, err := newInvoker(cfg, catalog, policy, broker, executor, approvals, auditor, clock)
	if err != nil {
		return nil, err
	}

	h := &HTTPServer{auditor: auditor, open: map[string]*openSession{}}
	for _, configured := range cfg.Agents {
		view, err := invoker.ForIdentity(invoke.Identity{AgentID: configured.ID, UserID: configured.UserID})
		if err != nil {
			return nil, fmt.Errorf("new mcp http server: agent %q: %w", configured.ID, err)
		}
		agent := httpAgent{id: configured.ID}
		sum, err := hex.DecodeString(configured.TokenSHA256)
		if err != nil || len(sum) != len(agent.tokenSHA256) {
			return nil, fmt.Errorf("new mcp http server: agent %q has no valid token hash", configured.ID)
		}
		copy(agent.tokenSHA256[:], sum)
		agent.gateway = &Server{
			cfg:       cfg,
			catalog:   catalog,
			policy:    policy,
			broker:    broker,
			executor:  executor,
			approvals: approvals,
			auditor:   auditor,
			clock:     clock,
			invoker:   view,
			http:      h,
		}
		agent.gateway.register(catalog)
		h.agents = append(h.agents, agent)
	}

	streamable := sdk.NewStreamableHTTPHandler(func(r *http.Request) *sdk.Server {
		agent, ok := r.Context().Value(agentKey{}).(httpAgent)
		if !ok {
			return nil
		}
		return agent.gateway.server
	}, &sdk.StreamableHTTPOptions{SessionTimeout: cfg.SessionIdleTimeout})

	// authenticate has already decided. This second step only hands the agent
	// ID to the SDK, which then refuses a session ID presented by any agent
	// other than the one that opened it. The SDK insists on an expiry.
	bindSession := auth.RequireBearerToken(func(ctx context.Context, _ string, _ *http.Request) (*auth.TokenInfo, error) {
		agent, ok := ctx.Value(agentKey{}).(httpAgent)
		if !ok {
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{UserID: agent.id, Expiration: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)}, nil
	}, nil)

	h.handler = h.authenticate(http.MaxBytesHandler(bindSession(streamable), maxRequestBytes))
	return h, nil
}

func (h *HTTPServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.handler.ServeHTTP(w, r)
}

// authenticate refuses any request without a known token. The refusal says
// nothing about why, and the presented token is never recorded.
func (h *HTTPServer) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agent, ok := h.agentFor(r)
		if !ok {
			if _, err := h.auditor.Record(r.Context(), core.AuditEvent{
				EventType: "SESSION_REJECTED",
				ActorKind: core.ActorKindAgent,
				ActorID:   "unknown",
				Subject:   map[string]any{},
				Payload:   map[string]any{"remote_addr": r.RemoteAddr},
			}); err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), agentKey{}, agent)))
	})
}

func (h *HTTPServer) agentFor(r *http.Request) (httpAgent, bool) {
	headers := r.Header.Values("Authorization")
	if len(headers) != 1 {
		return httpAgent{}, false
	}
	fields := strings.Fields(headers[0])
	if len(fields) != 2 || !strings.EqualFold(fields[0], "bearer") {
		return httpAgent{}, false
	}
	sum := sha256.Sum256([]byte(fields[1]))
	// Compare against every agent, so timing does not show which one matched.
	match := -1
	for i := range h.agents {
		if subtle.ConstantTimeCompare(sum[:], h.agents[i].tokenSHA256[:]) == 1 {
			match = i
		}
	}
	if match < 0 {
		return httpAgent{}, false
	}
	return h.agents[match], true
}

// newSessionID makes the MCP session ID the gateway's own session ULID, so the
// audit log and the Mcp-Session-Id header agree. The ID is not a secret on its
// own: a request also needs the token of the agent that opened the session.
func (h *HTTPServer) newSessionID(g *Server) func() string {
	return func() string {
		id, err := g.invoker.NewSessionID()
		if err != nil {
			// An empty ID would switch the SDK to a stateless session.
			return rand.Text()
		}
		return id
	}
}

// ensureOpen records SESSION_OPENED once per session, before its first tool
// request is handled, and SESSION_CLOSED when the SDK ends the session (the
// client deletes it, it idles out, or the gateway stops). The SDK lets a client
// skip notifications/initialized, so that notification alone is not enough.
func (h *HTTPServer) ensureOpen(ctx context.Context, g *Server, session *sdk.ServerSession) error {
	id := session.ID()

	h.mu.Lock()
	if h.closing {
		h.mu.Unlock()
		return errClosing
	}
	entry, ok := h.open[id]
	if !ok {
		entry = &openSession{}
		h.open[id] = entry
		h.running.Add(1)
	}
	h.mu.Unlock()

	entry.once.Do(func() {
		entry.err = g.invoker.OpenSession(ctx, id, "mcp")
		go func() {
			defer h.running.Done()
			_ = session.Wait()
			if entry.err == nil {
				_ = g.invoker.CloseSession(context.Background(), id, "mcp")
			}
			h.mu.Lock()
			delete(h.open, id)
			h.mu.Unlock()
		}()
	})
	return entry.err
}

// Close ends every session and waits until each one's SESSION_CLOSED event is
// written, or until ctx is done.
func (h *HTTPServer) Close(ctx context.Context) error {
	h.mu.Lock()
	h.closing = true
	h.mu.Unlock()

	for _, agent := range h.agents {
		for session := range agent.gateway.server.Sessions() {
			go func() { _ = session.Close() }()
		}
	}
	done := make(chan struct{})
	go func() {
		h.running.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("close mcp sessions: %w", ctx.Err())
	}
}
