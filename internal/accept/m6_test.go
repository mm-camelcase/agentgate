package accept_test

// Acceptance tests for the HTTP transport of M6 (specs/M6-compose-deploy.md,
// tests 3 to 5). Test 6 is the M2 and M3 suites, which run unchanged.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mm-camelcase/agentgate/internal/config"
	"github.com/mm-camelcase/agentgate/internal/core"
	gatewaymcp "github.com/mm-camelcase/agentgate/internal/mcp"
)

const (
	tokenOne = "test-token-one"
	tokenTwo = "test-token-two"
)

func TestM6HTTPAuth(t *testing.T) {
	t.Parallel()

	h := newM6Harness(t)
	session := h.connect(t, tokenOne)
	if _, err := session.ListTools(context.Background(), nil); err != nil {
		t.Fatalf("ListTools() error = %v", err)
	}
	opened := eventsOfType(t, h, "SESSION_OPENED")
	if len(opened) != 1 || opened[0].ActorID != "agent-one" || opened[0].Payload["user_id"] != "user-one" {
		t.Fatalf("SESSION_OPENED = %#v, want one by agent-one for user-one", opened)
	}
	if opened[0].SessionID != session.ID() {
		t.Fatalf("audited session %q, MCP session %q", opened[0].SessionID, session.ID())
	}

	refused := []struct {
		name    string
		headers []string
	}{
		{"missing header", nil},
		{"wrong token", []string{"Bearer not-a-token"}},
		{"empty token", []string{"Bearer "}},
		{"other scheme", []string{"Basic " + tokenOne}},
		{"token hash in place of the token", []string{"Bearer " + tokenHash(tokenOne)}},
		{"two headers", []string{"Bearer " + tokenOne, "Bearer not-a-token"}},
	}
	for i, tt := range refused {
		resp, body := h.post(t, tt.headers, "", initializeBody)
		if resp.StatusCode != http.StatusUnauthorized || len(body) != 0 {
			t.Fatalf("%s: status %d body %q, want 401 and no body", tt.name, resp.StatusCode, body)
		}
		rejected := eventsOfType(t, h, "SESSION_REJECTED")
		if len(rejected) != i+1 {
			t.Fatalf("%s: SESSION_REJECTED events = %d, want %d", tt.name, len(rejected), i+1)
		}
		event := rejected[i]
		if event.ActorKind != core.ActorKindAgent || event.ActorID != "unknown" || len(event.Payload) != 1 || event.Payload["remote_addr"] == "" {
			t.Fatalf("%s: SESSION_REJECTED = %#v", tt.name, event)
		}
	}
	if got := len(eventsOfType(t, h, "SESSION_OPENED")); got != 1 {
		t.Fatalf("SESSION_OPENED events = %d after refusals, want 1", got)
	}
}

func TestM6TwoAgentsTwoIdentities(t *testing.T) {
	t.Parallel()

	h := newM6Harness(t)
	for _, token := range []string{tokenOne, tokenTwo} {
		result, err := h.connect(t, token).CallTool(context.Background(), &sdkmcp.CallToolParams{Name: "sts.whoami"})
		if err != nil || result.IsError {
			t.Fatalf("CallTool() = %#v, error %v", result, err)
		}
	}

	var actors []string
	for _, event := range eventsOfType(t, h, "REQUEST_RECEIVED") {
		actors = append(actors, event.ActorID)
	}
	if strings.Join(actors, ",") != "agent-one,agent-two" {
		t.Fatalf("REQUEST_RECEIVED actors = %v", actors)
	}
	seen := h.policy.identities()
	if strings.Join(seen, ",") != "agent-one/user-one,agent-two/user-two" {
		t.Fatalf("policy saw %v", seen)
	}
}

func TestM6TokenHygiene(t *testing.T) {
	t.Parallel()

	h := newM6Harness(t)
	if _, err := h.connect(t, tokenOne).CallTool(context.Background(), &sdkmcp.CallToolParams{Name: "sts.whoami"}); err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	h.post(t, []string{"Bearer not-a-token"}, "", initializeBody)

	raw, err := json.Marshal(allEvents(t, h.store))
	if err != nil {
		t.Fatalf("marshal audit events: %v", err)
	}
	for _, token := range []string{tokenOne, tokenTwo, "not-a-token"} {
		for _, needle := range []string{token, tokenHash(token)[:12]} {
			if bytes.Contains(raw, []byte(needle)) {
				t.Fatalf("audit trail contains %q", needle)
			}
		}
	}
}

// A session ID is visible in headers and in the audit log. It must be useless
// to anyone but the agent that opened the session.
func TestM6SessionBelongsToOneAgent(t *testing.T) {
	t.Parallel()

	h := newM6Harness(t)
	id := h.connect(t, tokenOne).ID()
	before := len(eventsOfType(t, h, "REQUEST_RECEIVED"))

	resp, _ := h.post(t, []string{"Bearer " + tokenTwo}, id, whoamiBody)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("another agent's token on this session: status %d, want 403", resp.StatusCode)
	}
	resp, _ = h.post(t, nil, id, whoamiBody)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token on this session: status %d, want 401", resp.StatusCode)
	}
	if got := len(eventsOfType(t, h, "REQUEST_RECEIVED")); got != before {
		t.Fatalf("REQUEST_RECEIVED events went from %d to %d", before, got)
	}
}

// The SDK accepts tool calls from a client that never sends
// notifications/initialized. The session must be on record all the same.
func TestM6SessionIsAuditedWithoutInitializedNotification(t *testing.T) {
	t.Parallel()

	h := newM6Harness(t)
	auth := []string{"Bearer " + tokenOne}
	resp, _ := h.post(t, auth, "", initializeBody)
	id := resp.Header.Get("Mcp-Session-Id")
	if resp.StatusCode != http.StatusOK || id == "" {
		t.Fatalf("initialize: status %d, session %q", resp.StatusCode, id)
	}
	if resp, body := h.post(t, auth, id, whoamiBody); resp.StatusCode != http.StatusOK {
		t.Fatalf("tools/call: status %d body %s", resp.StatusCode, body)
	}

	var got []string
	for _, event := range allEvents(t, h.store) {
		if event.SessionID == id && (event.EventType == "SESSION_OPENED" || event.EventType == "REQUEST_RECEIVED") {
			got = append(got, event.EventType)
		}
	}
	if strings.Join(got, ",") != "SESSION_OPENED,REQUEST_RECEIVED" {
		t.Fatalf("events for the session = %v", got)
	}
}

// Everything the gateway sends back, headers included, is what an HTTP agent
// can learn. None of it may be an AWS credential, whether the call works,
// fails its schema or fails in the broker.
func TestM6AgentNeverReceivesCredentials(t *testing.T) {
	t.Parallel()

	h := newM6Harness(t)
	session := h.connect(t, tokenOne)
	calls := []*sdkmcp.CallToolParams{
		{Name: "sts.whoami"},
		{Name: "ecs.restart_service", Arguments: restartArgs(devAccount)},
		{Name: "ecs.restart_service", Arguments: map[string]any{"account": devAccount}},
		{Name: "s3.list_buckets", Arguments: map[string]any{"account": prodAccount}},
	}
	for _, call := range calls {
		if _, err := session.CallTool(context.Background(), call); err != nil {
			t.Fatalf("CallTool(%s) error = %v", call.Name, err)
		}
	}
	if _, assumed := h.sts.snapshot(); assumed != 2 {
		t.Fatalf("AssumeRole calls = %d, want 2: the test needs real issuances to look for", assumed)
	}
	received := h.received.String()
	if !strings.Contains(received, "broker_error") {
		t.Fatal("recorder missed the broker failure")
	}
	for _, secret := range []string{fakeAccessKeyID, fakeSecretKey, fakeSession, "role/awsgw-"} {
		if strings.Contains(received, secret) {
			t.Fatalf("the agent received %q", secret)
		}
	}
}

func TestM6SessionClose(t *testing.T) {
	t.Parallel()

	h := newM6Harness(t)
	left := h.connect(t, tokenOne)
	leftID := left.ID()
	open := h.connect(t, tokenTwo).ID()
	if err := left.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	h.shutdown(t)

	closed := map[string]string{}
	for _, event := range eventsOfType(t, h, "SESSION_CLOSED") {
		if _, twice := closed[event.SessionID]; twice {
			t.Fatalf("session %s closed twice", event.SessionID)
		}
		closed[event.SessionID] = event.ActorID
	}
	if len(closed) != 2 || closed[leftID] != "agent-one" || closed[open] != "agent-two" {
		t.Fatalf("SESSION_CLOSED = %v", closed)
	}
	// A client that arrives during shutdown gets no session.
	resp, _ := h.post(t, []string{"Bearer " + tokenOne}, "", initializeBody)
	h.post(t, []string{"Bearer " + tokenOne}, resp.Header.Get("Mcp-Session-Id"), whoamiBody)
	if got := len(eventsOfType(t, h, "SESSION_OPENED")); got != 2 {
		t.Fatalf("SESSION_OPENED events = %d after shutdown, want 2", got)
	}
}

func TestM6NoAgentsFailsClosed(t *testing.T) {
	t.Parallel()

	g := newM5Gateway(t, m5Options{})
	if _, err := gatewaymcp.NewHTTPServer(g.cfg, g.catalog, g.engine, g.broker, g.executor, g.coord, g.auditor, g.clock); err == nil {
		t.Fatal("NewHTTPServer() error = nil with no agents, want an error")
	}
}

const (
	initializeBody = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"raw","version":"0"}}}`
	whoamiBody     = `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sts.whoami","arguments":{}}}`
)

type m6Harness struct {
	*m5Gateway
	policy   *capturePolicy
	gateway  *gatewaymcp.HTTPServer
	http     *httptest.Server
	received *lockedBuffer
}

func newM6Harness(t *testing.T) *m6Harness {
	t.Helper()

	// Both roles live in the dev account, so a dev call gets as far as STS and
	// a call naming the prod account fails in the broker.
	g := newM5Gateway(t, m5Options{mutateRoleARN: "arn:aws:iam::" + devAccount + ":role/awsgw-mutate"})
	g.cfg.DefaultAccount = devAccount
	g.cfg.Agents = []config.AgentConfig{
		{ID: "agent-one", UserID: "user-one", TokenSHA256: tokenHash(tokenOne)},
		{ID: "agent-two", UserID: "user-two", TokenSHA256: tokenHash(tokenTwo)},
	}
	capture := &capturePolicy{PolicyEngine: g.engine}
	gateway, err := gatewaymcp.NewHTTPServer(g.cfg, g.catalog, capture, g.broker, g.executor, g.coord, g.auditor, g.clock)
	if err != nil {
		t.Fatalf("mcp.NewHTTPServer() error = %v", err)
	}
	h := &m6Harness{m5Gateway: g, policy: capture, gateway: gateway, http: httptest.NewServer(gateway), received: &lockedBuffer{}}
	t.Cleanup(func() {
		h.shutdown(t)
		h.http.Close()
	})
	return h
}

func (h *m6Harness) shutdown(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := h.gateway.Close(ctx); err != nil {
		t.Errorf("HTTPServer.Close() error = %v", err)
	}
}

func (h *m6Harness) connect(t *testing.T, token string) *sdkmcp.ClientSession {
	t.Helper()
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "accept-test", Version: "v0"}, nil)
	session, err := client.Connect(context.Background(), &sdkmcp.StreamableClientTransport{
		Endpoint:   h.http.URL,
		HTTPClient: &http.Client{Transport: &bearerTransport{token: token, received: h.received}},
		MaxRetries: -1,
	}, nil)
	if err != nil {
		t.Fatalf("client.Connect() error = %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

// post sends one raw request, for cases a well-behaved client cannot produce.
func (h *m6Harness) post(t *testing.T, authorization []string, sessionID, body string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, h.http.URL, strings.NewReader(body))
	if err != nil {
		t.Fatalf("http.NewRequest() error = %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for _, value := range authorization {
		req.Header.Add("Authorization", value)
	}
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	resp, err := h.http.Client().Do(req)
	if err != nil {
		t.Fatalf("POST error = %v", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp, data
}

func eventsOfType(t *testing.T, h *m6Harness, eventType string) []core.AuditEvent {
	t.Helper()
	var out []core.AuditEvent
	for _, event := range allEvents(t, h.store) {
		if event.EventType == eventType {
			out = append(out, event)
		}
	}
	return out
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

type capturePolicy struct {
	core.PolicyEngine
	mu   sync.Mutex
	seen []string
}

func (p *capturePolicy) Evaluate(ctx context.Context, in core.PolicyInput) (core.Decision, error) {
	p.mu.Lock()
	p.seen = append(p.seen, in.Agent.ID+"/"+in.User.ID)
	p.mu.Unlock()
	return p.PolicyEngine.Evaluate(ctx, in)
}

func (p *capturePolicy) identities() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.seen...)
}

// bearerTransport adds the token and keeps a copy of all that comes back.
type bearerTransport struct {
	token    string
	received *lockedBuffer
}

func (b *bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", "Bearer "+b.token)
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	_ = resp.Header.Write(b.received)
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.TeeReader(resp.Body, b.received), resp.Body}
	return resp, nil
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
