package accept_test

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	gatewayapproval "github.com/mm-camelcase/agentgate/internal/approval"
	"github.com/mm-camelcase/agentgate/internal/audit"
	"github.com/mm-camelcase/agentgate/internal/catalog"
	"github.com/mm-camelcase/agentgate/internal/config"
	"github.com/mm-camelcase/agentgate/internal/core"
	gatewaymcp "github.com/mm-camelcase/agentgate/internal/mcp"
)

// askEngine sends every call to approval.
type askEngine struct{}

func (askEngine) Evaluate(context.Context, core.PolicyInput) (core.Decision, error) {
	return core.Decision{Effect: core.DecisionRequireApproval, ReasonClass: "ok", PolicyBundleHash: "stub"}, nil
}

// A client may leave while the gateway still has a response to write. That is
// a clean end of session. When Run reported it as an error, `serve --stdio`
// failed and never recorded SYSTEM_STOP.
//
// The call prompts for approval, and the prompt can only end when the gateway
// sees that its input has ended. So the response always comes after that.
func TestClientLeavesWithCallInFlight(t *testing.T) {
	t.Parallel()

	store, _ := newStore(t)
	clock := core.NewFakeClock(time.Date(2026, 7, 11, 13, 0, 0, 0, time.UTC), time.Millisecond)
	auditor := audit.NewAuditor(store, clock)
	cat, err := catalog.New()
	if err != nil {
		t.Fatalf("catalog.New() error = %v", err)
	}
	if err := cat.Load(seedToolsDir(t)); err != nil {
		t.Fatalf("Catalog.Load() error = %v", err)
	}
	coord, err := gatewayapproval.New(store, clock, gatewayapproval.Options{UserID: "mark-test"})
	if err != nil {
		t.Fatalf("approval.New() error = %v", err)
	}
	cfg := config.Config{AgentID: "codex-test", UserID: "mark-test"}
	server, err := gatewaymcp.NewServerWithApprovals(cfg, cat, askEngine{}, stubBroker{}, stubExecutor{}, coord, auditor, clock)
	if err != nil {
		t.Fatalf("mcp.NewServerWithApprovals() error = %v", err)
	}

	args, err := json.Marshal(restartArgs(prodAccount))
	if err != nil {
		t.Fatalf("marshal args: %v", err)
	}
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{"elicitation":{}},"clientInfo":{"name":"accept-test","version":"v0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ecs.restart_service","arguments":` + string(args) + `}}`,
	}, "\n") + "\n"

	err = server.Run(context.Background(), &sdkmcp.IOTransport{
		Reader: io.NopCloser(strings.NewReader(input)),
		Writer: discard{},
	})
	if err != nil {
		t.Fatalf("Run() error = %v, want nil after a clean disconnect", err)
	}
	events := eventTypes(allEvents(t, store))
	if len(events) == 0 || events[len(events)-1] != "SESSION_CLOSED" {
		t.Fatalf("event types = %v, want SESSION_CLOSED last", events)
	}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }
func (discard) Close() error                { return nil }
