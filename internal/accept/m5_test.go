package accept_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	gatewayapproval "github.com/mm-camelcase/agentgate/internal/approval"
	"github.com/mm-camelcase/agentgate/internal/audit"
	"github.com/mm-camelcase/agentgate/internal/broker"
	"github.com/mm-camelcase/agentgate/internal/catalog"
	"github.com/mm-camelcase/agentgate/internal/config"
	"github.com/mm-camelcase/agentgate/internal/core"
	gatewaymcp "github.com/mm-camelcase/agentgate/internal/mcp"
	"github.com/mm-camelcase/agentgate/internal/policy"
	"github.com/mm-camelcase/agentgate/internal/store/sqlite"
)

const (
	prodAccount = "222222222222"
	// Mutating and destructive calls in this suite name prodAccount, so the
	// mutate role lives there (see readonlyRoleARN in m4_test.go).
	mutateRoleARN = "arn:aws:iam::" + prodAccount + ":role/awsgw-mutate"
)

type m5Executor struct {
	mu    sync.Mutex
	calls []core.Invocation
}

func (e *m5Executor) Execute(_ context.Context, inv core.Invocation, _ aws.CredentialsProvider) (core.ExecResult, error) {
	e.mu.Lock()
	e.calls = append(e.calls, inv)
	e.mu.Unlock()

	raw, err := json.Marshal(map[string]any{
		"ok":          true,
		"tool":        inv.Tool.Tool,
		"args_digest": inv.ArgsDigest,
	})
	if err != nil {
		return core.ExecResult{}, err
	}
	return core.ExecResult{Output: raw, OutputBytes: len(raw)}, nil
}

func (e *m5Executor) count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.calls)
}

type m5Options struct {
	clientOptions *sdkmcp.ClientOptions
	// mutateRoleARN overrides the default mutate role; assumedAccount is
	// passed to the fake STS (see fakeSTS).
	mutateRoleARN  string
	assumedAccount string
	// watchStore, when set, wraps the store the approval coordinator uses.
	watchStore func(core.Store) core.Store
}

type m5Harness struct {
	store         *sqlite.Store
	dbPath        string
	clientSession *sdkmcp.ClientSession
	serverSession *gatewaymcp.Session
	coord         *gatewayapproval.Coordinator
	executor      *m5Executor
	sts           *fakeSTS
	ticks         chan time.Time
	clock         *core.FakeClock
	closed        bool
}

// m5Gateway is everything behind a transport. newM5Harness puts an in-memory
// stdio-style session in front of it, newM6Harness an HTTP server.
type m5Gateway struct {
	cfg      config.Config
	store    *sqlite.Store
	dbPath   string
	catalog  *catalog.Catalog
	engine   *policy.Engine
	broker   *broker.Broker
	auditor  *audit.Auditor
	coord    *gatewayapproval.Coordinator
	executor *m5Executor
	sts      *fakeSTS
	ticks    chan time.Time
	clock    *core.FakeClock
}

func newM5Gateway(t *testing.T, opts m5Options) *m5Gateway {
	t.Helper()

	store, dbPath := newStore(t)
	clock := core.NewFakeClock(time.Date(2026, 7, 12, 16, 0, 0, 0, time.UTC), 0)
	auditor := audit.NewAuditor(store, clock)

	cat, err := catalog.New()
	if err != nil {
		t.Fatalf("catalog.New() error = %v", err)
	}
	if err := cat.Load(seedToolsDir(t)); err != nil {
		t.Fatalf("Catalog.Load() error = %v", err)
	}
	engine, err := policy.New(filepath.Join(repoRoot(t), "policies"), policy.Data{})
	if err != nil {
		t.Fatalf("policy.New() error = %v", err)
	}
	mutateRole := opts.mutateRoleARN
	if mutateRole == "" {
		mutateRole = mutateRoleARN
	}
	stsFake := &fakeSTS{assumedAccount: opts.assumedAccount}
	gatewayBroker, err := broker.NewWithRoles(stsFake, cat, auditor, readonlyRoleARN, mutateRole, "")
	if err != nil {
		t.Fatalf("broker.NewWithRoles() error = %v", err)
	}
	ticks := make(chan time.Time, 10)
	var approvalStore core.Store = store
	if opts.watchStore != nil {
		approvalStore = opts.watchStore(store)
	}
	coord, err := gatewayapproval.New(approvalStore, clock, gatewayapproval.Options{
		UserID:       "mark-test",
		TTL:          15 * time.Minute,
		PollInterval: time.Millisecond,
		Ticks:        ticks,
	})
	if err != nil {
		t.Fatalf("approval.New() error = %v", err)
	}
	executor := &m5Executor{}
	cfg := config.Config{
		DataDir:                t.TempDir(),
		LogLevel:               "error",
		AgentID:                "claude-code-test",
		UserID:                 "mark-test",
		ToolsDir:               seedToolsDir(t),
		PoliciesDir:            filepath.Join(repoRoot(t), "policies"),
		ApprovalTTLSeconds:     900,
		ApprovalPollIntervalMS: 1,
		Accounts: map[string]config.AccountConfig{
			devAccount:  {Env: "dev"},
			prodAccount: {Env: "prod"},
		},
		AWS: config.AWSConfig{
			ReadonlyRoleARN: readonlyRoleARN,
			MutateRoleARN:   mutateRole,
			STSRegion:       "eu-west-1",
		},
	}
	return &m5Gateway{
		cfg:      cfg,
		store:    store,
		dbPath:   dbPath,
		catalog:  cat,
		engine:   engine,
		broker:   gatewayBroker,
		auditor:  auditor,
		coord:    coord,
		executor: executor,
		sts:      stsFake,
		ticks:    ticks,
		clock:    clock,
	}
}

func newM5Harness(t *testing.T, opts m5Options) *m5Harness {
	t.Helper()

	ctx := context.Background()
	g := newM5Gateway(t, opts)
	server, err := gatewaymcp.NewServerWithApprovals(g.cfg, g.catalog, g.engine, g.broker, g.executor, g.coord, g.auditor, g.clock)
	if err != nil {
		t.Fatalf("mcp.NewServerWithApprovals() error = %v", err)
	}

	serverTransport, clientTransport := sdkmcp.NewInMemoryTransports()
	serverSession, err := server.Connect(ctx, serverTransport)
	if err != nil {
		t.Fatalf("server.Connect() error = %v", err)
	}
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "accept-test", Version: "v0"}, opts.clientOptions)
	clientSession, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("client.Connect() error = %v", err)
	}

	h := &m5Harness{
		store:         g.store,
		dbPath:        g.dbPath,
		clientSession: clientSession,
		serverSession: serverSession,
		coord:         g.coord,
		executor:      g.executor,
		sts:           g.sts,
		ticks:         g.ticks,
		clock:         g.clock,
	}
	t.Cleanup(func() { h.close(t) })
	return h
}

func (h *m5Harness) close(t *testing.T) {
	t.Helper()
	if h.closed {
		return
	}
	h.closed = true
	if h.clientSession != nil {
		if err := h.clientSession.Close(); err != nil {
			t.Errorf("clientSession.Close() error = %v", err)
		}
	}
	if h.serverSession != nil {
		err := h.serverSession.Wait(context.Background())
		if err != nil && !strings.Contains(err.Error(), "connection closed") && !strings.Contains(err.Error(), "closed pipe") {
			t.Errorf("serverSession.Wait() error = %v", err)
		}
	}
}

type asyncToolResult struct {
	result *sdkmcp.CallToolResult
	err    error
}

func (h *m5Harness) callAsync(name string, args map[string]any) <-chan asyncToolResult {
	ch := make(chan asyncToolResult, 1)
	go func() {
		result, err := h.clientSession.CallTool(context.Background(), &sdkmcp.CallToolParams{Name: name, Arguments: args})
		ch <- asyncToolResult{result: result, err: err}
	}()
	return ch
}

func (h *m5Harness) pendingApproval(t *testing.T) core.Approval {
	t.Helper()
	for i := 0; i < 10000; i++ {
		approvals, err := h.store.ListApprovals(context.Background(), string(core.ApprovalStatusPending), 10)
		if err != nil {
			t.Fatalf("ListApprovals() error = %v", err)
		}
		if len(approvals) > 0 {
			return approvals[len(approvals)-1]
		}
		runtime.Gosched()
	}
	t.Fatal("approval did not become pending")
	return core.Approval{}
}

func receiveToolResult(t *testing.T, ch <-chan asyncToolResult) *sdkmcp.CallToolResult {
	t.Helper()
	select {
	case got := <-ch:
		if got.err != nil {
			t.Fatalf("CallTool() error = %v", got.err)
		}
		return got.result
	case <-time.After(5 * time.Second):
		t.Fatal("CallTool() did not finish")
	}
	return nil
}

func restartArgs(account string) map[string]any {
	return map[string]any{
		"account": account,
		"region":  "eu-west-1",
		"cluster": "prod-cluster",
		"service": "api",
	}
}

func TestM5ParkAndApproveViaStore(t *testing.T) {
	t.Parallel()

	h := newM5Harness(t, m5Options{})
	ch := h.callAsync("ecs.restart_service", restartArgs(prodAccount))
	approval := h.pendingApproval(t)

	if approval.Channel != core.ApprovalChannelInBand || approval.ArgsDigest == "" {
		t.Fatalf("approval = %#v, want in_band with args digest", approval)
	}
	if strings.Contains(string(approval.ArgsCanonical), fakeAccessKeyID) {
		t.Fatal("approval args contain credential material")
	}
	if _, err := h.coord.Resolve(context.Background(), approval.ApprovalID, core.ApprovalStatusApproved, "ok", ""); err != nil {
		t.Fatalf("Resolve(approved) error = %v", err)
	}
	h.ticks <- time.Now()

	result := receiveToolResult(t, ch)
	if result.IsError {
		t.Fatalf("CallTool() IsError: %s", callText(result))
	}
	if h.executor.count() != 1 {
		t.Fatalf("executor calls = %d, want 1", h.executor.count())
	}
	events := eventsForTool(t, h.store, "ecs.restart_service", "APPROVAL_PENDING")
	want := []string{"REQUEST_RECEIVED", "DECISION", "APPROVAL_PENDING", "APPROVAL_RESOLVED", "CREDENTIAL_ISSUED", "EXECUTION_STARTED", "EXECUTION_COMPLETED"}
	if fmt.Sprint(eventTypes(events)) != fmt.Sprint(want) {
		t.Fatalf("event types = %v, want %v", eventTypes(events), want)
	}
	if events[4].Subject["role_arn"] != mutateRoleARN {
		t.Fatalf("CREDENTIAL_ISSUED subject = %#v, want mutate role", events[4].Subject)
	}
	if _, ok := events[2].Payload["args"]; ok {
		t.Fatalf("APPROVAL_PENDING payload = %#v, must not include raw args", events[2].Payload)
	}
}

func TestM5Deny(t *testing.T) {
	t.Parallel()

	h := newM5Harness(t, m5Options{})
	ch := h.callAsync("ecs.restart_service", restartArgs(prodAccount))
	approval := h.pendingApproval(t)
	if _, err := h.coord.Resolve(context.Background(), approval.ApprovalID, core.ApprovalStatusDenied, "too risky", ""); err != nil {
		t.Fatalf("Resolve(denied) error = %v", err)
	}
	h.ticks <- time.Now()

	result := receiveToolResult(t, ch)
	if !result.IsError || callText(result) != stoppedBeforeRun("approval_denied") {
		t.Fatalf("CallTool() = IsError %v text %q, want approval_denied only", result.IsError, callText(result))
	}
	if h.executor.count() != 0 {
		t.Fatalf("executor calls = %d, want 0", h.executor.count())
	}
	events := eventsForTool(t, h.store, "ecs.restart_service", "APPROVAL_RESOLVED")
	resolved := events[len(events)-1]
	if resolved.Payload["resolved_by"] != "mark-test" || resolved.Payload["resolution_reason"] != "too risky" {
		t.Fatalf("APPROVAL_RESOLVED payload = %#v", resolved.Payload)
	}
}

func TestM5Expiry(t *testing.T) {
	t.Parallel()

	h := newM5Harness(t, m5Options{})
	ch := h.callAsync("ecs.restart_service", restartArgs(prodAccount))
	approval := h.pendingApproval(t)
	h.clock.Set(approval.ExpiresAt.Add(time.Second))
	h.ticks <- time.Now()

	result := receiveToolResult(t, ch)
	if !result.IsError || callText(result) != stoppedBeforeRun("approval_expired") {
		t.Fatalf("CallTool() = IsError %v text %q, want approval_expired", result.IsError, callText(result))
	}
	stored, ok, err := h.store.GetApproval(context.Background(), approval.ApprovalID)
	if err != nil || !ok {
		t.Fatalf("GetApproval() = ok %v err %v", ok, err)
	}
	if stored.Status != core.ApprovalStatusExpired {
		t.Fatalf("approval status = %s, want expired", stored.Status)
	}
	events := eventsForTool(t, h.store, "ecs.restart_service", "APPROVAL_EXPIRED")
	if events[len(events)-1].EventType != "APPROVAL_EXPIRED" {
		t.Fatalf("events = %v, want APPROVAL_EXPIRED", eventTypes(events))
	}
}

func TestM5TOCTOUGuard(t *testing.T) {
	t.Parallel()

	parked := make(chan struct{})
	h := newM5Harness(t, m5Options{watchStore: func(store core.Store) core.Store {
		return &parkWatcher{Store: store, parked: parked}
	}})
	ch := h.callAsync("ecs.restart_service", restartArgs(prodAccount))
	approval := h.pendingApproval(t)
	// The row is visible before the gateway starts to wait for it. Approving in
	// that gap lets the gateway run at once, before the row is corrupted. After
	// its first pending read it leaves the database alone until the next tick.
	waitFor(t, parked, "the gateway did not start waiting for the approval")
	if _, err := h.coord.Resolve(context.Background(), approval.ApprovalID, core.ApprovalStatusApproved, "ok", ""); err != nil {
		t.Fatalf("Resolve(approved) error = %v", err)
	}
	db := openRawDB(t, h.dbPath)
	defer db.Close()
	if _, err := db.ExecContext(context.Background(), `UPDATE approvals SET args_canonical = ? WHERE approval_id = ?`,
		`{"account":"222222222222","cluster":"prod-cluster","region":"eu-west-1","service":"api-corrupt"}`, approval.ApprovalID); err != nil {
		t.Fatalf("corrupt approval args: %v", err)
	}
	h.ticks <- time.Now()

	result := receiveToolResult(t, ch)
	if !result.IsError || callText(result) != stoppedBeforeRun("frozen_args_mismatch") {
		t.Fatalf("CallTool() = IsError %v text %q, want frozen_args_mismatch", result.IsError, callText(result))
	}
	if h.executor.count() != 0 {
		t.Fatalf("executor calls = %d, want 0", h.executor.count())
	}
}

func TestM5TransitionGuard(t *testing.T) {
	t.Parallel()

	h := newM5Harness(t, m5Options{})
	ch := h.callAsync("ecs.restart_service", restartArgs(prodAccount))
	approval := h.pendingApproval(t)
	if _, err := h.coord.Resolve(context.Background(), approval.ApprovalID, core.ApprovalStatusApproved, "ok", ""); err != nil {
		t.Fatalf("Resolve(approved) error = %v", err)
	}
	if _, err := h.coord.Resolve(context.Background(), approval.ApprovalID, core.ApprovalStatusDenied, "second", ""); !errors.Is(err, core.ErrApprovalConflict) {
		t.Fatalf("second Resolve() error = %v, want conflict", err)
	}
	h.ticks <- time.Now()
	_ = receiveToolResult(t, ch)

	stored, ok, err := h.store.GetApproval(context.Background(), approval.ApprovalID)
	if err != nil || !ok {
		t.Fatalf("GetApproval() = ok %v err %v", ok, err)
	}
	if stored.Status != core.ApprovalStatusApproved {
		t.Fatalf("approval status = %s, want approved", stored.Status)
	}
	count := 0
	for _, event := range eventsForTool(t, h.store, "ecs.restart_service", "APPROVAL_PENDING") {
		if event.EventType == "APPROVAL_RESOLVED" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("APPROVAL_RESOLVED count = %d, want 1", count)
	}
}

func TestM5OutOfBandNeverElicits(t *testing.T) {
	t.Parallel()

	var elicited atomic.Int32
	h := newM5Harness(t, m5Options{clientOptions: &sdkmcp.ClientOptions{
		ElicitationHandler: func(context.Context, *sdkmcp.ElicitRequest) (*sdkmcp.ElicitResult, error) {
			elicited.Add(1)
			return &sdkmcp.ElicitResult{Action: "accept"}, nil
		},
	}})
	ch := h.callAsync("cloudformation.update_stack", map[string]any{
		"account":      prodAccount,
		"region":       "eu-west-1",
		"stack_name":   "demo",
		"template_url": "https://s3.amazonaws.com/example/template.yaml",
	})
	approval := h.pendingApproval(t)
	if approval.Channel != core.ApprovalChannelOutOfBand {
		t.Fatalf("approval channel = %s, want out_of_band", approval.Channel)
	}
	if got := elicited.Load(); got != 0 {
		t.Fatalf("elicitation calls = %d, want 0", got)
	}
	if _, err := h.coord.Resolve(context.Background(), approval.ApprovalID, core.ApprovalStatusApproved, "ok", ""); err != nil {
		t.Fatalf("Resolve(approved) error = %v", err)
	}
	h.ticks <- time.Now()
	result := receiveToolResult(t, ch)
	if result.IsError {
		t.Fatalf("CallTool() IsError: %s", callText(result))
	}
}

func TestM5InBandElicitationRoundTrip(t *testing.T) {
	t.Parallel()

	var messageSeen atomic.Value
	h := newM5Harness(t, m5Options{clientOptions: &sdkmcp.ClientOptions{
		ElicitationHandler: func(_ context.Context, req *sdkmcp.ElicitRequest) (*sdkmcp.ElicitResult, error) {
			messageSeen.Store(req.Params.Message)
			return &sdkmcp.ElicitResult{
				Action:  "accept",
				Content: map[string]any{"reason": "looks safe"},
			}, nil
		},
	}})
	result, err := h.clientSession.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "ecs.restart_service",
		Arguments: restartArgs(prodAccount),
	})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	if result.IsError {
		t.Fatalf("CallTool() IsError: %s", callText(result))
	}
	message := messageSeen.Load().(string)
	if !strings.HasPrefix(message, "Approve ecs.restart_service v") {
		t.Fatalf("elicitation message = %q, want the tool on the first line", message)
	}
	if !strings.Contains(message, ` service="api"`) {
		t.Fatalf("elicitation message = %q, want frozen args on the args line", message)
	}
	if lines := strings.Count(message, "\n") + 1; lines != 3 {
		t.Fatalf("elicitation message has %d lines, want 3: %q", lines, message)
	}
	approvals, err := h.store.ListApprovals(context.Background(), string(core.ApprovalStatusApproved), 10)
	if err != nil {
		t.Fatalf("ListApprovals(approved) error = %v", err)
	}
	if len(approvals) != 1 || approvals[0].PresentedDigest == "" {
		t.Fatalf("approved approvals = %#v, want presented digest", approvals)
	}
}

// openPrompt is a client that shows the approval prompt and never answers it.
type openPrompt struct {
	opened    chan struct{}
	withdrawn chan struct{}
	released  chan struct{}
	release   func()
}

func newOpenPrompt() *openPrompt {
	p := &openPrompt{
		opened:    make(chan struct{}),
		withdrawn: make(chan struct{}),
		released:  make(chan struct{}),
	}
	p.release = sync.OnceFunc(func() { close(p.released) })
	return p
}

func (p *openPrompt) handle(ctx context.Context, _ *sdkmcp.ElicitRequest) (*sdkmcp.ElicitResult, error) {
	close(p.opened)
	select {
	case <-ctx.Done():
		close(p.withdrawn)
		return nil, ctx.Err()
	case <-p.released:
		return &sdkmcp.ElicitResult{Action: "cancel"}, nil
	}
}

func (p *openPrompt) wait(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("approval prompt was not %s", what)
	}
}

func TestM5UnansweredPromptExpires(t *testing.T) {
	t.Parallel()

	prompt := newOpenPrompt()
	h := newM5Harness(t, m5Options{clientOptions: &sdkmcp.ClientOptions{ElicitationHandler: prompt.handle}})
	t.Cleanup(prompt.release)

	ch := h.callAsync("ecs.restart_service", restartArgs(prodAccount))
	prompt.wait(t, prompt.opened, "opened")
	approval := h.pendingApproval(t)
	h.clock.Set(approval.ExpiresAt.Add(time.Second))
	h.ticks <- time.Now()

	result := receiveToolResult(t, ch)
	if !result.IsError || callText(result) != stoppedBeforeRun("approval_expired") {
		t.Fatalf("CallTool() = IsError %v text %q, want approval_expired", result.IsError, callText(result))
	}
	prompt.wait(t, prompt.withdrawn, "withdrawn")
	if h.executor.count() != 0 {
		t.Fatalf("executor calls = %d, want 0", h.executor.count())
	}
	events := eventsForTool(t, h.store, "ecs.restart_service", "APPROVAL_PENDING")
	want := []string{"REQUEST_RECEIVED", "DECISION", "APPROVAL_PENDING", "APPROVAL_EXPIRED"}
	if fmt.Sprint(eventTypes(events)) != fmt.Sprint(want) {
		t.Fatalf("event types = %v, want %v", eventTypes(events), want)
	}
}

func TestM5CLIDecisionEndsAnOpenPrompt(t *testing.T) {
	t.Parallel()

	prompt := newOpenPrompt()
	h := newM5Harness(t, m5Options{clientOptions: &sdkmcp.ClientOptions{ElicitationHandler: prompt.handle}})
	t.Cleanup(prompt.release)

	ch := h.callAsync("ecs.restart_service", restartArgs(prodAccount))
	prompt.wait(t, prompt.opened, "opened")
	approval := h.pendingApproval(t)
	if _, err := h.coord.Resolve(context.Background(), approval.ApprovalID, core.ApprovalStatusApproved, "ok", ""); err != nil {
		t.Fatalf("Resolve(approved) error = %v", err)
	}
	h.ticks <- time.Now()

	result := receiveToolResult(t, ch)
	if result.IsError {
		t.Fatalf("CallTool() IsError: %s", callText(result))
	}
	prompt.wait(t, prompt.withdrawn, "withdrawn")
	if h.executor.count() != 1 {
		t.Fatalf("executor calls = %d, want 1", h.executor.count())
	}
}

func TestM5ReadonlyPathUntouched(t *testing.T) {
	t.Parallel()

	h := newM5Harness(t, m5Options{})
	result, err := h.clientSession.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "ec2.describe_instances",
		Arguments: map[string]any{"account": devAccount, "region": "eu-west-1"},
	})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	if result.IsError {
		t.Fatalf("CallTool() IsError: %s", callText(result))
	}
	approvals, err := h.store.ListApprovals(context.Background(), "", 10)
	if err != nil {
		t.Fatalf("ListApprovals() error = %v", err)
	}
	if len(approvals) != 0 {
		t.Fatalf("approvals = %#v, want none for read_only allow", approvals)
	}
}

func TestM5CreateApprovalAuditSameTransaction(t *testing.T) {
	t.Parallel()

	store, _ := newStore(t)
	now := time.Date(2026, 7, 12, 17, 0, 0, 0, time.UTC)
	args := json.RawMessage(`{"account":"222222222222"}`)
	canonical, err := audit.CanonicalJSONRaw(args)
	if err != nil {
		t.Fatalf("canonical args: %v", err)
	}
	digest, err := audit.PayloadDigestRaw(canonical)
	if err != nil {
		t.Fatalf("digest args: %v", err)
	}
	approval := core.Approval{
		ApprovalID:    "01M5SAME_TRANSACTION0000000",
		SessionID:     "01M5SESSION00000000000000",
		Tool:          "ecs.restart_service",
		ToolVersion:   1,
		ArgsCanonical: canonical,
		ArgsDigest:    digest,
		Target:        core.PolicyTarget{Account: prodAccount, Region: "eu-west-1", Env: "prod"},
		Decision:      core.Decision{Effect: core.DecisionRequireApproval, ReasonClass: "risk_class_gate"},
		Channel:       core.ApprovalChannelInBand,
		Status:        core.ApprovalStatusPending,
		RequestedAt:   now,
		ExpiresAt:     now.Add(15 * time.Minute),
	}
	err = store.CreateApproval(context.Background(), approval, core.AuditEvent{
		EventID:    "01M5BADAUDIT0000000000000",
		EventType:  "APPROVAL_PENDING",
		OccurredAt: now,
		ActorKind:  "invalid",
		ActorID:    "",
		Subject:    map[string]any{"tool": approval.Tool},
		Payload:    map[string]any{"args_digest": approval.ArgsDigest},
	})
	if err == nil {
		t.Fatal("CreateApproval() error = nil, want audit validation failure")
	}
	if _, ok, getErr := store.GetApproval(context.Background(), approval.ApprovalID); getErr != nil || ok {
		t.Fatalf("GetApproval() = ok %v err %v, want no row after rollback", ok, getErr)
	}
}

func TestM5CLIContractsPreparedDB(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dataDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "awsgw.yaml")
	if err := os.WriteFile(cfgPath, []byte("data_dir: "+dataDir+"\nlog_level: error\nuser_id: cli-user\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	store, err := sqlite.Open(ctx, filepath.Join(dataDir, "awsgw.db"))
	if err != nil {
		t.Fatalf("sqlite.Open() error = %v", err)
	}
	now := time.Now().UTC()
	createApprovalFixture(t, store, "01M5CLIPENDING000000000000", now, now.Add(15*time.Minute))
	createApprovalFixture(t, store, "01M5CLIEXPIRED000000000000", now.Add(-30*time.Minute), now.Add(-15*time.Minute))
	if err := store.Close(); err != nil {
		t.Fatalf("store.Close() error = %v", err)
	}

	list := runAgentgate(t, cfgPath, "approvals", "list")
	if !strings.Contains(list.stdout, "01M5CLIPENDING000000000000") {
		t.Fatalf("approvals list stdout = %q, want pending id", list.stdout)
	}
	if strings.Contains(list.stdout, "01M5CLIEXPIRED000000000000") {
		t.Fatalf("approvals list stdout = %q, expired id should be settled and hidden", list.stdout)
	}

	show := runAgentgate(t, cfgPath, "approvals", "show", "01M5CLIPENDING000000000000")
	if !strings.Contains(show.stdout, `"service":"api"`) {
		t.Fatalf("approvals show stdout = %q, want frozen args", show.stdout)
	}

	approved := runAgentgate(t, cfgPath, "approvals", "approve", "01M5CLIPENDING000000000000", "--reason", "ok")
	if !strings.Contains(approved.stdout, "approved 01M5CLIPENDING000000000000") {
		t.Fatalf("approvals approve stdout = %q", approved.stdout)
	}
	deniedAgain := runAgentgateAllowError(t, cfgPath, "approvals", "deny", "01M5CLIPENDING000000000000", "--reason", "no")
	if deniedAgain.err == nil || !strings.Contains(deniedAgain.stderr, "already resolved") {
		t.Fatalf("second deny err = %v stderr = %q", deniedAgain.err, deniedAgain.stderr)
	}

	store, err = sqlite.Open(ctx, filepath.Join(dataDir, "awsgw.db"))
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	defer store.Close()
	expired, ok, err := store.GetApproval(ctx, "01M5CLIEXPIRED000000000000")
	if err != nil || !ok {
		t.Fatalf("GetApproval(expired) = ok %v err %v", ok, err)
	}
	if expired.Status != core.ApprovalStatusExpired {
		t.Fatalf("expired status = %s, want expired", expired.Status)
	}
}

func createApprovalFixture(t *testing.T, store *sqlite.Store, id string, requestedAt, expiresAt time.Time) {
	t.Helper()
	args := json.RawMessage(`{"account":"222222222222","cluster":"prod-cluster","region":"eu-west-1","service":"api"}`)
	canonical, err := audit.CanonicalJSONRaw(args)
	if err != nil {
		t.Fatalf("canonical args: %v", err)
	}
	digest, err := audit.PayloadDigestRaw(canonical)
	if err != nil {
		t.Fatalf("digest args: %v", err)
	}
	approval := core.Approval{
		ApprovalID:    id,
		SessionID:     "01M5CLISID000000000000000",
		Tool:          "ecs.restart_service",
		ToolVersion:   1,
		ArgsCanonical: canonical,
		ArgsDigest:    digest,
		Target:        core.PolicyTarget{Account: prodAccount, Region: "eu-west-1", Env: "prod"},
		Decision: core.Decision{
			Effect:      core.DecisionRequireApproval,
			ReasonClass: "risk_class_gate",
			Obligations: core.DecisionObligations{
				ApprovalChannel: string(core.ApprovalChannelInBand),
			},
			PolicyBundleHash: strings.Repeat("a", 64),
		},
		Channel:     core.ApprovalChannelInBand,
		Status:      core.ApprovalStatusPending,
		RequestedAt: requestedAt,
		ExpiresAt:   expiresAt,
	}
	err = store.CreateApproval(context.Background(), approval, core.AuditEvent{
		EventID:       id + "EVENT",
		EventType:     "APPROVAL_PENDING",
		OccurredAt:    requestedAt,
		CorrelationID: id,
		SessionID:     approval.SessionID,
		ActorKind:     core.ActorKindSystem,
		ActorID:       "awsgw",
		Subject: map[string]any{
			"tool":         approval.Tool,
			"tool_version": approval.ToolVersion,
			"approval_id":  approval.ApprovalID,
			"channel":      string(approval.Channel),
		},
		Payload: map[string]any{
			"args_digest": approval.ArgsDigest,
			"expires_at":  approval.ExpiresAt.UTC().Format(time.RFC3339Nano),
			"target": map[string]any{
				"account": approval.Target.Account,
				"region":  approval.Target.Region,
				"env":     approval.Target.Env,
			},
		},
	})
	if err != nil {
		t.Fatalf("CreateApproval(%s) error = %v", id, err)
	}
}

type commandResult struct {
	stdout string
	stderr string
	err    error
}

func runAgentgate(t *testing.T, cfgPath string, args ...string) commandResult {
	t.Helper()
	result := runAgentgateAllowError(t, cfgPath, args...)
	if result.err != nil {
		t.Fatalf("agentgate %v error = %v stdout = %q stderr = %q", args, result.err, result.stdout, result.stderr)
	}
	return result
}

func runAgentgateAllowError(t *testing.T, cfgPath string, args ...string) commandResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	fullArgs := append([]string{"run", "./cmd/agentgate", "--config", cfgPath}, args...)
	cmd := exec.CommandContext(ctx, "go", fullArgs...)
	cmd.Dir = repoRoot(t)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return commandResult{stdout: stdout.String(), stderr: stderr.String(), err: err}
}
