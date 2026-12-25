package accept_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	logstypes "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mm-camelcase/agentgate/internal/audit"
	"github.com/mm-camelcase/agentgate/internal/broker"
	"github.com/mm-camelcase/agentgate/internal/catalog"
	"github.com/mm-camelcase/agentgate/internal/config"
	"github.com/mm-camelcase/agentgate/internal/core"
	gatewayexec "github.com/mm-camelcase/agentgate/internal/exec"
	gatewaymcp "github.com/mm-camelcase/agentgate/internal/mcp"
	"github.com/mm-camelcase/agentgate/internal/policy"
)

// Fake credential material: obviously fake, and scanned for in every trail
// (security rule 1 applies to fixtures too).
const (
	fakeAccessKeyID = "TESTFAKEKEYID000000"
	fakeSecretKey   = "TESTFAKESECRETKEY0000000000000000"
	fakeSession     = "TESTFAKESESSIONTOKEN00000000"
	// The broker only assumes a role that lives in the invocation's target
	// account, so each fixture role lives in the account the suites target
	// with it: read-only calls name devAccount.
	readonlyRoleARN = "arn:aws:iam::" + devAccount + ":role/awsgw-readonly"
)

type fakeSTS struct {
	mu        sync.Mutex
	lastInput *sts.AssumeRoleInput
	calls     int
	err       error
	// assumedAccount overrides the account in the AssumedRoleUser ARN. Empty
	// means the account of the requested role, which is what real STS returns.
	assumedAccount string
}

func (f *fakeSTS) AssumeRole(_ context.Context, params *sts.AssumeRoleInput, _ ...func(*sts.Options)) (*sts.AssumeRoleOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.lastInput = params
	if f.err != nil {
		return nil, f.err
	}
	expiration := time.Now().Add(15 * time.Minute)
	return &sts.AssumeRoleOutput{
		AssumedRoleUser: &ststypes.AssumedRoleUser{
			Arn:           aws.String(fakeAssumedRoleARN(aws.ToString(params.RoleArn), aws.ToString(params.RoleSessionName), f.assumedAccount)),
			AssumedRoleId: aws.String("TESTFAKEROLEID:" + aws.ToString(params.RoleSessionName)),
		},
		Credentials: &ststypes.Credentials{
			AccessKeyId:     aws.String(fakeAccessKeyID),
			SecretAccessKey: aws.String(fakeSecretKey),
			SessionToken:    aws.String(fakeSession),
			Expiration:      &expiration,
		},
	}, nil
}

// fakeAssumedRoleARN mirrors the session ARN STS returns for an assumed role:
// arn:aws:sts::<account>:assumed-role/<role name>/<session name>.
func fakeAssumedRoleARN(roleARN, sessionName, accountOverride string) string {
	parsed, err := arn.Parse(roleARN)
	if err != nil {
		return ""
	}
	account := parsed.AccountID
	if accountOverride != "" {
		account = accountOverride
	}
	return "arn:" + parsed.Partition + ":sts::" + account + ":assumed-role/" + strings.TrimPrefix(parsed.Resource, "role/") + "/" + sessionName
}

func (f *fakeSTS) snapshot() (*sts.AssumeRoleInput, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastInput, f.calls
}

type fakeEC2 struct{}

func (fakeEC2) DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	return &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{
		Instances: []ec2types.Instance{
			{
				InstanceId:   aws.String("i-0aaa111122223333"),
				InstanceType: ec2types.InstanceTypeT3Micro,
				State:        &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
			},
			{
				InstanceId:   aws.String("i-0bbb444455556666"),
				InstanceType: ec2types.InstanceTypeT3Small,
				State:        &ec2types.InstanceState{Name: ec2types.InstanceStateNameStopped},
			},
		},
	}}}, nil
}

func (fakeEC2) RebootInstances(context.Context, *ec2.RebootInstancesInput, ...func(*ec2.Options)) (*ec2.RebootInstancesOutput, error) {
	return &ec2.RebootInstancesOutput{}, nil
}

type fakeIAM struct{}

func (fakeIAM) GetRole(context.Context, *iam.GetRoleInput, ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
	return &iam.GetRoleOutput{Role: &iamtypes.Role{
		RoleName:                 aws.String("demo"),
		Arn:                      aws.String("arn:aws:iam::123456789012:role/demo"),
		AssumeRolePolicyDocument: aws.String("statement referencing AKIAABCDEFGHIJKLMNOP inline"),
		Tags: []iamtypes.Tag{
			{Key: aws.String("password"), Value: aws.String("hunter2")},
			{Key: aws.String("team"), Value: aws.String("core")},
		},
	}}, nil
}

type fakeLogs struct {
	messages []string
	blockCtx bool
}

func (f fakeLogs) FilterLogEvents(ctx context.Context, _ *cloudwatchlogs.FilterLogEventsInput, _ ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.FilterLogEventsOutput, error) {
	if f.blockCtx {
		if _, ok := ctx.Deadline(); !ok {
			return nil, errors.New("expected a context deadline from tool constraints")
		}
		return nil, context.DeadlineExceeded
	}
	events := make([]logstypes.FilteredLogEvent, 0, len(f.messages))
	for i, message := range f.messages {
		events = append(events, logstypes.FilteredLogEvent{
			Message:       aws.String(message),
			LogStreamName: aws.String(fmt.Sprintf("stream-%d", i)),
			Timestamp:     aws.Int64(1750000000000),
		})
	}
	return &cloudwatchlogs.FilterLogEventsOutput{Events: events}, nil
}

type m4Options struct {
	toolsDir string
	clients  gatewayexec.Clients
	stsErr   error
}

type m4Harness struct {
	*m2Harness
	engine  *policy.Engine
	broker  *broker.Broker
	catalog *catalog.Catalog
	sts     *fakeSTS
	auditor *audit.Auditor
}

func newM4Harness(t *testing.T, opts m4Options) *m4Harness {
	t.Helper()

	ctx := context.Background()
	store, _ := newStore(t)
	clock := core.NewFakeClock(time.Date(2026, 7, 12, 14, 0, 0, 0, time.UTC), time.Millisecond)
	auditor := audit.NewAuditor(store, clock)

	toolsDir := opts.toolsDir
	if toolsDir == "" {
		toolsDir = seedToolsDir(t)
	}
	cat, err := catalog.New()
	if err != nil {
		t.Fatalf("catalog.New() error = %v", err)
	}
	if err := cat.Load(toolsDir); err != nil {
		t.Fatalf("Catalog.Load() error = %v", err)
	}
	engine, err := policy.New(filepath.Join(repoRoot(t), "policies"), policy.Data{})
	if err != nil {
		t.Fatalf("policy.New() error = %v", err)
	}

	stsFake := &fakeSTS{err: opts.stsErr}
	gatewayBroker, err := broker.New(stsFake, cat, auditor, readonlyRoleARN, "")
	if err != nil {
		t.Fatalf("broker.New() error = %v", err)
	}
	executor := gatewayexec.New(opts.clients, "eu-west-1", clock)

	cfg := config.Config{
		DataDir:     t.TempDir(),
		LogLevel:    "error",
		AgentID:     "claude-code-test",
		UserID:      "mark-test",
		ToolsDir:    toolsDir,
		PoliciesDir: filepath.Join(repoRoot(t), "policies"),
		Accounts:    map[string]config.AccountConfig{devAccount: {Env: "dev"}},
		AWS:         config.AWSConfig{ReadonlyRoleARN: readonlyRoleARN, STSRegion: "eu-west-1"},
	}
	server, err := gatewaymcp.NewServer(cfg, cat, engine, gatewayBroker, executor, auditor, clock)
	if err != nil {
		t.Fatalf("mcp.NewServer() error = %v", err)
	}

	serverTransport, clientTransport := sdkmcp.NewInMemoryTransports()
	serverSession, err := server.Connect(ctx, serverTransport)
	if err != nil {
		t.Fatalf("server.Connect() error = %v", err)
	}
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "accept-test", Version: "v0"}, nil)
	clientSession, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("client.Connect() error = %v", err)
	}

	h := &m4Harness{
		m2Harness: &m2Harness{store: store, clientSession: clientSession, serverSession: serverSession},
		engine:    engine,
		broker:    gatewayBroker,
		catalog:   cat,
		sts:       stsFake,
		auditor:   auditor,
	}
	t.Cleanup(func() { h.close(t) })
	return h
}

func (h *m4Harness) mustTool(t *testing.T, name string) core.ToolDef {
	t.Helper()
	tool, ok := h.catalog.Get(name, 1)
	if !ok {
		t.Fatalf("tool %s v1 not in catalogue", name)
	}
	return tool
}

func TestM4SessionPolicyIsTheIntersection(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newM4Harness(t, m4Options{})
	tool := h.mustTool(t, "s3.get_bucket_info")

	inv := core.Invocation{
		CorrelationID: "01TESTCORRELATIONM4AAAAAAA",
		SessionID:     "01TESTSESSIONM4AAAAAAAAAAA",
		Tool:          tool,
		Args:          json.RawMessage(`{"account":"123456789012","region":"us-west-2","bucket":"demo"}`),
		Target:        core.PolicyTarget{Account: devAccount, Region: "us-west-2", Env: "dev"},
	}
	decision := core.Decision{
		Effect:      core.DecisionAllow,
		ReasonClass: "ok",
		Obligations: core.DecisionObligations{CredentialTTLSeconds: 300, RestrictRegions: []string{"eu-west-1"}},
	}
	if _, err := h.broker.Credentials(ctx, inv, decision); err != nil {
		t.Fatalf("Credentials() error = %v", err)
	}

	input, calls := h.sts.snapshot()
	if calls != 1 || input == nil {
		t.Fatalf("AssumeRole calls = %d, want 1", calls)
	}
	if aws.ToString(input.RoleSessionName) != inv.CorrelationID {
		t.Fatalf("RoleSessionName = %q, want correlation ID", aws.ToString(input.RoleSessionName))
	}
	if aws.ToInt32(input.DurationSeconds) != 300 {
		t.Fatalf("DurationSeconds = %d, want 300", aws.ToInt32(input.DurationSeconds))
	}

	var doc map[string]any
	if err := json.Unmarshal([]byte(aws.ToString(input.Policy)), &doc); err != nil {
		t.Fatalf("parse session policy: %v", err)
	}
	statement := doc["Statement"].([]any)[0].(map[string]any)
	if fmt.Sprint(statement["Action"]) != fmt.Sprint([]any{"s3:GetBucketLocation", "s3:GetBucketVersioning"}) {
		t.Fatalf("Action = %v, want the tool's two declared permissions", statement["Action"])
	}
	if fmt.Sprint(statement["Resource"]) != fmt.Sprint([]any{"*"}) {
		t.Fatalf("Resource = %v, want tool resource_arns", statement["Resource"])
	}
	condition := statement["Condition"].(map[string]any)["StringEquals"].(map[string]any)
	if fmt.Sprint(condition["aws:RequestedRegion"]) != fmt.Sprint([]any{"eu-west-1"}) {
		t.Fatalf("region condition = %v, want restrict_regions to win", condition["aws:RequestedRegion"])
	}
}

func TestM4BrokerRefusesWidenedPermissions(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newM4Harness(t, m4Options{})
	tool := h.mustTool(t, "s3.get_bucket_info")

	widened := tool
	widenedBinding := *tool.Bindings.AWS
	widenedBinding.Permissions = append(append([]string(nil), widenedBinding.Permissions...), "s3:DeleteBucket")
	widened.Bindings.AWS = &widenedBinding

	_, err := h.broker.Credentials(ctx, core.Invocation{
		CorrelationID: "01TESTWIDENEDAAAAAAAAAAAAA",
		Tool:          widened,
		Target:        core.PolicyTarget{Region: "eu-west-1"},
	}, core.Decision{Effect: core.DecisionAllow, ReasonClass: "ok"})
	if err == nil || !strings.Contains(err.Error(), "not declared") {
		t.Fatalf("Credentials(widened) error = %v, want permission refusal", err)
	}
	if _, calls := h.sts.snapshot(); calls != 0 {
		t.Fatalf("AssumeRole calls = %d, want 0 (refused before STS)", calls)
	}
	for _, event := range allEvents(t, h.store) {
		if event.EventType == "CREDENTIAL_ISSUED" {
			t.Fatalf("unexpected CREDENTIAL_ISSUED after refusal")
		}
	}
}

func TestM4BrokerErrorAuditedThroughPipeline(t *testing.T) {
	t.Parallel()

	h := newM4Harness(t, m4Options{stsErr: errors.New("sts unavailable")})

	result, err := h.clientSession.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "ec2.describe_instances",
		Arguments: map[string]any{"account": devAccount, "region": "eu-west-1"},
	})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	if !result.IsError || !strings.Contains(callText(result), "broker_error") {
		t.Fatalf("CallTool() = IsError %v text %q, want broker_error only", result.IsError, callText(result))
	}
	events := eventsForTool(t, h.store, "ec2.describe_instances", "DECISION")
	got := eventTypes(events)
	want := []string{"REQUEST_RECEIVED", "DECISION", "EXECUTION_FAILED"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("event types = %v, want %v", got, want)
	}
	if events[2].Subject["error_class"] != "broker_error" {
		t.Fatalf("EXECUTION_FAILED subject = %#v, want broker_error", events[2].Subject)
	}
}

func TestM4TTLCap(t *testing.T) {
	t.Parallel()

	h := newM4Harness(t, m4Options{})
	tool := h.mustTool(t, "ec2.describe_instances")

	_, err := h.broker.Credentials(context.Background(), core.Invocation{
		CorrelationID: "01TESTTTLAAAAAAAAAAAAAAAAA",
		Tool:          tool,
		Target:        core.PolicyTarget{Region: "eu-west-1"},
	}, core.Decision{
		Effect:      core.DecisionAllow,
		ReasonClass: "ok",
		Obligations: core.DecisionObligations{CredentialTTLSeconds: 3600},
	})
	if err == nil || !strings.Contains(err.Error(), "cap") {
		t.Fatalf("Credentials(ttl 3600) error = %v, want cap refusal", err)
	}
	if _, calls := h.sts.snapshot(); calls != 0 {
		t.Fatalf("AssumeRole calls = %d, want 0", calls)
	}
}

func TestM4EndToEndReadOnlyAndHygiene(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newM4Harness(t, m4Options{clients: gatewayexec.Clients{
		EC2: func(aws.Config) gatewayexec.EC2API { return fakeEC2{} },
	}})

	result, err := h.clientSession.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "ec2.describe_instances",
		Arguments: map[string]any{"account": devAccount, "region": "eu-west-1"},
	})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	text := callText(result)
	if result.IsError || !strings.Contains(text, "i-0aaa111122223333") || !strings.Contains(text, "i-0bbb444455556666") {
		t.Fatalf("CallTool() = IsError %v text %q, want curated instances", result.IsError, text)
	}

	events := eventsForTool(t, h.store, "ec2.describe_instances", "DECISION")
	got := eventTypes(events)
	want := []string{"REQUEST_RECEIVED", "DECISION", "CREDENTIAL_ISSUED", "EXECUTION_STARTED", "EXECUTION_COMPLETED"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("event types = %v, want %v", got, want)
	}

	issued := events[2]
	if issued.Subject["role_arn"] != readonlyRoleARN {
		t.Fatalf("CREDENTIAL_ISSUED subject = %#v, want role_arn", issued.Subject)
	}
	if fmt.Sprint(issued.Subject["ttl_seconds"]) != "900" {
		t.Fatalf("CREDENTIAL_ISSUED ttl = %v, want 900 (baseline obligation)", issued.Subject["ttl_seconds"])
	}
	tool := h.mustTool(t, "ec2.describe_instances")
	expectedDoc := broker.SessionPolicyDocument(tool, core.Decision{
		Effect:      core.DecisionAllow,
		ReasonClass: "ok",
		Obligations: core.DecisionObligations{CredentialTTLSeconds: 900},
	}, core.PolicyTarget{Account: devAccount, Region: "eu-west-1", Env: "dev"})
	canonical, err := audit.CanonicalJSON(expectedDoc)
	if err != nil {
		t.Fatalf("canonical session policy: %v", err)
	}
	expectedDigest, err := audit.PayloadDigestRaw(canonical)
	if err != nil {
		t.Fatalf("digest session policy: %v", err)
	}
	if issued.Subject["scope_digest"] != expectedDigest {
		t.Fatalf("scope_digest = %v, want recomputed %s", issued.Subject["scope_digest"], expectedDigest)
	}

	// Rule 1: nothing in the audit trail or the MCP result carries the fake
	// credential material.
	trail, err := json.Marshal(allEvents(t, h.store))
	if err != nil {
		t.Fatalf("marshal trail: %v", err)
	}
	for _, secret := range []string{fakeAccessKeyID, fakeSecretKey, fakeSession} {
		if strings.Contains(string(trail), secret) {
			t.Fatalf("audit trail contains credential material %q", secret)
		}
		if strings.Contains(text, secret) {
			t.Fatalf("MCP result contains credential material %q", secret)
		}
	}

	verify, err := h.store.Verify(ctx, 1)
	if err != nil || !verify.OK {
		t.Fatalf("Verify() = %#v err %v, want OK", verify, err)
	}
}

func TestM4Redaction(t *testing.T) {
	t.Parallel()

	h := newM4Harness(t, m4Options{clients: gatewayexec.Clients{
		IAM: func(aws.Config) gatewayexec.IAMAPI { return fakeIAM{} },
	}})

	result, err := h.clientSession.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "iam.get_role",
		Arguments: map[string]any{"account": devAccount, "role_name": "demo"},
	})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	text := callText(result)
	if result.IsError {
		t.Fatalf("CallTool() IsError: %s", text)
	}
	if strings.Contains(text, "hunter2") || strings.Contains(text, "AKIAABCDEFGHIJKLMNOP") {
		t.Fatalf("output leaked secret material: %q", text)
	}
	if strings.Count(text, "[REDACTED]") < 2 {
		t.Fatalf("output = %q, want both key-based and pattern-based redaction", text)
	}

	events := eventsForTool(t, h.store, "iam.get_role", "EXECUTION_COMPLETED")
	completed := events[len(events)-1]
	digest, err := audit.PayloadDigestRaw([]byte(text))
	if err != nil {
		t.Fatalf("digest output: %v", err)
	}
	if completed.Payload["output_digest"] != digest {
		t.Fatalf("output_digest = %v, want digest of the redacted bytes %s", completed.Payload["output_digest"], digest)
	}
}

func TestM4SizeCap(t *testing.T) {
	t.Parallel()

	toolsDir := writeToolsDir(t, map[string]string{
		"logs.tail.yaml": cappedLogsTailYAML,
	})
	big := make([]string, 60)
	for i := range big {
		big[i] = strings.Repeat("x", 50)
	}
	h := newM4Harness(t, m4Options{toolsDir: toolsDir, clients: gatewayexec.Clients{
		Logs: func(aws.Config) gatewayexec.LogsAPI { return fakeLogs{messages: big} },
	}})

	result, err := h.clientSession.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "logs.tail",
		Arguments: map[string]any{"account": devAccount, "region": "eu-west-1", "log_group": "/demo"},
	})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	text := callText(result)
	if result.IsError || !strings.Contains(text, `"truncated":true`) {
		t.Fatalf("CallTool() = IsError %v text %q, want truncated result", result.IsError, text)
	}
	if len(text) > 1024 {
		t.Fatalf("output length = %d, want <= max_bytes 1024", len(text))
	}
	events := eventsForTool(t, h.store, "logs.tail", "EXECUTION_COMPLETED")
	completed := events[len(events)-1]
	if fmt.Sprint(completed.Payload["output_bytes"]) != fmt.Sprint(len(text)) {
		t.Fatalf("output_bytes = %v, want %d", completed.Payload["output_bytes"], len(text))
	}
}

func TestM4Timeout(t *testing.T) {
	t.Parallel()

	h := newM4Harness(t, m4Options{clients: gatewayexec.Clients{
		Logs: func(aws.Config) gatewayexec.LogsAPI { return fakeLogs{blockCtx: true} },
	}})

	result, err := h.clientSession.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "logs.tail",
		Arguments: map[string]any{"account": devAccount, "region": "eu-west-1", "log_group": "/demo"},
	})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	if !result.IsError || callText(result) != "timeout" {
		t.Fatalf("CallTool() = IsError %v text %q, want exactly timeout", result.IsError, callText(result))
	}
	events := eventsForTool(t, h.store, "logs.tail", "EXECUTION_FAILED")
	failed := events[len(events)-1]
	if failed.Subject["error_class"] != "timeout" {
		t.Fatalf("EXECUTION_FAILED subject = %#v, want timeout", failed.Subject)
	}
}

func TestM4NoExecutor(t *testing.T) {
	t.Parallel()

	toolsDir := writeToolsDir(t, map[string]string{
		"mystery.yaml": mysteryToolYAML,
	})
	h := newM4Harness(t, m4Options{toolsDir: toolsDir})

	result, err := h.clientSession.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "mystery.op",
		Arguments: map[string]any{"account": devAccount, "region": "eu-west-1"},
	})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	if !result.IsError || callText(result) != "no_executor" {
		t.Fatalf("CallTool() = IsError %v text %q, want no_executor", result.IsError, callText(result))
	}
	events := eventsForTool(t, h.store, "mystery.op", "EXECUTION_FAILED")
	if events[len(events)-1].Subject["error_class"] != "no_executor" {
		t.Fatalf("EXECUTION_FAILED subject = %#v, want no_executor", events[len(events)-1].Subject)
	}
}

const cappedLogsTailYAML = `tool: logs.tail
version: 1
title: Tail CloudWatch logs
risk_class: read_only
input_schema:
  type: object
  required:
    - account
    - region
    - log_group
  properties:
    account:
      type: string
      pattern: "^[0-9]{12}$"
    region:
      type: string
      pattern: "^[a-z]{2}-[a-z]+-[0-9]$"
    log_group:
      type: string
      minLength: 1
output_policy:
  max_bytes: 1024
bindings:
  aws:
    operation: logs.FilterLogEvents
    permissions:
      - logs:FilterLogEvents
constraints:
  timeout_seconds: 30
`

const mysteryToolYAML = `tool: mystery.op
version: 1
title: Tool with no executor
risk_class: read_only
input_schema:
  type: object
  required:
    - account
    - region
  properties:
    account:
      type: string
      pattern: "^[0-9]{12}$"
    region:
      type: string
      pattern: "^[a-z]{2}-[a-z]+-[0-9]$"
bindings:
  aws:
    operation: mystery.DoThing
    permissions:
      - mystery:DoThing
constraints:
  timeout_seconds: 10
`
