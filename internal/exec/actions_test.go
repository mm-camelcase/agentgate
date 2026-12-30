package exec_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	cfntypes "github.com/aws/aws-sdk-go-v2/service/cloudformation/types"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer"
	cetypes "github.com/aws/aws-sdk-go-v2/service/costexplorer/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/mm-camelcase/agentgate/internal/core"
	"github.com/mm-camelcase/agentgate/internal/exec"
)

const (
	targetRegion = "eu-west-1"
	stsRegion    = "us-east-1" // different, so a mix-up shows
)

var now = time.Date(2026, 3, 2, 9, 30, 0, 0, time.UTC)

// actionCase runs one action and pins both sides of it: the exact requests
// AWS receives and the exact JSON the agent gets back.
type actionCase struct {
	name      string
	operation string
	args      string
	answers   map[string]any
	wantCalls []any
	want      string
	global    bool // runs in the STS region, not the target region
}

func execute(fake *fakeAWS, operation, args string) (core.ExecResult, error) {
	registry := exec.New(fake.clients(), stsRegion, core.NewFakeClock(now, 0))
	return registry.Execute(context.Background(), core.Invocation{
		Tool: core.ToolDef{
			Tool:     "test.tool",
			Bindings: core.ToolBindings{AWS: &core.AWSBinding{Operation: operation}},
		},
		Args:   json.RawMessage(args),
		Target: core.PolicyTarget{Region: targetRegion},
	}, aws.AnonymousCredentials{})
}

func runActionCases(t *testing.T, cases []actionCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeAWS{answers: tc.answers}
			result, err := execute(fake, tc.operation, tc.args)
			if err != nil {
				t.Fatalf("execute: %v", err)
			}
			if !reflect.DeepEqual(fake.calls, tc.wantCalls) {
				t.Errorf("requests to AWS:\n got %s\nwant %s", asJSON(t, fake.calls), asJSON(t, tc.wantCalls))
			}
			if got, want := normalise(t, result.Output), normalise(t, []byte(tc.want)); got != want {
				t.Errorf("output:\n got %s\nwant %s", got, want)
			}
			wantRegion := targetRegion
			if tc.global {
				wantRegion = stsRegion
			}
			if len(fake.configs) != 1 {
				t.Fatalf("clients built = %d, want 1", len(fake.configs))
			}
			if got := fake.configs[0].Region; got != wantRegion {
				t.Errorf("region = %q, want %q", got, wantRegion)
			}
			if fake.configs[0].Credentials != (aws.AnonymousCredentials{}) {
				t.Error("client was not given the credentials of this invocation")
			}
		})
	}
}

func asJSON(t *testing.T, value any) string {
	t.Helper()
	out, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(out)
}

func normalise(t *testing.T, raw []byte) string {
	t.Helper()
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return asJSON(t, value)
}

func TestIdentityAndCostActions(t *testing.T) {
	spendInput := func(start string) *costexplorer.GetCostAndUsageInput {
		return &costexplorer.GetCostAndUsageInput{
			TimePeriod:  &cetypes.DateInterval{Start: aws.String(start), End: aws.String("2026-03-02")},
			Granularity: cetypes.GranularityDaily,
			Metrics:     []string{"UnblendedCost"},
		}
	}
	runActionCases(t, []actionCase{
		{
			name: "sts.whoami", operation: "sts.GetCallerIdentity", args: `{}`, global: true,
			answers: map[string]any{"GetCallerIdentity": &sts.GetCallerIdentityOutput{
				Account: aws.String("123456789012"),
				Arn:     aws.String("arn:aws:sts::123456789012:assumed-role/demo/session"),
				UserId:  aws.String("TESTFAKEROLEID:session"),
			}},
			wantCalls: []any{&sts.GetCallerIdentityInput{}},
			want:      `{"account":"123456789012","arn":"arn:aws:sts::123456789012:assumed-role/demo/session","user_id":"TESTFAKEROLEID:session"}`,
		},
		{
			name: "cost.get_daily_spend", operation: "ce.GetCostAndUsage", args: `{"days":2}`, global: true,
			answers: map[string]any{"GetCostAndUsage": &costexplorer.GetCostAndUsageOutput{ResultsByTime: []cetypes.ResultByTime{
				{
					TimePeriod: &cetypes.DateInterval{Start: aws.String("2026-02-28"), End: aws.String("2026-03-01")},
					Total:      map[string]cetypes.MetricValue{"UnblendedCost": {Amount: aws.String("1.25"), Unit: aws.String("USD")}},
				},
				{TimePeriod: &cetypes.DateInterval{Start: aws.String("2026-03-01"), End: aws.String("2026-03-02")}},
			}}},
			wantCalls: []any{spendInput("2026-02-28")},
			want:      `{"daily":[{"date":"2026-02-28","amount":"1.25","unit":"USD"},{"date":"2026-03-01"}]}`,
		},
		{
			name: "cost.get_daily_spend covers 7 days by default", operation: "ce.GetCostAndUsage", args: `{}`, global: true,
			answers:   map[string]any{"GetCostAndUsage": &costexplorer.GetCostAndUsageOutput{}},
			wantCalls: []any{spendInput("2026-02-23")},
			want:      `{"daily":[]}`,
		},
	})
}

func TestComputeActions(t *testing.T) {
	restartInput := &ecs.UpdateServiceInput{
		Cluster: aws.String("shop"), Service: aws.String("api"), ForceNewDeployment: true,
	}
	service := ecstypes.Service{
		ServiceName: aws.String("api"), Status: aws.String("ACTIVE"), TaskDefinition: aws.String("api:7"),
		DesiredCount: 3, RunningCount: 2, PendingCount: 1,
	}
	runActionCases(t, []actionCase{
		{
			name: "ec2.reboot_instance", operation: "ec2.RebootInstances", args: `{"instance_id":"i-0aaa111122223333"}`,
			answers:   map[string]any{"RebootInstances": &ec2.RebootInstancesOutput{}},
			wantCalls: []any{&ec2.RebootInstancesInput{InstanceIds: []string{"i-0aaa111122223333"}}},
			want:      `{"reboot_requested":true,"instance_id":"i-0aaa111122223333"}`,
		},
		{
			name: "ecs.describe_services", operation: "ecs.DescribeServices", args: `{"cluster":"shop","services":["api","web"]}`,
			answers: map[string]any{"DescribeServices": &ecs.DescribeServicesOutput{Services: []ecstypes.Service{
				service, {ServiceName: aws.String("web"), Status: aws.String("DRAINING")},
			}}},
			wantCalls: []any{&ecs.DescribeServicesInput{Cluster: aws.String("shop"), Services: []string{"api", "web"}}},
			want: `{"services":[
				{"name":"api","status":"ACTIVE","desired":3,"running":2,"pending":1,"task_definition":"api:7"},
				{"name":"web","status":"DRAINING","desired":0,"running":0,"pending":0,"task_definition":""}]}`,
		},
		{
			name: "ecs.describe_services names the services AWS could not describe", operation: "ecs.DescribeServices",
			args: `{"cluster":"shop","services":["api","gone","odd"]}`,
			answers: map[string]any{"DescribeServices": &ecs.DescribeServicesOutput{
				Services: []ecstypes.Service{service},
				Failures: []ecstypes.Failure{
					{Arn: aws.String("service/shop/gone"), Reason: aws.String("MISSING")},
					{Arn: aws.String("service/shop/odd"), Reason: aws.String("OTHER"), Detail: aws.String("try again")},
				},
			}},
			wantCalls: []any{&ecs.DescribeServicesInput{Cluster: aws.String("shop"), Services: []string{"api", "gone", "odd"}}},
			want: `{"services":[{"name":"api","status":"ACTIVE","desired":3,"running":2,"pending":1,"task_definition":"api:7"}],
				"failures":[{"arn":"service/shop/gone","reason":"MISSING"},{"arn":"service/shop/odd","reason":"OTHER","detail":"try again"}]}`,
		},
		{
			name: "ecs.restart_service", operation: "ecs.UpdateService", args: `{"cluster":"shop","service":"api"}`,
			answers:   map[string]any{"UpdateService": &ecs.UpdateServiceOutput{Service: &service}},
			wantCalls: []any{restartInput},
			want: `{"restart_requested":true,"cluster":"shop","service":"api",
				"status":"ACTIVE","desired":3,"running":2,"pending":1,"task_definition":"api:7"}`,
		},
		{
			name: "ecs.restart_service with no service in the answer", operation: "ecs.UpdateService", args: `{"cluster":"shop","service":"api"}`,
			answers:   map[string]any{"UpdateService": &ecs.UpdateServiceOutput{}},
			wantCalls: []any{restartInput},
			want:      `{"restart_requested":true,"cluster":"shop","service":"api"}`,
		},
	})
}

func TestGetMetricsAction(t *testing.T) {
	// One datapoint with a different value per statistic, so picking the
	// wrong field shows.
	answers := map[string]any{"GetMetricStatistics": &cloudwatch.GetMetricStatisticsOutput{Datapoints: []cwtypes.Datapoint{{
		Timestamp: aws.Time(now),
		Average:   aws.Float64(1), Sum: aws.Float64(2), Maximum: aws.Float64(3), Minimum: aws.Float64(4), SampleCount: aws.Float64(5),
	}}}}
	input := func(stat cwtypes.Statistic) *cloudwatch.GetMetricStatisticsInput {
		return &cloudwatch.GetMetricStatisticsInput{
			Namespace: aws.String("AWS/EC2"), MetricName: aws.String("CPUUtilization"),
			StartTime: aws.Time(now.Add(-time.Hour)), EndTime: aws.Time(now),
			Period: aws.Int32(300), Statistics: []cwtypes.Statistic{stat},
		}
	}
	narrowed := input(cwtypes.StatisticAverage)
	narrowed.StartTime = aws.Time(now.Add(-10 * time.Minute))
	narrowed.Period = aws.Int32(60)
	narrowed.Dimensions = []cwtypes.Dimension{{Name: aws.String("InstanceId"), Value: aws.String("i-0aaa111122223333")}}

	cases := []actionCase{
		{
			name: "cloudwatch.get_metrics defaults", args: `{"namespace":"AWS/EC2","metric_name":"CPUUtilization"}`,
			wantCalls: []any{input(cwtypes.StatisticAverage)},
			want:      `{"stat":"Average","datapoints":[{"timestamp":"2026-03-02T09:30:00Z","value":1}]}`,
		},
		{
			name: "cloudwatch.get_metrics with every argument",
			args: `{"namespace":"AWS/EC2","metric_name":"CPUUtilization","stat":"Average","lookback_minutes":10,"period_seconds":60,
				"dimension_name":"InstanceId","dimension_value":"i-0aaa111122223333"}`,
			wantCalls: []any{narrowed},
			want:      `{"stat":"Average","datapoints":[{"timestamp":"2026-03-02T09:30:00Z","value":1}]}`,
		},
	}
	for stat, value := range map[string]string{"Sum": "2", "Maximum": "3", "Minimum": "4", "SampleCount": "5"} {
		cases = append(cases, actionCase{
			name:      "cloudwatch.get_metrics " + stat,
			args:      `{"namespace":"AWS/EC2","metric_name":"CPUUtilization","stat":"` + stat + `"}`,
			wantCalls: []any{input(cwtypes.Statistic(stat))},
			want:      `{"stat":"` + stat + `","datapoints":[{"timestamp":"2026-03-02T09:30:00Z","value":` + value + `}]}`,
		})
	}
	for i := range cases {
		cases[i].operation = "cloudwatch.GetMetricStatistics"
		cases[i].answers = answers
	}
	runActionCases(t, append(cases, actionCase{
		name: "cloudwatch.get_metrics returns datapoints oldest first", operation: "cloudwatch.GetMetricStatistics",
		args: `{"namespace":"AWS/EC2","metric_name":"CPUUtilization"}`,
		answers: map[string]any{"GetMetricStatistics": &cloudwatch.GetMetricStatisticsOutput{Datapoints: []cwtypes.Datapoint{
			{Timestamp: aws.Time(now.Add(-5 * time.Minute)), Average: aws.Float64(2)},
			{Timestamp: aws.Time(now), Average: aws.Float64(3)},
			{Timestamp: aws.Time(now.Add(-10 * time.Minute)), Average: aws.Float64(1)},
		}}},
		wantCalls: []any{input(cwtypes.StatisticAverage)},
		want: `{"stat":"Average","datapoints":[{"timestamp":"2026-03-02T09:20:00Z","value":1},
			{"timestamp":"2026-03-02T09:25:00Z","value":2},{"timestamp":"2026-03-02T09:30:00Z","value":3}]}`,
	}))
}

func TestCloudFormationActions(t *testing.T) {
	const templateURL = "https://example.com/shop.yaml"
	updated := map[string]any{"UpdateStack": &cloudformation.UpdateStackOutput{
		StackId: aws.String("stack/shop/1"), OperationId: aws.String("op-1"),
	}}
	runActionCases(t, []actionCase{
		{
			name: "cloudformation.describe_stacks", operation: "cloudformation.DescribeStacks", args: `{}`,
			answers: map[string]any{"DescribeStacks": &cloudformation.DescribeStacksOutput{Stacks: []cfntypes.Stack{
				{
					StackName: aws.String("shop"), StackStatus: cfntypes.StackStatusUpdateComplete, Description: aws.String("Shop"),
					CreationTime: aws.Time(now.Add(-time.Hour)), LastUpdatedTime: aws.Time(now),
				},
				{StackName: aws.String("empty"), StackStatus: cfntypes.StackStatusReviewInProgress},
			}}},
			wantCalls: []any{&cloudformation.DescribeStacksInput{}},
			want: `{"stacks":[
				{"name":"shop","status":"UPDATE_COMPLETE","description":"Shop","created":"2026-03-02T08:30:00Z","updated":"2026-03-02T09:30:00Z"},
				{"name":"empty","status":"REVIEW_IN_PROGRESS"}]}`,
		},
		{
			name: "cloudformation.describe_stacks for one stack", operation: "cloudformation.DescribeStacks", args: `{"stack_name":"shop"}`,
			answers:   map[string]any{"DescribeStacks": &cloudformation.DescribeStacksOutput{}},
			wantCalls: []any{&cloudformation.DescribeStacksInput{StackName: aws.String("shop")}},
			want:      `{"stacks":[]}`,
		},
		{
			name: "cloudformation.describe_stacks reads every page", operation: "cloudformation.DescribeStacks", args: `{}`,
			answers: map[string]any{"DescribeStacks": []any{
				&cloudformation.DescribeStacksOutput{
					Stacks:    []cfntypes.Stack{{StackName: aws.String("one"), StackStatus: cfntypes.StackStatusCreateComplete}},
					NextToken: aws.String("page-2"),
				},
				&cloudformation.DescribeStacksOutput{
					Stacks: []cfntypes.Stack{{StackName: aws.String("two"), StackStatus: cfntypes.StackStatusCreateComplete}},
				},
			}},
			wantCalls: []any{
				&cloudformation.DescribeStacksInput{},
				&cloudformation.DescribeStacksInput{NextToken: aws.String("page-2")},
			},
			want: `{"stacks":[{"name":"one","status":"CREATE_COMPLETE"},{"name":"two","status":"CREATE_COMPLETE"}]}`,
		},
		{
			name: "cloudformation.update_stack", operation: "cloudformation.UpdateStack", answers: updated,
			args:      `{"stack_name":"shop","template_url":"` + templateURL + `"}`,
			wantCalls: []any{&cloudformation.UpdateStackInput{StackName: aws.String("shop"), TemplateURL: aws.String(templateURL)}},
			want:      `{"stack_name":"shop","stack_id":"stack/shop/1","operation_id":"op-1"}`,
		},
		{
			name: "cloudformation.update_stack sends parameters in name order", operation: "cloudformation.UpdateStack", answers: updated,
			args: `{"stack_name":"shop","template_url":"` + templateURL + `",
				"parameters":{"Size":"small","Count":"2","Name":"shop"},"capabilities":["CAPABILITY_IAM","CAPABILITY_AUTO_EXPAND"]}`,
			wantCalls: []any{&cloudformation.UpdateStackInput{
				StackName: aws.String("shop"), TemplateURL: aws.String(templateURL),
				Parameters: []cfntypes.Parameter{
					{ParameterKey: aws.String("Count"), ParameterValue: aws.String("2")},
					{ParameterKey: aws.String("Name"), ParameterValue: aws.String("shop")},
					{ParameterKey: aws.String("Size"), ParameterValue: aws.String("small")},
				},
				Capabilities: []cfntypes.Capability{cfntypes.CapabilityCapabilityIam, cfntypes.CapabilityCapabilityAutoExpand},
			}},
			want: `{"stack_name":"shop","stack_id":"stack/shop/1","operation_id":"op-1"}`,
		},
	})
}

// A stack list cut short must not look complete, so a refusal part way
// through fails the whole call.
func TestDescribeStacksFailsWhenALaterPageIsRefused(t *testing.T) {
	refusal := &smithy.GenericAPIError{Code: "Throttling", Message: "slow down"}
	fake := &fakeAWS{answers: map[string]any{"DescribeStacks": []any{
		&cloudformation.DescribeStacksOutput{
			Stacks:    []cfntypes.Stack{{StackName: aws.String("one")}},
			NextToken: aws.String("page-2"),
		},
		refusal,
	}}}
	result, err := execute(fake, "cloudformation.DescribeStacks", `{}`)
	if !errors.Is(err, refusal) {
		t.Fatalf("error = %v, want the refusal from AWS", err)
	}
	if result.Output != nil {
		t.Errorf("output = %s, want none", result.Output)
	}
}

// TestActionsFailWhenAWSRefuses checks that a refusal from AWS reaches the
// caller as an error with nothing in the result, never as a success.
func TestActionsFailWhenAWSRefuses(t *testing.T) {
	refusal := &smithy.GenericAPIError{Code: "AccessDenied", Message: "not allowed"}
	for operation, call := range map[string]string{
		"sts.GetCallerIdentity":              "GetCallerIdentity",
		"s3.ListBuckets":                     "ListBuckets",
		"s3.GetBucketInfo":                   "GetBucketLocation",
		"s3.PutBucketLifecycleConfiguration": "GetBucketLifecycleConfiguration",
		"ec2.RebootInstances":                "RebootInstances",
		"ecs.DescribeServices":               "DescribeServices",
		"ecs.UpdateService":                  "UpdateService",
		"cloudwatch.GetMetricStatistics":     "GetMetricStatistics",
		"ce.GetCostAndUsage":                 "GetCostAndUsage",
		"cloudformation.DescribeStacks":      "DescribeStacks",
		"cloudformation.UpdateStack":         "UpdateStack",
	} {
		t.Run(operation, func(t *testing.T) {
			fake := &fakeAWS{answers: map[string]any{call: refusal}}
			result, err := execute(fake, operation, `{}`)
			if !errors.Is(err, refusal) {
				t.Fatalf("error = %v, want the refusal from AWS", err)
			}
			if !strings.HasPrefix(err.Error(), "execute test.tool: ") {
				t.Errorf("error = %q, want it to name the tool", err)
			}
			if result.Output != nil {
				t.Errorf("output = %s, want none", result.Output)
			}
			if len(fake.calls) != 1 {
				t.Errorf("calls to AWS = %d, want 1: nothing may follow a refusal", len(fake.calls))
			}
		})
	}
}
