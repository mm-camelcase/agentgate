// Package exec executes approved invocations against AWS through curated
// per-tool executors (specs/M4-broker-execution.md). Output is redacted and
// size-capped before it leaves this package.
package exec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/mm-camelcase/agentgate/internal/core"
)

var (
	ErrNoExecutor    = errors.New("no executor for operation")
	ErrMissingRegion = errors.New("target region is required for this operation")
)

type executorFunc func(ctx context.Context, r *Registry, cfg aws.Config, args map[string]any) (any, error)

type entry struct {
	run    executorFunc
	global bool // global endpoints run in the STS region, not target.region
}

type Registry struct {
	clients   Clients
	stsRegion string
	clock     core.Clock
	table     map[string]entry
}

func New(clients Clients, stsRegion string, clock core.Clock) *Registry {
	r := &Registry{clients: clients, stsRegion: stsRegion, clock: clock}
	r.table = map[string]entry{
		"sts.GetCallerIdentity":              {run: execWhoami, global: true},
		"s3.ListBuckets":                     {run: execListBuckets, global: true},
		"s3.GetBucketInfo":                   {run: execGetBucketInfo},
		"ec2.DescribeInstances":              {run: execDescribeInstances},
		"ec2.RebootInstances":                {run: execRebootInstance},
		"ecs.DescribeServices":               {run: execDescribeServices},
		"ecs.UpdateService":                  {run: execRestartService},
		"logs.FilterLogEvents":               {run: execLogsTail},
		"cloudwatch.GetMetricStatistics":     {run: execGetMetrics},
		"iam.GetRole":                        {run: execGetRole, global: true},
		"ce.GetCostAndUsage":                 {run: execDailySpend, global: true},
		"cloudformation.DescribeStacks":      {run: execDescribeStacks},
		"cloudformation.UpdateStack":         {run: execUpdateStack},
		"s3.PutBucketLifecycleConfiguration": {run: execPutLifecycleRule},
	}
	return r
}

func (r *Registry) Execute(ctx context.Context, inv core.Invocation, creds aws.CredentialsProvider) (core.ExecResult, error) {
	if inv.Tool.Bindings.AWS == nil {
		return core.ExecResult{}, fmt.Errorf("execute %s: %w", inv.Tool.Tool, ErrNoExecutor)
	}
	operation := inv.Tool.Bindings.AWS.Operation
	handler, ok := r.table[operation]
	if !ok {
		return core.ExecResult{}, fmt.Errorf("execute %s (%s): %w", inv.Tool.Tool, operation, ErrNoExecutor)
	}

	region := inv.Target.Region
	if handler.global {
		region = r.stsRegion
	}
	if region == "" {
		if handler.global {
			return core.ExecResult{}, fmt.Errorf("execute %s: sts_region is not configured", inv.Tool.Tool)
		}
		return core.ExecResult{}, fmt.Errorf("execute %s: %w", inv.Tool.Tool, ErrMissingRegion)
	}

	args := map[string]any{}
	if len(inv.Args) > 0 {
		if err := json.Unmarshal(inv.Args, &args); err != nil {
			return core.ExecResult{}, fmt.Errorf("execute %s: decode args: %w", inv.Tool.Tool, err)
		}
	}

	timeout := time.Duration(inv.Tool.Constraints.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cfg := aws.Config{Region: region, Credentials: creds}
	output, err := handler.run(callCtx, r, cfg, args)
	if err != nil {
		return core.ExecResult{}, fmt.Errorf("execute %s: %w", inv.Tool.Tool, err)
	}

	raw, err := json.Marshal(output)
	if err != nil {
		return core.ExecResult{}, fmt.Errorf("execute %s: marshal output: %w", inv.Tool.Tool, err)
	}
	filtered, truncated, err := Filter(raw, inv.Tool.OutputPolicy)
	if err != nil {
		return core.ExecResult{}, fmt.Errorf("execute %s: %w", inv.Tool.Tool, err)
	}
	return core.ExecResult{Output: filtered, OutputBytes: len(filtered), Truncated: truncated}, nil
}

// arg helpers — args are already schema-validated; these guard shape only.

func argString(args map[string]any, key string) string {
	value, _ := args[key].(string)
	return value
}

func argInt(args map[string]any, key string, fallback int) int {
	switch value := args[key].(type) {
	case float64:
		return int(value)
	case json.Number:
		n, err := value.Int64()
		if err != nil {
			return fallback
		}
		return int(n)
	default:
		return fallback
	}
}

func argStringSlice(args map[string]any, key string) []string {
	items, ok := args[key].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func argStringMap(args map[string]any, key string) map[string]string {
	items, ok := args[key].(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(items))
	for itemKey, item := range items {
		if s, ok := item.(string); ok {
			out[itemKey] = s
		}
	}
	return out
}
