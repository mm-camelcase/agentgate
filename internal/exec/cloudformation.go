package exec

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	cfntypes "github.com/aws/aws-sdk-go-v2/service/cloudformation/types"
)

func execDescribeStacks(ctx context.Context, r *Registry, cfg aws.Config, args map[string]any) (any, error) {
	if r.clients.CloudFormation == nil {
		return nil, errors.New("cloudformation client not configured")
	}
	input := &cloudformation.DescribeStacksInput{}
	if name := argString(args, "stack_name"); name != "" {
		input.StackName = aws.String(name)
	}
	stacks := []map[string]any{}
	pages := cloudformation.NewDescribeStacksPaginator(r.clients.CloudFormation(cfg), input)
	for pages.HasMorePages() {
		out, err := pages.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, stack := range out.Stacks {
			entry := map[string]any{
				"name":   aws.ToString(stack.StackName),
				"status": string(stack.StackStatus),
			}
			if stack.CreationTime != nil {
				entry["created"] = stack.CreationTime.UTC().Format(time.RFC3339)
			}
			if stack.LastUpdatedTime != nil {
				entry["updated"] = stack.LastUpdatedTime.UTC().Format(time.RFC3339)
			}
			if stack.Description != nil {
				entry["description"] = aws.ToString(stack.Description)
			}
			stacks = append(stacks, entry)
		}
	}
	return map[string]any{"stacks": stacks}, nil
}

func execUpdateStack(ctx context.Context, r *Registry, cfg aws.Config, args map[string]any) (any, error) {
	if r.clients.CloudFormation == nil {
		return nil, errors.New("cloudformation client not configured")
	}
	input := &cloudformation.UpdateStackInput{
		StackName:   aws.String(argString(args, "stack_name")),
		TemplateURL: aws.String(argString(args, "template_url")),
	}
	if params := argStringMap(args, "parameters"); len(params) > 0 {
		keys := make([]string, 0, len(params))
		for key := range params {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		input.Parameters = make([]cfntypes.Parameter, 0, len(keys))
		for _, key := range keys {
			input.Parameters = append(input.Parameters, cfntypes.Parameter{
				ParameterKey:   aws.String(key),
				ParameterValue: aws.String(params[key]),
			})
		}
	}
	if caps := argStringSlice(args, "capabilities"); len(caps) > 0 {
		input.Capabilities = make([]cfntypes.Capability, 0, len(caps))
		for _, cap := range caps {
			input.Capabilities = append(input.Capabilities, cfntypes.Capability(cap))
		}
	}
	out, err := r.clients.CloudFormation(cfg).UpdateStack(ctx, input)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"stack_name":   argString(args, "stack_name"),
		"stack_id":     aws.ToString(out.StackId),
		"operation_id": aws.ToString(out.OperationId),
	}, nil
}
