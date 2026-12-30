package exec

import (
	"context"
	"errors"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
)

func execDescribeServices(ctx context.Context, r *Registry, cfg aws.Config, args map[string]any) (any, error) {
	if r.clients.ECS == nil {
		return nil, errors.New("ecs client not configured")
	}
	out, err := r.clients.ECS(cfg).DescribeServices(ctx, &ecs.DescribeServicesInput{
		Cluster:  aws.String(argString(args, "cluster")),
		Services: argStringSlice(args, "services"),
	})
	if err != nil {
		return nil, err
	}
	services := make([]map[string]any, 0, len(out.Services))
	for _, service := range out.Services {
		services = append(services, map[string]any{
			"name":            aws.ToString(service.ServiceName),
			"status":          aws.ToString(service.Status),
			"desired":         service.DesiredCount,
			"running":         service.RunningCount,
			"pending":         service.PendingCount,
			"task_definition": aws.ToString(service.TaskDefinition),
		})
	}
	result := map[string]any{"services": services}
	// AWS answers a call that names a missing service with success and lists
	// that service here, so say so instead of returning a shorter list.
	if len(out.Failures) > 0 {
		failures := make([]map[string]any, 0, len(out.Failures))
		for _, failure := range out.Failures {
			entry := map[string]any{
				"arn":    aws.ToString(failure.Arn),
				"reason": aws.ToString(failure.Reason),
			}
			if failure.Detail != nil {
				entry["detail"] = aws.ToString(failure.Detail)
			}
			failures = append(failures, entry)
		}
		result["failures"] = failures
	}
	return result, nil
}

func execRestartService(ctx context.Context, r *Registry, cfg aws.Config, args map[string]any) (any, error) {
	if r.clients.ECS == nil {
		return nil, errors.New("ecs client not configured")
	}
	cluster := argString(args, "cluster")
	serviceName := argString(args, "service")
	out, err := r.clients.ECS(cfg).UpdateService(ctx, &ecs.UpdateServiceInput{
		Cluster:            aws.String(cluster),
		Service:            aws.String(serviceName),
		ForceNewDeployment: true,
	})
	if err != nil {
		return nil, err
	}
	result := map[string]any{
		"restart_requested": true,
		"cluster":           cluster,
		"service":           serviceName,
	}
	if out.Service != nil {
		result["status"] = aws.ToString(out.Service.Status)
		result["desired"] = out.Service.DesiredCount
		result["running"] = out.Service.RunningCount
		result["pending"] = out.Service.PendingCount
		result["task_definition"] = aws.ToString(out.Service.TaskDefinition)
	}
	return result, nil
}
