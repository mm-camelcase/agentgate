package exec

import (
	"context"
	"errors"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer"
	cetypes "github.com/aws/aws-sdk-go-v2/service/costexplorer/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// Curated output shapes (D4.3): pick fields explicitly, never dump raw SDK
// structs into the model context.

func execWhoami(ctx context.Context, r *Registry, cfg aws.Config, _ map[string]any) (any, error) {
	if r.clients.STS == nil {
		return nil, errors.New("sts client not configured")
	}
	out, err := r.clients.STS(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"account": aws.ToString(out.Account),
		"arn":     aws.ToString(out.Arn),
		"user_id": aws.ToString(out.UserId),
	}, nil
}

func execListBuckets(ctx context.Context, r *Registry, cfg aws.Config, _ map[string]any) (any, error) {
	if r.clients.S3 == nil {
		return nil, errors.New("s3 client not configured")
	}
	out, err := r.clients.S3(cfg).ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil {
		return nil, err
	}
	buckets := make([]map[string]any, 0, len(out.Buckets))
	for _, bucket := range out.Buckets {
		entry := map[string]any{"name": aws.ToString(bucket.Name)}
		if bucket.CreationDate != nil {
			entry["created"] = bucket.CreationDate.UTC().Format(time.RFC3339)
		}
		buckets = append(buckets, entry)
	}
	return map[string]any{"buckets": buckets}, nil
}

func execGetBucketInfo(ctx context.Context, r *Registry, cfg aws.Config, args map[string]any) (any, error) {
	if r.clients.S3 == nil {
		return nil, errors.New("s3 client not configured")
	}
	client := r.clients.S3(cfg)
	bucket := argString(args, "bucket")

	location, err := client.GetBucketLocation(ctx, &s3.GetBucketLocationInput{Bucket: aws.String(bucket)})
	if err != nil {
		return nil, err
	}
	region := string(location.LocationConstraint)
	if region == "" {
		region = "us-east-1"
	}
	versioning, err := client.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: aws.String(bucket)})
	if err != nil {
		return nil, err
	}
	status := string(versioning.Status)
	if status == "" {
		status = "Disabled"
	}
	return map[string]any{
		"bucket":     bucket,
		"region":     region,
		"versioning": status,
	}, nil
}

func execDescribeInstances(ctx context.Context, r *Registry, cfg aws.Config, args map[string]any) (any, error) {
	if r.clients.EC2 == nil {
		return nil, errors.New("ec2 client not configured")
	}
	input := &ec2.DescribeInstancesInput{}
	if ids := argStringSlice(args, "instance_ids"); len(ids) > 0 {
		input.InstanceIds = ids
	}
	out, err := r.clients.EC2(cfg).DescribeInstances(ctx, input)
	if err != nil {
		return nil, err
	}
	instances := []map[string]any{}
	for _, reservation := range out.Reservations {
		for _, instance := range reservation.Instances {
			entry := map[string]any{
				"instance_id": aws.ToString(instance.InstanceId),
				"type":        string(instance.InstanceType),
			}
			if instance.State != nil {
				entry["state"] = string(instance.State.Name)
			}
			if instance.Placement != nil {
				entry["az"] = aws.ToString(instance.Placement.AvailabilityZone)
			}
			if instance.PrivateIpAddress != nil {
				entry["private_ip"] = aws.ToString(instance.PrivateIpAddress)
			}
			if instance.PublicIpAddress != nil {
				entry["public_ip"] = aws.ToString(instance.PublicIpAddress)
			}
			if instance.LaunchTime != nil {
				entry["launched_at"] = instance.LaunchTime.UTC().Format(time.RFC3339)
			}
			tags := map[string]string{}
			for _, tag := range instance.Tags {
				tags[aws.ToString(tag.Key)] = aws.ToString(tag.Value)
			}
			if len(tags) > 0 {
				entry["tags"] = tags
			}
			instances = append(instances, entry)
		}
	}
	return map[string]any{"instances": instances}, nil
}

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
	return map[string]any{"services": services}, nil
}

func execLogsTail(ctx context.Context, r *Registry, cfg aws.Config, args map[string]any) (any, error) {
	if r.clients.Logs == nil {
		return nil, errors.New("logs client not configured")
	}
	lookback := time.Duration(argInt(args, "lookback_minutes", 15)) * time.Minute
	limit := int32(argInt(args, "limit", 100))
	start := r.clock.Now().Add(-lookback).UnixMilli()

	out, err := r.clients.Logs(cfg).FilterLogEvents(ctx, &cloudwatchlogs.FilterLogEventsInput{
		LogGroupName: aws.String(argString(args, "log_group")),
		StartTime:    aws.Int64(start),
		Limit:        aws.Int32(limit),
	})
	if err != nil {
		return nil, err
	}
	events := make([]map[string]any, 0, len(out.Events))
	for _, event := range out.Events {
		entry := map[string]any{
			"message": aws.ToString(event.Message),
			"stream":  aws.ToString(event.LogStreamName),
		}
		if event.Timestamp != nil {
			entry["timestamp"] = time.UnixMilli(*event.Timestamp).UTC().Format(time.RFC3339)
		}
		events = append(events, entry)
	}
	return map[string]any{"events": events}, nil
}

func execGetMetrics(ctx context.Context, r *Registry, cfg aws.Config, args map[string]any) (any, error) {
	if r.clients.CloudWatch == nil {
		return nil, errors.New("cloudwatch client not configured")
	}
	stat := argString(args, "stat")
	if stat == "" {
		stat = "Average"
	}
	lookback := time.Duration(argInt(args, "lookback_minutes", 60)) * time.Minute
	period := int32(argInt(args, "period_seconds", 300))
	end := r.clock.Now()

	input := &cloudwatch.GetMetricStatisticsInput{
		Namespace:  aws.String(argString(args, "namespace")),
		MetricName: aws.String(argString(args, "metric_name")),
		StartTime:  aws.Time(end.Add(-lookback)),
		EndTime:    aws.Time(end),
		Period:     aws.Int32(period),
		Statistics: []cwtypes.Statistic{cwtypes.Statistic(stat)},
	}
	if name := argString(args, "dimension_name"); name != "" {
		input.Dimensions = []cwtypes.Dimension{{
			Name:  aws.String(name),
			Value: aws.String(argString(args, "dimension_value")),
		}}
	}
	out, err := r.clients.CloudWatch(cfg).GetMetricStatistics(ctx, input)
	if err != nil {
		return nil, err
	}
	datapoints := make([]map[string]any, 0, len(out.Datapoints))
	for _, dp := range out.Datapoints {
		entry := map[string]any{}
		if dp.Timestamp != nil {
			entry["timestamp"] = dp.Timestamp.UTC().Format(time.RFC3339)
		}
		switch stat {
		case "Sum":
			entry["value"] = aws.ToFloat64(dp.Sum)
		case "Maximum":
			entry["value"] = aws.ToFloat64(dp.Maximum)
		case "Minimum":
			entry["value"] = aws.ToFloat64(dp.Minimum)
		case "SampleCount":
			entry["value"] = aws.ToFloat64(dp.SampleCount)
		default:
			entry["value"] = aws.ToFloat64(dp.Average)
		}
		datapoints = append(datapoints, entry)
	}
	return map[string]any{"stat": stat, "datapoints": datapoints}, nil
}

func execGetRole(ctx context.Context, r *Registry, cfg aws.Config, args map[string]any) (any, error) {
	if r.clients.IAM == nil {
		return nil, errors.New("iam client not configured")
	}
	out, err := r.clients.IAM(cfg).GetRole(ctx, &iam.GetRoleInput{
		RoleName: aws.String(argString(args, "role_name")),
	})
	if err != nil {
		return nil, err
	}
	if out.Role == nil {
		return map[string]any{}, nil
	}
	role := map[string]any{
		"role_name": aws.ToString(out.Role.RoleName),
		"arn":       aws.ToString(out.Role.Arn),
	}
	if out.Role.CreateDate != nil {
		role["created"] = out.Role.CreateDate.UTC().Format(time.RFC3339)
	}
	if out.Role.MaxSessionDuration != nil {
		role["max_session_seconds"] = *out.Role.MaxSessionDuration
	}
	if out.Role.Description != nil {
		role["description"] = aws.ToString(out.Role.Description)
	}
	if out.Role.AssumeRolePolicyDocument != nil {
		role["assume_role_policy"] = aws.ToString(out.Role.AssumeRolePolicyDocument)
	}
	tags := map[string]string{}
	for _, tag := range out.Role.Tags {
		tags[aws.ToString(tag.Key)] = aws.ToString(tag.Value)
	}
	if len(tags) > 0 {
		role["tags"] = tags
	}
	return role, nil
}

func execDailySpend(ctx context.Context, r *Registry, cfg aws.Config, args map[string]any) (any, error) {
	if r.clients.Cost == nil {
		return nil, errors.New("cost explorer client not configured")
	}
	days := argInt(args, "days", 7)
	end := r.clock.Now().UTC()
	start := end.AddDate(0, 0, -days)

	out, err := r.clients.Cost(cfg).GetCostAndUsage(ctx, &costexplorer.GetCostAndUsageInput{
		TimePeriod: &cetypes.DateInterval{
			Start: aws.String(start.Format("2006-01-02")),
			End:   aws.String(end.Format("2006-01-02")),
		},
		Granularity: cetypes.GranularityDaily,
		Metrics:     []string{"UnblendedCost"},
	})
	if err != nil {
		return nil, err
	}
	daily := make([]map[string]any, 0, len(out.ResultsByTime))
	for _, result := range out.ResultsByTime {
		entry := map[string]any{}
		if result.TimePeriod != nil {
			entry["date"] = aws.ToString(result.TimePeriod.Start)
		}
		if metric, ok := result.Total["UnblendedCost"]; ok {
			entry["amount"] = aws.ToString(metric.Amount)
			entry["unit"] = aws.ToString(metric.Unit)
		}
		daily = append(daily, entry)
	}
	return map[string]any{"daily": daily}, nil
}

func execDescribeStacks(ctx context.Context, r *Registry, cfg aws.Config, args map[string]any) (any, error) {
	if r.clients.CloudFormation == nil {
		return nil, errors.New("cloudformation client not configured")
	}
	input := &cloudformation.DescribeStacksInput{}
	if name := argString(args, "stack_name"); name != "" {
		input.StackName = aws.String(name)
	}
	out, err := r.clients.CloudFormation(cfg).DescribeStacks(ctx, input)
	if err != nil {
		return nil, err
	}
	stacks := make([]map[string]any, 0, len(out.Stacks))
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
	return map[string]any{"stacks": stacks}, nil
}
