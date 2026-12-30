package exec

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
)

// maxLogPages bounds the AWS calls one logs.tail makes, however quiet or busy
// the log group is.
const maxLogPages = 10

func execLogsTail(ctx context.Context, r *Registry, cfg aws.Config, args map[string]any) (any, error) {
	if r.clients.Logs == nil {
		return nil, errors.New("logs client not configured")
	}
	lookback := time.Duration(argInt(args, "lookback_minutes", 15)) * time.Minute
	limit := argInt(args, "limit", 100)
	start := r.clock.Now().Add(-lookback).UnixMilli()

	// Newest first, so the limit and the page cap leave out the oldest events.
	// A page can be part full, or empty, with more events still to come.
	pages := cloudwatchlogs.NewFilterLogEventsPaginator(r.clients.Logs(cfg), &cloudwatchlogs.FilterLogEventsInput{
		LogGroupName:  aws.String(argString(args, "log_group")),
		StartTime:     aws.Int64(start),
		StartFromHead: aws.Bool(false),
		Limit:         aws.Int32(int32(limit)),
	})
	events := []map[string]any{}
	for page := 0; page < maxLogPages && len(events) < limit && pages.HasMorePages(); page++ {
		out, err := pages.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, event := range out.Events[:min(len(out.Events), limit-len(events))] {
			entry := map[string]any{
				"message": aws.ToString(event.Message),
				"stream":  aws.ToString(event.LogStreamName),
			}
			if event.Timestamp != nil {
				entry["timestamp"] = time.UnixMilli(*event.Timestamp).UTC().Format(time.RFC3339)
			}
			events = append(events, entry)
		}
	}
	result := map[string]any{"events": events}
	if len(events) < limit && pages.HasMorePages() {
		result["stopped_early"] = true
	}
	return result, nil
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
	// CloudWatch returns datapoints in no particular order.
	slices.SortStableFunc(out.Datapoints, func(a, b cwtypes.Datapoint) int {
		return aws.ToTime(a.Timestamp).Compare(aws.ToTime(b.Timestamp))
	})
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
