package exec

import (
	"context"
	"errors"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer"
	cetypes "github.com/aws/aws-sdk-go-v2/service/costexplorer/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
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

func apiErrorCode(err error, code string) bool {
	var apiErr smithy.APIError
	return errors.As(err, &apiErr) && apiErr.ErrorCode() == code
}
