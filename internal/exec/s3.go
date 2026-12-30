package exec

import (
	"context"
	"errors"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
)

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
	switch location.LocationConstraint {
	case "":
		region = "us-east-1"
	case s3types.BucketLocationConstraintEu: // older buckets in eu-west-1
		region = "eu-west-1"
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

func execPutLifecycleRule(ctx context.Context, r *Registry, cfg aws.Config, args map[string]any) (any, error) {
	if r.clients.S3 == nil {
		return nil, errors.New("s3 client not configured")
	}
	client := r.clients.S3(cfg)
	bucket := argString(args, "bucket")
	ruleID := argString(args, "rule_id")
	prefix := argString(args, "prefix")
	expirationDays := int32(argInt(args, "expiration_days", 0))

	var rules []s3types.LifecycleRule
	var minimumSize s3types.TransitionDefaultMinimumObjectSize
	current, err := client.GetBucketLifecycleConfiguration(ctx, &s3.GetBucketLifecycleConfigurationInput{
		Bucket: aws.String(bucket),
	})
	if err != nil {
		if !apiErrorCode(err, "NoSuchLifecycleConfiguration") {
			return nil, err
		}
	} else {
		rules = append(rules, current.Rules...)
		// A bucket-wide setting the caller did not ask to change. A write
		// without it might reset it, so send back what was read.
		minimumSize = current.TransitionDefaultMinimumObjectSize
	}
	kept := rules[:0]
	for _, rule := range rules {
		if aws.ToString(rule.ID) == ruleID {
			continue
		}
		kept = append(kept, rule)
	}
	rules = append(kept, s3types.LifecycleRule{
		ID:     aws.String(ruleID),
		Status: s3types.ExpirationStatusEnabled,
		Filter: &s3types.LifecycleRuleFilter{
			Prefix: aws.String(prefix),
		},
		Expiration: &s3types.LifecycleExpiration{
			Days: aws.Int32(expirationDays),
		},
	})
	if _, err := client.PutBucketLifecycleConfiguration(ctx, &s3.PutBucketLifecycleConfigurationInput{
		Bucket: aws.String(bucket),
		LifecycleConfiguration: &s3types.BucketLifecycleConfiguration{
			Rules: rules,
		},
		TransitionDefaultMinimumObjectSize: minimumSize,
	}); err != nil {
		return nil, err
	}
	return map[string]any{
		"bucket":          bucket,
		"rule_id":         ruleID,
		"prefix":          prefix,
		"expiration_days": expirationDays,
		"rule_count":      len(rules),
	}, nil
}
