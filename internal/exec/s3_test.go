package exec_test

import (
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

func TestS3ReadActions(t *testing.T) {
	bucketCalls := []any{
		&s3.GetBucketLocationInput{Bucket: aws.String("logs")},
		&s3.GetBucketVersioningInput{Bucket: aws.String("logs")},
	}
	runActionCases(t, []actionCase{
		{
			name: "s3.list_buckets", operation: "s3.ListBuckets", args: `{}`, global: true,
			answers: map[string]any{"ListBuckets": &s3.ListBucketsOutput{Buckets: []s3types.Bucket{
				{Name: aws.String("logs"), CreationDate: aws.Time(time.Date(2026, 3, 2, 1, 0, 0, 0, time.FixedZone("UTC+2", 2*60*60)))},
				{Name: aws.String("assets")},
			}}},
			wantCalls: []any{&s3.ListBucketsInput{}},
			want:      `{"buckets":[{"name":"logs","created":"2026-03-01T23:00:00Z"},{"name":"assets"}]}`,
		},
		{
			name: "s3.list_buckets with none", operation: "s3.ListBuckets", args: `{}`, global: true,
			answers:   map[string]any{"ListBuckets": &s3.ListBucketsOutput{}},
			wantCalls: []any{&s3.ListBucketsInput{}},
			want:      `{"buckets":[]}`,
		},
		{
			name: "s3.get_bucket_info", operation: "s3.GetBucketInfo", args: `{"bucket":"logs"}`,
			answers: map[string]any{
				"GetBucketLocation":   &s3.GetBucketLocationOutput{LocationConstraint: s3types.BucketLocationConstraintEuWest1},
				"GetBucketVersioning": &s3.GetBucketVersioningOutput{Status: s3types.BucketVersioningStatusEnabled},
			},
			wantCalls: bucketCalls,
			want:      `{"bucket":"logs","region":"eu-west-1","versioning":"Enabled"}`,
		},
		{
			// AWS sends both fields empty for a us-east-1 bucket that has
			// never had versioning.
			name: "s3.get_bucket_info with empty fields", operation: "s3.GetBucketInfo", args: `{"bucket":"logs"}`,
			answers: map[string]any{
				"GetBucketLocation":   &s3.GetBucketLocationOutput{},
				"GetBucketVersioning": &s3.GetBucketVersioningOutput{},
			},
			wantCalls: bucketCalls,
			want:      `{"bucket":"logs","region":"us-east-1","versioning":"Disabled"}`,
		},
		{
			// AWS still answers EU for older buckets in eu-west-1.
			name: "s3.get_bucket_info for an older bucket in eu-west-1", operation: "s3.GetBucketInfo", args: `{"bucket":"logs"}`,
			answers: map[string]any{
				"GetBucketLocation":   &s3.GetBucketLocationOutput{LocationConstraint: s3types.BucketLocationConstraintEu},
				"GetBucketVersioning": &s3.GetBucketVersioningOutput{},
			},
			wantCalls: bucketCalls,
			want:      `{"bucket":"logs","region":"eu-west-1","versioning":"Disabled"}`,
		},
	})
}

// S3 replaces a bucket's whole lifecycle configuration on every write, so
// the action must send back the rules it was not asked to change.
func TestPutLifecycleRuleAction(t *testing.T) {
	const args = `{"bucket":"logs","rule_id":"expire-tmp","prefix":"tmp/","expiration_days":30}`
	rule := func(id, prefix string, days int32) s3types.LifecycleRule {
		return s3types.LifecycleRule{
			ID: aws.String(id), Status: s3types.ExpirationStatusEnabled,
			Filter:     &s3types.LifecycleRuleFilter{Prefix: aws.String(prefix)},
			Expiration: &s3types.LifecycleExpiration{Days: aws.Int32(days)},
		}
	}
	wanted := rule("expire-tmp", "tmp/", 30)
	other := rule("expire-old", "old/", 365)
	another := rule("expire-logs", "logs/", 90)

	tests := []struct {
		name     string
		current  any
		wantPut  []s3types.LifecycleRule
		wantSize s3types.TransitionDefaultMinimumObjectSize
		wantJSON string
	}{
		{
			name:     "s3.put_lifecycle_rule on a bucket with no rules",
			current:  &smithy.GenericAPIError{Code: "NoSuchLifecycleConfiguration"},
			wantPut:  []s3types.LifecycleRule{wanted},
			wantJSON: `{"bucket":"logs","rule_id":"expire-tmp","prefix":"tmp/","expiration_days":30,"rule_count":1}`,
		},
		{
			name:     "s3.put_lifecycle_rule keeps the other rules",
			current:  &s3.GetBucketLifecycleConfigurationOutput{Rules: []s3types.LifecycleRule{other, another}},
			wantPut:  []s3types.LifecycleRule{other, another, wanted},
			wantJSON: `{"bucket":"logs","rule_id":"expire-tmp","prefix":"tmp/","expiration_days":30,"rule_count":3}`,
		},
		{
			name: "s3.put_lifecycle_rule replaces the rule with the same id",
			current: &s3.GetBucketLifecycleConfigurationOutput{Rules: []s3types.LifecycleRule{
				rule("expire-tmp", "old-tmp/", 7), other, another,
			}},
			wantPut:  []s3types.LifecycleRule{other, another, wanted},
			wantJSON: `{"bucket":"logs","rule_id":"expire-tmp","prefix":"tmp/","expiration_days":30,"rule_count":3}`,
		},
		{
			name: "s3.put_lifecycle_rule sends the minimum object size setting back",
			current: &s3.GetBucketLifecycleConfigurationOutput{
				Rules:                              []s3types.LifecycleRule{other},
				TransitionDefaultMinimumObjectSize: s3types.TransitionDefaultMinimumObjectSizeVariesByStorageClass,
			},
			wantPut:  []s3types.LifecycleRule{other, wanted},
			wantSize: s3types.TransitionDefaultMinimumObjectSizeVariesByStorageClass,
			wantJSON: `{"bucket":"logs","rule_id":"expire-tmp","prefix":"tmp/","expiration_days":30,"rule_count":2}`,
		},
	}
	cases := make([]actionCase, 0, len(tests))
	for _, tc := range tests {
		cases = append(cases, actionCase{
			name: tc.name, operation: "s3.PutBucketLifecycleConfiguration", args: args,
			answers: map[string]any{
				"GetBucketLifecycleConfiguration": tc.current,
				"PutBucketLifecycleConfiguration": &s3.PutBucketLifecycleConfigurationOutput{},
			},
			wantCalls: []any{
				&s3.GetBucketLifecycleConfigurationInput{Bucket: aws.String("logs")},
				&s3.PutBucketLifecycleConfigurationInput{
					Bucket:                 aws.String("logs"),
					LifecycleConfiguration: &s3types.BucketLifecycleConfiguration{Rules: tc.wantPut},

					TransitionDefaultMinimumObjectSize: tc.wantSize,
				},
			},
			want: tc.wantJSON,
		})
	}
	runActionCases(t, cases)
}

// The two S3 actions that make a second call must also report its refusal.
// TestActionsFailWhenAWSRefuses covers a refusal of the first.
func TestS3ActionsFailWhenSecondCallIsRefused(t *testing.T) {
	refusal := &smithy.GenericAPIError{Code: "AccessDenied", Message: "not allowed"}
	for operation, answers := range map[string]map[string]any{
		"s3.GetBucketInfo": {
			"GetBucketLocation":   &s3.GetBucketLocationOutput{},
			"GetBucketVersioning": refusal,
		},
		"s3.PutBucketLifecycleConfiguration": {
			"GetBucketLifecycleConfiguration": &s3.GetBucketLifecycleConfigurationOutput{},
			"PutBucketLifecycleConfiguration": refusal,
		},
	} {
		t.Run(operation, func(t *testing.T) {
			result, err := execute(&fakeAWS{answers: answers}, operation, `{"bucket":"logs"}`)
			if !errors.Is(err, refusal) {
				t.Fatalf("error = %v, want the refusal from AWS", err)
			}
			if result.Output != nil {
				t.Errorf("output = %s, want none", result.Output)
			}
		})
	}
}
