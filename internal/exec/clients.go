package exec

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// Narrow per-service interfaces: exactly the calls the executors make, so
// tests fake them without touching the network.

type STSAPI interface {
	GetCallerIdentity(ctx context.Context, params *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

type S3API interface {
	ListBuckets(ctx context.Context, params *s3.ListBucketsInput, optFns ...func(*s3.Options)) (*s3.ListBucketsOutput, error)
	GetBucketLocation(ctx context.Context, params *s3.GetBucketLocationInput, optFns ...func(*s3.Options)) (*s3.GetBucketLocationOutput, error)
	GetBucketVersioning(ctx context.Context, params *s3.GetBucketVersioningInput, optFns ...func(*s3.Options)) (*s3.GetBucketVersioningOutput, error)
	GetBucketLifecycleConfiguration(ctx context.Context, params *s3.GetBucketLifecycleConfigurationInput, optFns ...func(*s3.Options)) (*s3.GetBucketLifecycleConfigurationOutput, error)
	PutBucketLifecycleConfiguration(ctx context.Context, params *s3.PutBucketLifecycleConfigurationInput, optFns ...func(*s3.Options)) (*s3.PutBucketLifecycleConfigurationOutput, error)
}

type EC2API interface {
	DescribeInstances(ctx context.Context, params *ec2.DescribeInstancesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
	RebootInstances(ctx context.Context, params *ec2.RebootInstancesInput, optFns ...func(*ec2.Options)) (*ec2.RebootInstancesOutput, error)
}

type ECSAPI interface {
	DescribeServices(ctx context.Context, params *ecs.DescribeServicesInput, optFns ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error)
	UpdateService(ctx context.Context, params *ecs.UpdateServiceInput, optFns ...func(*ecs.Options)) (*ecs.UpdateServiceOutput, error)
}

type LogsAPI interface {
	FilterLogEvents(ctx context.Context, params *cloudwatchlogs.FilterLogEventsInput, optFns ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.FilterLogEventsOutput, error)
}

type CloudWatchAPI interface {
	GetMetricStatistics(ctx context.Context, params *cloudwatch.GetMetricStatisticsInput, optFns ...func(*cloudwatch.Options)) (*cloudwatch.GetMetricStatisticsOutput, error)
}

type IAMAPI interface {
	GetRole(ctx context.Context, params *iam.GetRoleInput, optFns ...func(*iam.Options)) (*iam.GetRoleOutput, error)
}

type CostAPI interface {
	GetCostAndUsage(ctx context.Context, params *costexplorer.GetCostAndUsageInput, optFns ...func(*costexplorer.Options)) (*costexplorer.GetCostAndUsageOutput, error)
}

type CFNAPI interface {
	DescribeStacks(ctx context.Context, params *cloudformation.DescribeStacksInput, optFns ...func(*cloudformation.Options)) (*cloudformation.DescribeStacksOutput, error)
	UpdateStack(ctx context.Context, params *cloudformation.UpdateStackInput, optFns ...func(*cloudformation.Options)) (*cloudformation.UpdateStackOutput, error)
}

// Clients is a factory bundle: each field builds a service client from the
// per-invocation aws.Config (scoped credentials + region). Tests fill only
// the fields their scenario needs.
type Clients struct {
	STS            func(aws.Config) STSAPI
	S3             func(aws.Config) S3API
	EC2            func(aws.Config) EC2API
	ECS            func(aws.Config) ECSAPI
	Logs           func(aws.Config) LogsAPI
	CloudWatch     func(aws.Config) CloudWatchAPI
	IAM            func(aws.Config) IAMAPI
	Cost           func(aws.Config) CostAPI
	CloudFormation func(aws.Config) CFNAPI
}

// SDKClients returns the real AWS SDK factory set.
func SDKClients() Clients {
	return Clients{
		STS:            func(cfg aws.Config) STSAPI { return sts.NewFromConfig(cfg) },
		S3:             func(cfg aws.Config) S3API { return s3.NewFromConfig(cfg) },
		EC2:            func(cfg aws.Config) EC2API { return ec2.NewFromConfig(cfg) },
		ECS:            func(cfg aws.Config) ECSAPI { return ecs.NewFromConfig(cfg) },
		Logs:           func(cfg aws.Config) LogsAPI { return cloudwatchlogs.NewFromConfig(cfg) },
		CloudWatch:     func(cfg aws.Config) CloudWatchAPI { return cloudwatch.NewFromConfig(cfg) },
		IAM:            func(cfg aws.Config) IAMAPI { return iam.NewFromConfig(cfg) },
		Cost:           func(cfg aws.Config) CostAPI { return costexplorer.NewFromConfig(cfg) },
		CloudFormation: func(cfg aws.Config) CFNAPI { return cloudformation.NewFromConfig(cfg) },
	}
}
