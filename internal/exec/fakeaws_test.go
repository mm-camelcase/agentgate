package exec_test

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/mm-camelcase/agentgate/internal/exec"
)

// fakeAWS stands in for every AWS service the actions under test call. It
// records each request and answers from a script. A call with no scripted
// answer fails, so an action cannot make a call its test does not name.
type fakeAWS struct {
	answers map[string]any // AWS call name to its output, an error, or []any of those to use in turn
	configs []aws.Config   // the config each client was built with
	calls   []any          // the inputs received, in order
}

func answer[Out any](f *fakeAWS, call string, input any) (*Out, error) {
	f.calls = append(f.calls, input)
	next := f.answers[call]
	if inTurn, ok := next.([]any); ok {
		if len(inTurn) == 0 {
			return nil, fmt.Errorf("fake AWS has no more answers for %s", call)
		}
		next, f.answers[call] = inTurn[0], inTurn[1:]
	}
	switch scripted := next.(type) {
	case *Out:
		return scripted, nil
	case error:
		return nil, scripted
	default:
		return nil, fmt.Errorf("fake AWS has no answer for %s", call)
	}
}

func (f *fakeAWS) clients() exec.Clients {
	return exec.Clients{
		STS:            func(cfg aws.Config) exec.STSAPI { return f.with(cfg) },
		S3:             func(cfg aws.Config) exec.S3API { return f.with(cfg) },
		EC2:            func(cfg aws.Config) exec.EC2API { return f.with(cfg) },
		ECS:            func(cfg aws.Config) exec.ECSAPI { return f.with(cfg) },
		Logs:           func(cfg aws.Config) exec.LogsAPI { return f.with(cfg) },
		CloudWatch:     func(cfg aws.Config) exec.CloudWatchAPI { return f.with(cfg) },
		Cost:           func(cfg aws.Config) exec.CostAPI { return f.with(cfg) },
		CloudFormation: func(cfg aws.Config) exec.CFNAPI { return f.with(cfg) },
	}
}

func (f *fakeAWS) with(cfg aws.Config) *fakeAWS {
	f.configs = append(f.configs, cfg)
	return f
}

func (f *fakeAWS) GetCallerIdentity(_ context.Context, in *sts.GetCallerIdentityInput, _ ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	return answer[sts.GetCallerIdentityOutput](f, "GetCallerIdentity", in)
}

func (f *fakeAWS) ListBuckets(_ context.Context, in *s3.ListBucketsInput, _ ...func(*s3.Options)) (*s3.ListBucketsOutput, error) {
	return answer[s3.ListBucketsOutput](f, "ListBuckets", in)
}

func (f *fakeAWS) GetBucketLocation(_ context.Context, in *s3.GetBucketLocationInput, _ ...func(*s3.Options)) (*s3.GetBucketLocationOutput, error) {
	return answer[s3.GetBucketLocationOutput](f, "GetBucketLocation", in)
}

func (f *fakeAWS) GetBucketVersioning(_ context.Context, in *s3.GetBucketVersioningInput, _ ...func(*s3.Options)) (*s3.GetBucketVersioningOutput, error) {
	return answer[s3.GetBucketVersioningOutput](f, "GetBucketVersioning", in)
}

func (f *fakeAWS) GetBucketLifecycleConfiguration(_ context.Context, in *s3.GetBucketLifecycleConfigurationInput, _ ...func(*s3.Options)) (*s3.GetBucketLifecycleConfigurationOutput, error) {
	return answer[s3.GetBucketLifecycleConfigurationOutput](f, "GetBucketLifecycleConfiguration", in)
}

func (f *fakeAWS) PutBucketLifecycleConfiguration(_ context.Context, in *s3.PutBucketLifecycleConfigurationInput, _ ...func(*s3.Options)) (*s3.PutBucketLifecycleConfigurationOutput, error) {
	return answer[s3.PutBucketLifecycleConfigurationOutput](f, "PutBucketLifecycleConfiguration", in)
}

func (f *fakeAWS) DescribeInstances(_ context.Context, in *ec2.DescribeInstancesInput, _ ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	return answer[ec2.DescribeInstancesOutput](f, "DescribeInstances", in)
}

func (f *fakeAWS) RebootInstances(_ context.Context, in *ec2.RebootInstancesInput, _ ...func(*ec2.Options)) (*ec2.RebootInstancesOutput, error) {
	return answer[ec2.RebootInstancesOutput](f, "RebootInstances", in)
}

func (f *fakeAWS) DescribeServices(_ context.Context, in *ecs.DescribeServicesInput, _ ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error) {
	return answer[ecs.DescribeServicesOutput](f, "DescribeServices", in)
}

func (f *fakeAWS) UpdateService(_ context.Context, in *ecs.UpdateServiceInput, _ ...func(*ecs.Options)) (*ecs.UpdateServiceOutput, error) {
	return answer[ecs.UpdateServiceOutput](f, "UpdateService", in)
}

func (f *fakeAWS) FilterLogEvents(_ context.Context, in *cloudwatchlogs.FilterLogEventsInput, _ ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.FilterLogEventsOutput, error) {
	return answer[cloudwatchlogs.FilterLogEventsOutput](f, "FilterLogEvents", in)
}

func (f *fakeAWS) GetMetricStatistics(_ context.Context, in *cloudwatch.GetMetricStatisticsInput, _ ...func(*cloudwatch.Options)) (*cloudwatch.GetMetricStatisticsOutput, error) {
	return answer[cloudwatch.GetMetricStatisticsOutput](f, "GetMetricStatistics", in)
}

func (f *fakeAWS) GetCostAndUsage(_ context.Context, in *costexplorer.GetCostAndUsageInput, _ ...func(*costexplorer.Options)) (*costexplorer.GetCostAndUsageOutput, error) {
	return answer[costexplorer.GetCostAndUsageOutput](f, "GetCostAndUsage", in)
}

func (f *fakeAWS) DescribeStacks(_ context.Context, in *cloudformation.DescribeStacksInput, _ ...func(*cloudformation.Options)) (*cloudformation.DescribeStacksOutput, error) {
	return answer[cloudformation.DescribeStacksOutput](f, "DescribeStacks", in)
}

func (f *fakeAWS) UpdateStack(_ context.Context, in *cloudformation.UpdateStackInput, _ ...func(*cloudformation.Options)) (*cloudformation.UpdateStackOutput, error) {
	return answer[cloudformation.UpdateStackOutput](f, "UpdateStack", in)
}
