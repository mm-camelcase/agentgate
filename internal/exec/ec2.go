package exec

import (
	"context"
	"errors"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
)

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

func execRebootInstance(ctx context.Context, r *Registry, cfg aws.Config, args map[string]any) (any, error) {
	if r.clients.EC2 == nil {
		return nil, errors.New("ec2 client not configured")
	}
	instanceID := argString(args, "instance_id")
	if _, err := r.clients.EC2(cfg).RebootInstances(ctx, &ec2.RebootInstancesInput{
		InstanceIds: []string{instanceID},
	}); err != nil {
		return nil, err
	}
	return map[string]any{
		"reboot_requested": true,
		"instance_id":      instanceID,
	}, nil
}
