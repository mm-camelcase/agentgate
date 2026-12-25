package broker

import (
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
)

func TestCheckAccountBinding(t *testing.T) {
	t.Parallel()

	const role = "arn:aws:iam::123456789012:role/awsgw-mutate"
	cases := []struct {
		name    string
		roleARN string
		target  string
		wantErr string // empty means the binding holds
	}{
		{name: "role lives in the target account", roleARN: role, target: "123456789012"},
		{name: "role with a path lives in the target account", roleARN: "arn:aws:iam::123456789012:role/gateway/awsgw-mutate", target: "123456789012"},
		{name: "role lives in another account", roleARN: role, target: "210987654321", wantErr: "is not the account of role"},
		{name: "no target account", roleARN: role, target: "", wantErr: "names no target account"},
		{name: "target is not an exact match", roleARN: role, target: "123456789012 ", wantErr: "is not the account of role"},
		{name: "empty role ARN", roleARN: "", target: "123456789012", wantErr: "is not an ARN"},
		{name: "role ARN with too few sections", roleARN: "arn:aws:iam::123456789012", target: "123456789012", wantErr: "is not an ARN"},
		{name: "IAM user, not a role", roleARN: "arn:aws:iam::123456789012:user/someone", target: "123456789012", wantErr: "is not an iam role ARN"},
		{name: "role ARN from another service", roleARN: "arn:aws:s3::123456789012:role/awsgw-mutate", target: "123456789012", wantErr: "is not an iam role ARN"},
		{name: "role ARN without an account", roleARN: "arn:aws:iam:::role/awsgw-mutate", target: "", wantErr: "carries no 12-digit account ID"},
		{name: "role ARN with a short account", roleARN: "arn:aws:iam::12345:role/awsgw-mutate", target: "12345", wantErr: "carries no 12-digit account ID"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assertBinding(t, checkAccountBinding(tc.roleARN, tc.target), tc.wantErr)
		})
	}
}

func TestCheckAssumedRoleAccount(t *testing.T) {
	t.Parallel()

	session := func(arn string) *sts.AssumeRoleOutput {
		return &sts.AssumeRoleOutput{AssumedRoleUser: &ststypes.AssumedRoleUser{Arn: aws.String(arn)}}
	}
	cases := []struct {
		name    string
		out     *sts.AssumeRoleOutput
		target  string
		wantErr string // empty means the binding holds
	}{
		{name: "session is in the target account", out: session("arn:aws:sts::123456789012:assumed-role/awsgw-mutate/01SESSION"), target: "123456789012"},
		{name: "session is in another account", out: session("arn:aws:sts::210987654321:assumed-role/awsgw-mutate/01SESSION"), target: "123456789012", wantErr: "is not in target account"},
		{name: "nil response", out: nil, target: "123456789012", wantErr: "does not identify the assumed role"},
		{name: "response without an assumed role user", out: &sts.AssumeRoleOutput{}, target: "123456789012", wantErr: "does not identify the assumed role"},
		{name: "assumed role user without an ARN", out: &sts.AssumeRoleOutput{AssumedRoleUser: &ststypes.AssumedRoleUser{}}, target: "123456789012", wantErr: "does not identify the assumed role"},
		{name: "ARN is the role, not a session", out: session("arn:aws:iam::123456789012:role/awsgw-mutate"), target: "123456789012", wantErr: "is not an sts assumed-role ARN"},
		{name: "ARN is not an ARN", out: session("awsgw-mutate"), target: "123456789012", wantErr: "is not an ARN"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assertBinding(t, checkAssumedRoleAccount(tc.out, tc.target), tc.wantErr)
		})
	}
}

func assertBinding(t *testing.T, err error, wantErr string) {
	t.Helper()
	if wantErr == "" {
		if err != nil {
			t.Fatalf("error = %v, want the binding to hold", err)
		}
		return
	}
	if !errors.Is(err, ErrAccountBinding) {
		t.Fatalf("error = %v, want ErrAccountBinding", err)
	}
	if !strings.Contains(err.Error(), wantErr) {
		t.Fatalf("error = %q, want it to contain %q", err, wantErr)
	}
}
