package broker

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// ErrAccountBinding marks a refusal to issue credentials because the broker
// could not prove that they belong to the invocation's target account.
//
// The target account is what policy evaluated (it picks the environment, and
// so whether a human must approve) and what the audit log records. The agent
// supplies it in the tool arguments. The role the broker assumes comes from
// config. Unless the two name the same account, an agent could name an
// account that policy treats leniently and act in the account the role really
// lives in. The broker therefore fails closed on any mismatch.
var ErrAccountBinding = errors.New("broker: account binding")

var accountIDPattern = regexp.MustCompile(`^[0-9]{12}$`)

// checkAccountBinding refuses unless roleARN is an IAM role in targetAccount.
// It runs before any STS call, so a refused invocation assumes nothing.
//
// An empty target account is refused too: a tool that takes no account
// argument gets its target from config default_account, and without one there
// is nothing to bind the role to.
func checkAccountBinding(roleARN, targetAccount string) error {
	roleAccount, err := arnAccount(roleARN, "iam", "role/")
	if err != nil {
		return fmt.Errorf("%w: role to assume: %w", ErrAccountBinding, err)
	}
	if targetAccount == "" {
		return fmt.Errorf("%w: the invocation names no target account, so role %s cannot be bound to one (set default_account for tools that take no account argument)", ErrAccountBinding, roleARN)
	}
	if targetAccount != roleAccount {
		return fmt.Errorf("%w: target account %s is not the account of role %s; refusing to assume it", ErrAccountBinding, targetAccount, roleARN)
	}
	return nil
}

// checkAssumedRoleAccount is the second half of the binding: it reads the
// identity STS itself reports for the new session (the same account
// sts:GetCallerIdentity would return for these credentials) and refuses to
// hand the credentials on unless that account is the target account. A
// response that does not identify the session is refused as well.
func checkAssumedRoleAccount(out *sts.AssumeRoleOutput, targetAccount string) error {
	if out == nil || out.AssumedRoleUser == nil || out.AssumedRoleUser.Arn == nil {
		return fmt.Errorf("%w: assume role response does not identify the assumed role; credentials discarded", ErrAccountBinding)
	}
	assumedARN := *out.AssumedRoleUser.Arn
	assumedAccount, err := arnAccount(assumedARN, "sts", "assumed-role/")
	if err != nil {
		return fmt.Errorf("%w: assumed role: %w; credentials discarded", ErrAccountBinding, err)
	}
	if assumedAccount != targetAccount {
		return fmt.Errorf("%w: STS issued credentials for %s, which is not in target account %s; credentials discarded", ErrAccountBinding, assumedARN, targetAccount)
	}
	return nil
}

// arnAccount returns the 12-digit account ID of an ARN after checking that it
// is the kind of ARN the caller expects. Anything else is an error: a value
// the broker cannot read is never treated as a match.
func arnAccount(value, service, resourcePrefix string) (string, error) {
	parsed, err := arn.Parse(value)
	if err != nil {
		return "", fmt.Errorf("%q is not an ARN", value)
	}
	if parsed.Service != service || !strings.HasPrefix(parsed.Resource, resourcePrefix) {
		return "", fmt.Errorf("%q is not an %s %s ARN", value, service, strings.TrimSuffix(resourcePrefix, "/"))
	}
	if !accountIDPattern.MatchString(parsed.AccountID) {
		return "", fmt.Errorf("%q carries no 12-digit account ID", value)
	}
	return parsed.AccountID, nil
}
