// Package broker mints short-lived, scoped STS credentials per invocation
// (specs/M4-broker-execution.md). Its contract is narrow by design: the
// credential provider it returns is consumed inside the Executor and must
// never be serialised into any response, log, or audit payload.
package broker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/mm-camelcase/agentgate/internal/audit"
	"github.com/mm-camelcase/agentgate/internal/core"
)

// MaxTTLSeconds is a hard cap enforced in Go regardless of what policy asks
// for: the broker never issues a credential that outlives it.
const MaxTTLSeconds = 900

// STSAPI is the narrow slice of the STS client the broker uses; tests fake it.
type STSAPI interface {
	AssumeRole(ctx context.Context, params *sts.AssumeRoleInput, optFns ...func(*sts.Options)) (*sts.AssumeRoleOutput, error)
}

type Broker struct {
	stsClient     STSAPI
	catalog       core.Catalog
	auditor       *audit.Auditor
	roleARN       string
	mutateRoleARN string
	useRiskRoles  bool
	externalID    string
}

func New(stsClient STSAPI, catalog core.Catalog, auditor *audit.Auditor, roleARN, externalID string) (*Broker, error) {
	if stsClient == nil || catalog == nil || auditor == nil {
		return nil, errors.New("new broker: sts client, catalog, and auditor are required")
	}
	if roleARN == "" {
		return nil, errors.New("new broker: role ARN is required")
	}
	return &Broker{
		stsClient:  stsClient,
		catalog:    catalog,
		auditor:    auditor,
		roleARN:    roleARN,
		externalID: externalID,
	}, nil
}

func NewWithRoles(stsClient STSAPI, catalog core.Catalog, auditor *audit.Auditor, readonlyRoleARN, mutateRoleARN, externalID string) (*Broker, error) {
	if mutateRoleARN == "" {
		return nil, errors.New("new broker: mutate role ARN is required")
	}
	b, err := New(stsClient, catalog, auditor, readonlyRoleARN, externalID)
	if err != nil {
		return nil, err
	}
	b.mutateRoleARN = mutateRoleARN
	b.useRiskRoles = true
	return b, nil
}

func (b *Broker) Credentials(ctx context.Context, inv core.Invocation, d core.Decision) (aws.CredentialsProvider, error) {
	if err := b.checkBindings(inv); err != nil {
		return nil, err
	}
	roleARN, err := b.roleARNFor(inv)
	if err != nil {
		return nil, err
	}

	ttl := d.Obligations.CredentialTTLSeconds
	if ttl == 0 {
		ttl = MaxTTLSeconds
	}
	if ttl < 0 || ttl > MaxTTLSeconds {
		return nil, fmt.Errorf("broker: credential ttl %ds exceeds the %ds cap", ttl, MaxTTLSeconds)
	}

	// Last gate before STS: the role must live in the account the invocation
	// targets. See ErrAccountBinding.
	if err := checkAccountBinding(roleARN, inv.Target.Account); err != nil {
		return nil, err
	}

	doc := SessionPolicyDocument(inv.Tool, d, inv.Target)
	policyJSON, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("broker: marshal session policy: %w", err)
	}
	scopeDigest, err := scopeDigest(doc)
	if err != nil {
		return nil, err
	}

	input := &sts.AssumeRoleInput{
		RoleArn:         aws.String(roleARN),
		RoleSessionName: aws.String(inv.CorrelationID),
		Policy:          aws.String(string(policyJSON)),
		DurationSeconds: aws.Int32(int32(ttl)),
	}
	if b.externalID != "" {
		input.ExternalId = aws.String(b.externalID)
	}

	out, err := b.stsClient.AssumeRole(ctx, input)
	if err != nil {
		// Never wrap the raw STS error into agent-visible paths; the message
		// here goes to audit/logs only and STS errors carry no secrets.
		return nil, fmt.Errorf("broker: assume role: %w", err)
	}
	if out.Credentials == nil || out.Credentials.AccessKeyId == nil ||
		out.Credentials.SecretAccessKey == nil || out.Credentials.SessionToken == nil {
		return nil, errors.New("broker: assume role returned incomplete credentials")
	}
	if err := checkAssumedRoleAccount(out, inv.Target.Account); err != nil {
		return nil, err
	}

	if _, err := b.auditor.Record(ctx, core.AuditEvent{
		EventType:     "CREDENTIAL_ISSUED",
		CorrelationID: inv.CorrelationID,
		SessionID:     inv.SessionID,
		ActorKind:     core.ActorKindSystem,
		ActorID:       "awsgw",
		Subject: map[string]any{
			"role_arn":     roleARN,
			"ttl_seconds":  ttl,
			"scope_digest": scopeDigest,
		},
		Payload: map[string]any{
			"role_arn":     roleARN,
			"ttl_seconds":  ttl,
			"scope_digest": scopeDigest,
		},
	}); err != nil {
		// Rule 2: an issuance that cannot be recorded is not usable.
		return nil, err
	}

	creds := aws.Credentials{
		AccessKeyID:     *out.Credentials.AccessKeyId,
		SecretAccessKey: *out.Credentials.SecretAccessKey,
		SessionToken:    *out.Credentials.SessionToken,
		Source:          "awsgw-broker",
	}
	if out.Credentials.Expiration != nil {
		creds.CanExpire = true
		creds.Expires = *out.Credentials.Expiration
	}
	return aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return creds, nil
	}), nil
}

func (b *Broker) roleARNFor(inv core.Invocation) (string, error) {
	if !b.useRiskRoles {
		return b.roleARN, nil
	}
	if inv.Tool.RiskClass == core.RiskClassReadOnly {
		return b.roleARN, nil
	}
	if b.mutateRoleARN == "" {
		return "", errors.New("broker: mutate role ARN is required for mutating invocation")
	}
	return b.mutateRoleARN, nil
}

// checkBindings is the defence-in-depth guard (design §8): the broker
// refuses to mint credentials exceeding the CATALOGUED tool's declared
// bindings, even if handed a widened tool copy.
func (b *Broker) checkBindings(inv core.Invocation) error {
	if inv.Tool.Bindings.AWS == nil || len(inv.Tool.Bindings.AWS.Permissions) == 0 {
		return errors.New("broker: tool has no AWS binding")
	}
	catalogued, ok := b.catalog.Get(inv.Tool.Tool, inv.Tool.Version)
	if !ok {
		return fmt.Errorf("broker: tool %s v%d is not in the catalogue", inv.Tool.Tool, inv.Tool.Version)
	}
	if catalogued.Bindings.AWS == nil {
		return fmt.Errorf("broker: catalogued tool %s v%d has no AWS binding", inv.Tool.Tool, inv.Tool.Version)
	}
	declared := make(map[string]struct{}, len(catalogued.Bindings.AWS.Permissions))
	for _, permission := range catalogued.Bindings.AWS.Permissions {
		declared[permission] = struct{}{}
	}
	for _, permission := range inv.Tool.Bindings.AWS.Permissions {
		if _, ok := declared[permission]; !ok {
			return fmt.Errorf("broker: permission %s is not declared by the catalogued tool", permission)
		}
	}
	return nil
}

// SessionPolicyDocument builds the inline session policy for an invocation.
// Exported so acceptance tests can recompute the expected scope digest.
func SessionPolicyDocument(tool core.ToolDef, d core.Decision, target core.PolicyTarget) map[string]any {
	resources := []string{"*"}
	if tool.Bindings.AWS != nil && len(tool.Bindings.AWS.ResourceARNs) > 0 {
		resources = append([]string(nil), tool.Bindings.AWS.ResourceARNs...)
	}
	var actions []string
	if tool.Bindings.AWS != nil {
		actions = append([]string(nil), tool.Bindings.AWS.Permissions...)
	}

	statement := map[string]any{
		"Effect":   "Allow",
		"Action":   actions,
		"Resource": resources,
	}
	regions := d.Obligations.RestrictRegions
	if len(regions) == 0 && target.Region != "" && !globalOperation(tool) {
		regions = []string{target.Region}
	}
	if len(regions) > 0 {
		statement["Condition"] = map[string]any{
			"StringEquals": map[string]any{
				"aws:RequestedRegion": regions,
			},
		}
	}
	return map[string]any{
		"Version":   "2012-10-17",
		"Statement": []any{statement},
	}
}

// globalOperation reports whether the tool's AWS operation targets a global
// endpoint, where an implicit aws:RequestedRegion condition (derived from a
// config default rather than an explicit policy obligation) would wrongly
// deny the call. Policy-driven restrict_regions obligations always apply.
func globalOperation(tool core.ToolDef) bool {
	if tool.Bindings.AWS == nil {
		return false
	}
	operation := tool.Bindings.AWS.Operation
	if operation == "s3.ListBuckets" {
		return true
	}
	for _, prefix := range []string{"iam.", "sts.", "ce."} {
		if strings.HasPrefix(operation, prefix) {
			return true
		}
	}
	return false
}

func scopeDigest(doc map[string]any) (string, error) {
	canonical, err := audit.CanonicalJSON(doc)
	if err != nil {
		return "", fmt.Errorf("broker: canonical session policy: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}
