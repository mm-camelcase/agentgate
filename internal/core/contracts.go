package core

import (
	"context"
	"encoding/json"

	"github.com/aws/aws-sdk-go-v2/aws"
)

type Store interface {
	AppendAudit(ctx context.Context, e AuditEvent) error
	LatestAuditHash(ctx context.Context) ([]byte, error)
	QueryAudit(ctx context.Context, q AuditQuery) ([]AuditEvent, error)
	CreateApproval(ctx context.Context, a Approval, e AuditEvent) error
	ResolveApproval(ctx context.Context, id string, r ApprovalResolution, e AuditEvent) (Approval, error)
	GetApproval(ctx context.Context, id string) (Approval, bool, error)
	ListApprovals(ctx context.Context, status string, limit int) ([]Approval, error)
}

type Catalog interface {
	Load(dir string) error
	Tools() []ToolDef
	Get(name string, version int) (ToolDef, bool)
	ValidateArgs(tool ToolDef, raw json.RawMessage) error
}

type PolicyEngine interface {
	Evaluate(ctx context.Context, in PolicyInput) (Decision, error)
}

type Broker interface {
	Credentials(ctx context.Context, inv Invocation, d Decision) (aws.CredentialsProvider, error)
}

type Executor interface {
	Execute(ctx context.Context, inv Invocation, creds aws.CredentialsProvider) (ExecResult, error)
}
