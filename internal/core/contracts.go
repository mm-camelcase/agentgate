package core

import "context"

type Store interface {
	AppendAudit(ctx context.Context, e AuditEvent) error
	LatestAuditHash(ctx context.Context) ([]byte, error)
	QueryAudit(ctx context.Context, q AuditQuery) ([]AuditEvent, error)
}
