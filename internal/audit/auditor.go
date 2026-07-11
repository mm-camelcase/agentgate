package audit

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"sync"

	"github.com/oklog/ulid/v2"

	"github.com/mm-camelcase/agentgate/internal/core"
)

type Auditor struct {
	store   core.Store
	clock   core.Clock
	entropy io.Reader
	mu      sync.Mutex
}

func NewAuditor(store core.Store, clock core.Clock) *Auditor {
	return &Auditor{
		store:   store,
		clock:   clock,
		entropy: ulid.Monotonic(rand.Reader, 0),
	}
}

func (a *Auditor) Record(ctx context.Context, e core.AuditEvent) (core.AuditEvent, error) {
	if e.EventID == "" {
		id, err := a.newULID()
		if err != nil {
			return core.AuditEvent{}, err
		}
		e.EventID = id
	}
	if e.OccurredAt.IsZero() {
		e.OccurredAt = a.clock.Now().UTC()
	} else {
		e.OccurredAt = e.OccurredAt.UTC()
	}
	if e.Subject == nil {
		e.Subject = map[string]any{}
	}
	if e.Payload == nil {
		e.Payload = map[string]any{}
	}

	digest, err := PayloadDigest(e.Payload)
	if err != nil {
		return core.AuditEvent{}, fmt.Errorf("compute payload digest: %w", err)
	}
	e.PayloadDigest = digest

	if err := a.store.AppendAudit(ctx, e); err != nil {
		return core.AuditEvent{}, fmt.Errorf("append audit: %w", err)
	}
	return e, nil
}

func (a *Auditor) newULID() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	id, err := ulid.New(ulid.Timestamp(a.clock.Now()), a.entropy)
	if err != nil {
		return "", fmt.Errorf("generate ulid: %w", err)
	}
	return id.String(), nil
}
