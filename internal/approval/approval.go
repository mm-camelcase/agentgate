package approval

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/mm-camelcase/agentgate/internal/audit"
	"github.com/mm-camelcase/agentgate/internal/core"
)

const (
	defaultTTL          = 15 * time.Minute
	defaultPollInterval = time.Second
	systemActorID       = "awsgw"
)

type Coordinator struct {
	store        core.Store
	clock        core.Clock
	userID       string
	ttl          time.Duration
	pollInterval time.Duration
	ticks        <-chan time.Time
	entropy      io.Reader
	mu           sync.Mutex
}

type Options struct {
	UserID       string
	TTL          time.Duration
	PollInterval time.Duration
	Ticks        <-chan time.Time
}

func New(store core.Store, clock core.Clock, opts Options) (*Coordinator, error) {
	if store == nil || clock == nil {
		return nil, errors.New("new approval coordinator: store and clock are required")
	}
	if opts.UserID == "" {
		return nil, errors.New("new approval coordinator: user_id is required")
	}
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = defaultTTL
	}
	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}
	return &Coordinator{
		store:        store,
		clock:        clock,
		userID:       opts.UserID,
		ttl:          ttl,
		pollInterval: pollInterval,
		ticks:        opts.Ticks,
		entropy:      ulid.Monotonic(rand.Reader, 0),
	}, nil
}

func (c *Coordinator) Park(ctx context.Context, inv core.Invocation, decision core.Decision) (core.Approval, error) {
	args := inv.Args
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	argsCanonical, err := audit.CanonicalJSONRaw(args)
	if err != nil {
		return core.Approval{}, fmt.Errorf("park approval: canonical args: %w", err)
	}
	argsDigest := digest(argsCanonical)
	channel := approvalChannel(decision)
	now := c.clock.Now().UTC()
	approval := core.Approval{
		ApprovalID:    inv.CorrelationID,
		SessionID:     inv.SessionID,
		Tool:          inv.Tool.Tool,
		ToolVersion:   inv.Tool.Version,
		ArgsCanonical: json.RawMessage(argsCanonical),
		ArgsDigest:    argsDigest,
		Target:        inv.Target,
		Decision:      decision,
		Channel:       channel,
		Status:        core.ApprovalStatusPending,
		RequestedAt:   now,
		ExpiresAt:     now.Add(c.ttl).UTC(),
	}
	event, err := c.event("APPROVAL_PENDING", inv.CorrelationID, inv.SessionID, map[string]any{
		"tool":         inv.Tool.Tool,
		"tool_version": inv.Tool.Version,
		"approval_id":  approval.ApprovalID,
		"channel":      string(channel),
	}, map[string]any{
		"args_digest": approval.ArgsDigest,
		"expires_at":  approval.ExpiresAt.Format(time.RFC3339Nano),
		"target":      mustJSONMap(approval.Target),
	})
	if err != nil {
		return core.Approval{}, err
	}
	if err := c.store.CreateApproval(ctx, approval, event); err != nil {
		return core.Approval{}, fmt.Errorf("park approval: %w", err)
	}
	return approval, nil
}

func (c *Coordinator) Await(ctx context.Context, approvalID string) (core.Approval, error) {
	for {
		approval, ok, err := c.store.GetApproval(ctx, approvalID)
		if err != nil {
			return core.Approval{}, err
		}
		if !ok {
			return core.Approval{}, core.ErrApprovalNotFound
		}
		if approval.Status != core.ApprovalStatusPending {
			return approval, nil
		}
		if !c.clock.Now().UTC().Before(approval.ExpiresAt) {
			return c.Expire(ctx, approval)
		}
		if err := c.waitTick(ctx); err != nil {
			return core.Approval{}, err
		}
	}
}

func (c *Coordinator) Resolve(ctx context.Context, id string, status core.ApprovalStatus, reason, presentedDigest string) (core.Approval, error) {
	approval, ok, err := c.store.GetApproval(ctx, id)
	if err != nil {
		return core.Approval{}, err
	}
	if !ok {
		return core.Approval{}, core.ErrApprovalNotFound
	}
	if approval.Status != core.ApprovalStatusPending {
		return core.Approval{}, core.ErrApprovalConflict
	}
	if !c.clock.Now().UTC().Before(approval.ExpiresAt) {
		return c.Expire(ctx, approval)
	}
	resolution := core.ApprovalResolution{
		Status:           status,
		ResolvedAt:       c.clock.Now().UTC(),
		ResolvedBy:       c.userID,
		ResolutionReason: reason,
		PresentedDigest:  presentedDigest,
	}
	event, err := c.event("APPROVAL_RESOLVED", approval.ApprovalID, approval.SessionID, map[string]any{
		"tool":         approval.Tool,
		"tool_version": approval.ToolVersion,
		"approval_id":  approval.ApprovalID,
		"status":       string(status),
	}, map[string]any{
		"resolved_by":       resolution.ResolvedBy,
		"resolution_reason": resolution.ResolutionReason,
		"presented_digest":  resolution.PresentedDigest,
	})
	if err != nil {
		return core.Approval{}, err
	}
	resolved, err := c.store.ResolveApproval(ctx, approval.ApprovalID, resolution, event)
	if errors.Is(err, core.ErrApprovalConflict) {
		current, ok, getErr := c.store.GetApproval(ctx, approval.ApprovalID)
		if getErr != nil {
			return core.Approval{}, getErr
		}
		if ok {
			return current, core.ErrApprovalConflict
		}
	}
	if err != nil {
		return core.Approval{}, err
	}
	return resolved, nil
}

func (c *Coordinator) Expire(ctx context.Context, approval core.Approval) (core.Approval, error) {
	resolution := core.ApprovalResolution{
		Status:           core.ApprovalStatusExpired,
		ResolvedAt:       c.clock.Now().UTC(),
		ResolvedBy:       "system:expiry",
		ResolutionReason: "expired",
	}
	event, err := c.event("APPROVAL_EXPIRED", approval.ApprovalID, approval.SessionID, map[string]any{
		"tool":         approval.Tool,
		"tool_version": approval.ToolVersion,
		"approval_id":  approval.ApprovalID,
	}, map[string]any{
		"expires_at": approval.ExpiresAt.Format(time.RFC3339Nano),
	})
	if err != nil {
		return core.Approval{}, err
	}
	expired, err := c.store.ResolveApproval(ctx, approval.ApprovalID, resolution, event)
	if errors.Is(err, core.ErrApprovalConflict) {
		current, ok, getErr := c.store.GetApproval(ctx, approval.ApprovalID)
		if getErr != nil {
			return core.Approval{}, getErr
		}
		if ok {
			return current, nil
		}
	}
	if err != nil {
		return core.Approval{}, err
	}
	return expired, nil
}

func (c *Coordinator) waitTick(ctx context.Context) error {
	if c.ticks != nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.ticks:
			return nil
		}
	}

	timer := time.NewTimer(c.pollInterval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *Coordinator) event(eventType, correlationID, sessionID string, subject, payload map[string]any) (core.AuditEvent, error) {
	id, err := c.newULID()
	if err != nil {
		return core.AuditEvent{}, err
	}
	return core.AuditEvent{
		EventID:       id,
		EventType:     eventType,
		OccurredAt:    c.clock.Now().UTC(),
		CorrelationID: correlationID,
		SessionID:     sessionID,
		ActorKind:     core.ActorKindSystem,
		ActorID:       systemActorID,
		Subject:       subject,
		Payload:       payload,
	}, nil
}

func (c *Coordinator) newULID() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	id, err := ulid.New(ulid.Timestamp(c.clock.Now()), c.entropy)
	if err != nil {
		return "", fmt.Errorf("generate ulid: %w", err)
	}
	return id.String(), nil
}

func approvalChannel(decision core.Decision) core.ApprovalChannel {
	if decision.Obligations.ApprovalChannel == string(core.ApprovalChannelOutOfBand) {
		return core.ApprovalChannelOutOfBand
	}
	return core.ApprovalChannelInBand
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func mustJSONMap(v any) map[string]any {
	raw, err := json.Marshal(v)
	if err != nil {
		return map[string]any{"marshal_error": err.Error()}
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return map[string]any{"unmarshal_error": err.Error()}
	}
	return out
}
