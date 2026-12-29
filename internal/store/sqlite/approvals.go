package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mm-camelcase/agentgate/internal/audit"
	"github.com/mm-camelcase/agentgate/internal/core"
)

const selectApprovalSQL = `SELECT approval_id, session_id, tool, tool_version,
args_canonical, args_digest, target, decision, channel, status, requested_at,
expires_at, resolved_at, resolved_by, resolution_reason, presented_digest
FROM approvals`

func (s *Store) CreateApproval(ctx context.Context, a core.Approval, e core.AuditEvent) error {
	if err := validateApprovalForCreate(a); err != nil {
		return err
	}

	argsCanonical, targetJSON, decisionJSON, err := encodeApprovalJSON(a)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("open sqlite connection: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return fmt.Errorf("begin immediate approval create: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		}
	}()

	_, err = conn.ExecContext(ctx, `INSERT INTO approvals (
approval_id, session_id, tool, tool_version, args_canonical, args_digest,
target, decision, channel, status, requested_at, expires_at, resolved_at,
resolved_by, resolution_reason, presented_digest
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ApprovalID,
		a.SessionID,
		a.Tool,
		a.ToolVersion,
		string(argsCanonical),
		a.ArgsDigest,
		string(targetJSON),
		string(decisionJSON),
		string(a.Channel),
		string(a.Status),
		a.RequestedAt.UTC().Format(time.RFC3339Nano),
		a.ExpiresAt.UTC().Format(time.RFC3339Nano),
		nil,
		nil,
		nil,
		nil,
	)
	if err != nil {
		return fmt.Errorf("insert approval: %w", err)
	}

	if err := appendAuditTx(ctx, conn, e); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return fmt.Errorf("commit approval create: %w", err)
	}
	committed = true
	return nil
}

func (s *Store) ResolveApproval(ctx context.Context, id string, r core.ApprovalResolution, e core.AuditEvent) (core.Approval, error) {
	if strings.TrimSpace(id) == "" {
		return core.Approval{}, errors.New("resolve approval: id is required")
	}
	if err := validateApprovalResolution(r); err != nil {
		return core.Approval{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	conn, err := s.db.Conn(ctx)
	if err != nil {
		return core.Approval{}, fmt.Errorf("open sqlite connection: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return core.Approval{}, fmt.Errorf("begin immediate approval resolve: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		}
	}()

	result, err := conn.ExecContext(ctx, `UPDATE approvals
SET status = ?, resolved_at = ?, resolved_by = ?, resolution_reason = ?, presented_digest = ?
WHERE approval_id = ? AND status = 'pending'`,
		string(r.Status),
		r.ResolvedAt.UTC().Format(time.RFC3339Nano),
		nullableString(r.ResolvedBy),
		nullableString(r.ResolutionReason),
		nullableString(r.PresentedDigest),
		id,
	)
	if err != nil {
		return core.Approval{}, fmt.Errorf("update approval: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return core.Approval{}, fmt.Errorf("read approval rows affected: %w", err)
	}
	if affected == 0 {
		var exists int
		if err := conn.QueryRowContext(ctx, "SELECT COUNT(*) FROM approvals WHERE approval_id = ?", id).Scan(&exists); err != nil {
			return core.Approval{}, fmt.Errorf("check approval conflict: %w", err)
		}
		if exists == 0 {
			return core.Approval{}, core.ErrApprovalNotFound
		}
		return core.Approval{}, core.ErrApprovalConflict
	}

	approval, err := scanApproval(conn.QueryRowContext(ctx, selectApprovalSQL+" WHERE approval_id = ?", id))
	if err != nil {
		return core.Approval{}, err
	}
	if err := appendAuditTx(ctx, conn, e); err != nil {
		return core.Approval{}, err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return core.Approval{}, fmt.Errorf("commit approval resolve: %w", err)
	}
	committed = true
	return approval, nil
}

func (s *Store) GetApproval(ctx context.Context, id string) (core.Approval, bool, error) {
	if strings.TrimSpace(id) == "" {
		return core.Approval{}, false, errors.New("get approval: id is required")
	}
	approval, err := scanApproval(s.db.QueryRowContext(ctx, selectApprovalSQL+" WHERE approval_id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return core.Approval{}, false, nil
	}
	if err != nil {
		return core.Approval{}, false, err
	}
	return approval, true, nil
}

func (s *Store) ListApprovals(ctx context.Context, status string, limit int) ([]core.Approval, error) {
	if limit <= 0 {
		limit = defaultQueryLimit
	}
	if limit > maxQueryLimit {
		limit = maxQueryLimit
	}

	query := selectApprovalSQL
	args := []any{}
	if status != "" {
		query += " WHERE status = ?"
		args = append(args, status)
	}
	query += " ORDER BY requested_at ASC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list approvals: %w", err)
	}
	defer rows.Close()

	approvals := make([]core.Approval, 0)
	for rows.Next() {
		approval, err := scanApproval(rows)
		if err != nil {
			return nil, err
		}
		approvals = append(approvals, approval)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate approvals: %w", err)
	}
	return approvals, nil
}

func validateApprovalForCreate(a core.Approval) error {
	if a.ApprovalID == "" {
		return errors.New("create approval: approval_id is required")
	}
	if a.SessionID == "" {
		return errors.New("create approval: session_id is required")
	}
	if a.Tool == "" {
		return errors.New("create approval: tool is required")
	}
	if a.ToolVersion <= 0 {
		return errors.New("create approval: tool_version is required")
	}
	if len(a.ArgsCanonical) == 0 {
		return errors.New("create approval: args_canonical is required")
	}
	if a.ArgsDigest == "" {
		return errors.New("create approval: args_digest is required")
	}
	switch a.Channel {
	case core.ApprovalChannelInBand, core.ApprovalChannelOutOfBand:
	default:
		return fmt.Errorf("create approval: unsupported channel %q", a.Channel)
	}
	if a.Status != core.ApprovalStatusPending {
		return fmt.Errorf("create approval: status %q must be pending", a.Status)
	}
	if a.RequestedAt.IsZero() {
		return errors.New("create approval: requested_at is required")
	}
	if a.ExpiresAt.IsZero() {
		return errors.New("create approval: expires_at is required")
	}
	if !a.ExpiresAt.After(a.RequestedAt) {
		return errors.New("create approval: expires_at must be after requested_at")
	}
	return nil
}

func validateApprovalResolution(r core.ApprovalResolution) error {
	switch r.Status {
	case core.ApprovalStatusApproved, core.ApprovalStatusDenied, core.ApprovalStatusExpired:
	default:
		return fmt.Errorf("resolve approval: unsupported status %q", r.Status)
	}
	if r.ResolvedAt.IsZero() {
		return errors.New("resolve approval: resolved_at is required")
	}
	if strings.TrimSpace(r.ResolvedBy) == "" {
		return errors.New("resolve approval: resolved_by is required")
	}
	if r.Status == core.ApprovalStatusDenied && strings.TrimSpace(r.ResolutionReason) == "" {
		return errors.New("resolve approval: resolution_reason is required for deny")
	}
	return nil
}

func encodeApprovalJSON(a core.Approval) ([]byte, []byte, []byte, error) {
	argsCanonical, err := audit.CanonicalJSONRaw(a.ArgsCanonical)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("canonical approval args: %w", err)
	}
	targetJSON, err := audit.CanonicalJSON(a.Target)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("canonical approval target: %w", err)
	}
	decisionJSON, err := audit.CanonicalJSON(a.Decision)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("canonical approval decision: %w", err)
	}
	return argsCanonical, targetJSON, decisionJSON, nil
}

func scanApproval(row rowScanner) (core.Approval, error) {
	var approval core.Approval
	var argsCanonical string
	var targetRaw string
	var decisionRaw string
	var channel string
	var status string
	var requestedAt string
	var expiresAt string
	var resolvedAt sql.NullString
	var resolvedBy sql.NullString
	var resolutionReason sql.NullString
	var presentedDigest sql.NullString

	if err := row.Scan(
		&approval.ApprovalID,
		&approval.SessionID,
		&approval.Tool,
		&approval.ToolVersion,
		&argsCanonical,
		&approval.ArgsDigest,
		&targetRaw,
		&decisionRaw,
		&channel,
		&status,
		&requestedAt,
		&expiresAt,
		&resolvedAt,
		&resolvedBy,
		&resolutionReason,
		&presentedDigest,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return core.Approval{}, err
		}
		return core.Approval{}, fmt.Errorf("scan approval: %w", err)
	}

	if err := json.Unmarshal([]byte(targetRaw), &approval.Target); err != nil {
		return core.Approval{}, fmt.Errorf("decode approval target: %w", err)
	}
	approval.ArgsCanonical = json.RawMessage(argsCanonical)
	if err := json.Unmarshal([]byte(decisionRaw), &approval.Decision); err != nil {
		return core.Approval{}, fmt.Errorf("decode approval decision: %w", err)
	}
	parsedRequestedAt, err := time.Parse(time.RFC3339Nano, requestedAt)
	if err != nil {
		return core.Approval{}, fmt.Errorf("parse approval requested_at: %w", err)
	}
	parsedExpiresAt, err := time.Parse(time.RFC3339Nano, expiresAt)
	if err != nil {
		return core.Approval{}, fmt.Errorf("parse approval expires_at: %w", err)
	}
	approval.Channel = core.ApprovalChannel(channel)
	approval.Status = core.ApprovalStatus(status)
	approval.RequestedAt = parsedRequestedAt.UTC()
	approval.ExpiresAt = parsedExpiresAt.UTC()
	if resolvedAt.Valid {
		parsedResolvedAt, err := time.Parse(time.RFC3339Nano, resolvedAt.String)
		if err != nil {
			return core.Approval{}, fmt.Errorf("parse approval resolved_at: %w", err)
		}
		parsedResolvedAt = parsedResolvedAt.UTC()
		approval.ResolvedAt = &parsedResolvedAt
	}
	if resolvedBy.Valid {
		approval.ResolvedBy = resolvedBy.String
	}
	if resolutionReason.Valid {
		approval.ResolutionReason = resolutionReason.String
	}
	if presentedDigest.Valid {
		approval.PresentedDigest = presentedDigest.String
	}
	return approval, nil
}
