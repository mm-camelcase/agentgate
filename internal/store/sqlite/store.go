package sqlite

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	sqlitedriver "modernc.org/sqlite"
	sqlitelib "modernc.org/sqlite/lib"

	"github.com/mm-camelcase/agentgate/internal/audit"
	"github.com/mm-camelcase/agentgate/internal/core"
	"github.com/mm-camelcase/agentgate/internal/store/migrations"
)

const (
	defaultQueryLimit = 50
	maxQueryLimit     = 500

	// maxWALAttempts bounds enableWAL. Each attempt first waits its turn for
	// the write lock, so more than a few means something else is wrong.
	maxWALAttempts = 100
)

const selectApprovalSQL = `SELECT approval_id, session_id, tool, tool_version,
args_canonical, args_digest, target, decision, channel, status, requested_at,
expires_at, resolved_at, resolved_by, resolution_reason, presented_digest
FROM approvals`

type Store struct {
	db *sql.DB
	mu sync.Mutex
}

func Open(ctx context.Context, path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("open sqlite store: path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create sqlite data dir: %w", err)
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	store := &Store{db: db}
	if err := store.configure(ctx); err != nil {
		db.Close()
		return nil, err
	}
	if err := store.migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) AppendAudit(ctx context.Context, e core.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("open sqlite connection: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return fmt.Errorf("begin immediate audit append: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		}
	}()

	if err := appendAuditTx(ctx, conn, e); err != nil {
		return err
	}

	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return fmt.Errorf("commit audit append: %w", err)
	}
	committed = true
	return nil
}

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

func (s *Store) LatestAuditHash(ctx context.Context) ([]byte, error) {
	var encoded string
	err := s.db.QueryRowContext(ctx, "SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1").Scan(&encoded)
	if errors.Is(err, sql.ErrNoRows) {
		encoded = audit.GenesisHash
	} else if err != nil {
		return nil, fmt.Errorf("query latest audit hash: %w", err)
	}

	decoded, err := hex.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode latest audit hash: %w", err)
	}
	return decoded, nil
}

func (s *Store) QueryAudit(ctx context.Context, q core.AuditQuery) ([]core.AuditEvent, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = defaultQueryLimit
	}
	if limit > maxQueryLimit {
		limit = maxQueryLimit
	}

	clauses := []string{"1=1"}
	args := make([]any, 0, 4)
	if q.EventType != "" {
		clauses = append(clauses, "event_type = ?")
		args = append(args, q.EventType)
	}
	if q.CorrelationID != "" {
		clauses = append(clauses, "correlation_id = ?")
		args = append(args, q.CorrelationID)
	}
	if !q.Since.IsZero() {
		clauses = append(clauses, "occurred_at >= ?")
		args = append(args, q.Since.UTC().Format(time.RFC3339Nano))
	}
	args = append(args, limit)

	query := `SELECT event_id, seq, event_type, occurred_at, correlation_id,
session_id, actor_kind, actor_id, subject, payload, payload_digest, prev_hash,
event_hash FROM audit_events WHERE ` + strings.Join(clauses, " AND ") + ` ORDER BY seq ASC LIMIT ?`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query audit events: %w", err)
	}
	defer rows.Close()

	events := make([]core.AuditEvent, 0)
	for rows.Next() {
		event, err := scanAuditEvent(rows)
		if err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit events: %w", err)
	}
	return events, nil
}

func (s *Store) AuditEvents(ctx context.Context, fromSeq int64) ([]core.AuditEvent, error) {
	if fromSeq < 1 {
		fromSeq = 1
	}
	rows, err := s.db.QueryContext(ctx, `SELECT event_id, seq, event_type, occurred_at,
correlation_id, session_id, actor_kind, actor_id, subject, payload,
payload_digest, prev_hash, event_hash FROM audit_events WHERE seq >= ? ORDER BY seq ASC`, fromSeq)
	if err != nil {
		return nil, fmt.Errorf("query audit events for verification: %w", err)
	}
	defer rows.Close()

	var events []core.AuditEvent
	for rows.Next() {
		event, err := scanAuditEvent(rows)
		if err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit verification events: %w", err)
	}
	return events, nil
}

func (s *Store) Verify(ctx context.Context, fromSeq int64) (audit.VerifyResult, error) {
	if fromSeq < 1 {
		fromSeq = 1
	}

	prevHash := audit.GenesisHash
	if fromSeq > 1 {
		err := s.db.QueryRowContext(ctx, "SELECT event_hash FROM audit_events WHERE seq = ?", fromSeq-1).Scan(&prevHash)
		if err != nil {
			return audit.VerifyResult{}, fmt.Errorf("read previous audit hash: %w", err)
		}
	}

	events, err := s.AuditEvents(ctx, fromSeq)
	if err != nil {
		return audit.VerifyResult{}, err
	}
	return audit.VerifySequence(events, fromSeq, prevHash), nil
}

func (s *Store) configure(ctx context.Context) error {
	// busy_timeout comes first, so every later statement waits for a lock held
	// by another process instead of failing at once.
	if err := s.pragma(ctx, "PRAGMA busy_timeout=5000"); err != nil {
		return err
	}
	if err := s.enableWAL(ctx); err != nil {
		return err
	}
	return s.pragma(ctx, "PRAGMA foreign_keys=ON")
}

func (s *Store) pragma(ctx context.Context, pragma string) error {
	if _, err := s.db.ExecContext(ctx, pragma); err != nil {
		return fmt.Errorf("configure sqlite %q: %w", pragma, err)
	}
	return nil
}

// enableWAL switches the database to WAL, which only the first process to open
// a new database really does. For that switch SQLite takes a read lock and then
// upgrades it. If another process holds the write lock, SQLite reports busy
// without using busy_timeout, because two waiting upgraders would deadlock. So
// wait for the write lock in a fresh transaction, which does use busy_timeout,
// and ask again. Once any process has switched, this is only a read.
func (s *Store) enableWAL(ctx context.Context) error {
	for attempt := 1; ; attempt++ {
		err := s.pragma(ctx, "PRAGMA journal_mode=WAL")
		if err == nil || !isBusy(err) || attempt == maxWALAttempts {
			return err
		}
		if err := s.waitForWriter(ctx); err != nil {
			return err
		}
	}
}

// waitForWriter returns once no other process holds the write lock.
func (s *Store) waitForWriter(ctx context.Context) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("open sqlite connection: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return fmt.Errorf("wait for sqlite writer: %w", err)
	}
	if _, err := conn.ExecContext(context.Background(), "ROLLBACK"); err != nil {
		return fmt.Errorf("release sqlite write lock: %w", err)
	}
	return nil
}

func isBusy(err error) bool {
	var sqliteErr *sqlitedriver.Error
	// The low byte is the primary code; the rest says which kind of busy.
	return errors.As(err, &sqliteErr) && sqliteErr.Code()&0xff == sqlitelib.SQLITE_BUSY
}

// migrate applies the pending migrations. The check and the changes share one
// immediate transaction, so processes that start together take turns: the first
// migrates and the others find nothing left to do.
func (s *Store) migrate(ctx context.Context) error {
	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		return fmt.Errorf("read embedded migrations: %w", err)
	}

	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("open sqlite connection: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return fmt.Errorf("begin immediate migrate: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		}
	}()

	if _, err := conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
version TEXT PRIMARY KEY,
applied_at TEXT NOT NULL
)`); err != nil {
		return fmt.Errorf("create schema migrations table: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		if err := applyMigrationTx(ctx, conn, entry.Name()); err != nil {
			return err
		}
	}

	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return fmt.Errorf("commit migrate: %w", err)
	}
	committed = true
	return nil
}

func applyMigrationTx(ctx context.Context, conn *sql.Conn, name string) error {
	var exists int
	if err := conn.QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_migrations WHERE version = ?", name).Scan(&exists); err != nil {
		return fmt.Errorf("check migration %s: %w", name, err)
	}
	if exists > 0 {
		return nil
	}
	sqlBytes, err := migrations.FS.ReadFile(name)
	if err != nil {
		return fmt.Errorf("read migration %s: %w", name, err)
	}
	if _, err := conn.ExecContext(ctx, string(sqlBytes)); err != nil {
		return fmt.Errorf("apply migration %s: %w", name, err)
	}
	if _, err := conn.ExecContext(ctx, "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)", name, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		return fmt.Errorf("record migration %s: %w", name, err)
	}
	return nil
}

func validateAppendEvent(e core.AuditEvent) error {
	if e.EventID == "" {
		return errors.New("append audit: event_id is required")
	}
	if e.EventType == "" {
		return errors.New("append audit: event_type is required")
	}
	if e.OccurredAt.IsZero() {
		return errors.New("append audit: occurred_at is required")
	}
	switch e.ActorKind {
	case core.ActorKindAgent, core.ActorKindSystem, core.ActorKindUser:
	default:
		return fmt.Errorf("append audit: unsupported actor_kind %q", e.ActorKind)
	}
	if e.ActorID == "" {
		return errors.New("append audit: actor_id is required")
	}
	return nil
}

func appendAuditTx(ctx context.Context, conn *sql.Conn, e core.AuditEvent) error {
	if err := validateAppendEvent(e); err != nil {
		return err
	}
	if e.Subject == nil {
		e.Subject = map[string]any{}
	}
	if e.Payload == nil {
		e.Payload = map[string]any{}
	}
	if e.PayloadDigest == "" {
		digest, err := audit.PayloadDigest(e.Payload)
		if err != nil {
			return fmt.Errorf("compute payload digest: %w", err)
		}
		e.PayloadDigest = digest
	}

	subjectJSON, err := audit.CanonicalObject(e.Subject)
	if err != nil {
		return fmt.Errorf("canonical subject: %w", err)
	}
	payloadJSON, err := audit.CanonicalObject(e.Payload)
	if err != nil {
		return fmt.Errorf("canonical payload: %w", err)
	}

	var lastSeq int64
	prevHash := audit.GenesisHash
	err = conn.QueryRowContext(ctx, "SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1").Scan(&lastSeq, &prevHash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read latest audit hash: %w", err)
	}

	e.Seq = lastSeq + 1
	e.PrevHash = prevHash
	e.EventHash, err = audit.EventHash(prevHash, e)
	if err != nil {
		return fmt.Errorf("compute event hash: %w", err)
	}

	_, err = conn.ExecContext(ctx, `INSERT INTO audit_events (
event_id, seq, event_type, occurred_at, correlation_id, session_id, actor_kind,
actor_id, subject, payload, payload_digest, prev_hash, event_hash
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.EventID,
		e.Seq,
		e.EventType,
		e.OccurredAt.UTC().Format(time.RFC3339Nano),
		e.CorrelationID,
		e.SessionID,
		string(e.ActorKind),
		e.ActorID,
		string(subjectJSON),
		string(payloadJSON),
		e.PayloadDigest,
		e.PrevHash,
		e.EventHash,
	)
	if err != nil {
		return fmt.Errorf("insert audit event: %w", err)
	}
	return nil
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

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanAuditEvent(row rowScanner) (core.AuditEvent, error) {
	var event core.AuditEvent
	var occurredAt string
	var actorKind string
	var subjectRaw string
	var payloadRaw string

	if err := row.Scan(
		&event.EventID,
		&event.Seq,
		&event.EventType,
		&occurredAt,
		&event.CorrelationID,
		&event.SessionID,
		&actorKind,
		&event.ActorID,
		&subjectRaw,
		&payloadRaw,
		&event.PayloadDigest,
		&event.PrevHash,
		&event.EventHash,
	); err != nil {
		return core.AuditEvent{}, fmt.Errorf("scan audit event: %w", err)
	}

	parsedTime, err := time.Parse(time.RFC3339Nano, occurredAt)
	if err != nil {
		return core.AuditEvent{}, fmt.Errorf("parse audit occurred_at: %w", err)
	}
	event.OccurredAt = parsedTime.UTC()
	event.ActorKind = core.ActorKind(actorKind)

	if err := decodeJSONObject([]byte(subjectRaw), &event.Subject); err != nil {
		return core.AuditEvent{}, fmt.Errorf("decode audit subject: %w", err)
	}
	if err := decodeJSONObject([]byte(payloadRaw), &event.Payload); err != nil {
		return core.AuditEvent{}, fmt.Errorf("decode audit payload: %w", err)
	}
	return event, nil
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

func decodeJSONObject(raw []byte, out *map[string]any) error {
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return fmt.Errorf("decode json object: %w", err)
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return errors.New("decode json object: value is not an object")
	}
	*out = obj
	return nil
}
