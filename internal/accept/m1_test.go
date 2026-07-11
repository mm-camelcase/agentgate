package accept_test

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/mm-camelcase/agentgate/internal/audit"
	"github.com/mm-camelcase/agentgate/internal/core"
	"github.com/mm-camelcase/agentgate/internal/store/sqlite"
)

func TestM1AppendAndReadBack(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, _ := newStore(t)
	auditor := newAuditor(store)

	want := make([]core.AuditEvent, 100)
	for i := range want {
		event := testEvent(i)
		recorded, err := auditor.Record(ctx, event)
		if err != nil {
			t.Fatalf("Record(%d) error = %v", i, err)
		}
		want[i] = recorded
	}

	got, err := store.QueryAudit(ctx, core.AuditQuery{Limit: 100})
	if err != nil {
		t.Fatalf("QueryAudit() error = %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("QueryAudit() returned %d events, want %d", len(got), len(want))
	}
	for i := range got {
		if got[i].Seq != int64(i+1) {
			t.Fatalf("event %d seq = %d, want %d", i, got[i].Seq, i+1)
		}
		if got[i].EventID != want[i].EventID ||
			got[i].EventType != want[i].EventType ||
			!got[i].OccurredAt.Equal(want[i].OccurredAt) ||
			got[i].CorrelationID != want[i].CorrelationID ||
			got[i].SessionID != want[i].SessionID ||
			got[i].ActorKind != want[i].ActorKind ||
			got[i].ActorID != want[i].ActorID ||
			got[i].PayloadDigest != want[i].PayloadDigest {
			t.Fatalf("event %d did not round-trip:\n got=%#v\nwant=%#v", i, got[i], want[i])
		}
		if got[i].Subject["ordinal"] != want[i].Subject["ordinal"] {
			t.Fatalf("event %d subject did not round-trip: %#v", i, got[i].Subject)
		}
		if got[i].Payload["message"] != want[i].Payload["message"] {
			t.Fatalf("event %d payload did not round-trip: %#v", i, got[i].Payload)
		}
	}
}

func TestM1ChainVerifies(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, _ := newStore(t)
	appendEvents(t, store, 100)

	result, err := store.Verify(ctx, 1)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if !result.OK {
		t.Fatalf("Verify() = broken at seq %d: %s", result.BrokenSeq, result.Reason)
	}
	if result.Count != 100 {
		t.Fatalf("Verify().Count = %d, want 100", result.Count)
	}
}

func TestM1TamperDetectionPayload(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, dbPath := newStore(t)
	appendEvents(t, store, 100)

	raw := openRawDB(t, dbPath)
	defer raw.Close()
	if _, err := raw.ExecContext(ctx, "UPDATE audit_events SET payload = json_set(payload, '$.message', 'tampered') WHERE seq = 42"); err != nil {
		t.Fatalf("tamper payload: %v", err)
	}

	result, err := store.Verify(ctx, 1)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if result.OK || result.BrokenSeq != 42 || result.Reason != audit.VerifyReasonPayloadMismatch {
		t.Fatalf("Verify() = %#v, want payload mismatch at seq 42", result)
	}
}

func TestM1TamperDetectionDeletion(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, dbPath := newStore(t)
	appendEvents(t, store, 100)

	raw := openRawDB(t, dbPath)
	defer raw.Close()
	if _, err := raw.ExecContext(ctx, "DELETE FROM audit_events WHERE seq = 42"); err != nil {
		t.Fatalf("tamper deletion: %v", err)
	}

	result, err := store.Verify(ctx, 1)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if result.OK {
		t.Fatal("Verify() OK after deleting an audit row, want broken chain")
	}
	if result.BrokenSeq != 43 || (result.Reason != audit.VerifyReasonSeqGap && result.Reason != audit.VerifyReasonPrevHashMismatch) {
		t.Fatalf("Verify() = %#v, want seq gap or prev_hash mismatch at seq 43", result)
	}
}

func TestM1Concurrency(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, _ := newStore(t)
	auditor := newAuditor(store)

	const goroutines = 50
	const perGoroutine = 20

	var wg sync.WaitGroup
	errs := make(chan error, goroutines*perGoroutine)
	for worker := 0; worker < goroutines; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				event := testEvent(worker*perGoroutine + i)
				if _, err := auditor.Record(ctx, event); err != nil {
					errs <- err
				}
			}
		}(worker)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("Record() concurrent error = %v", err)
	}

	events, err := store.AuditEvents(ctx, 1)
	if err != nil {
		t.Fatalf("AuditEvents() error = %v", err)
	}
	if len(events) != goroutines*perGoroutine {
		t.Fatalf("AuditEvents() returned %d events, want %d", len(events), goroutines*perGoroutine)
	}
	for i, event := range events {
		wantSeq := int64(i + 1)
		if event.Seq != wantSeq {
			t.Fatalf("events[%d].Seq = %d, want %d", i, event.Seq, wantSeq)
		}
	}

	result, err := store.Verify(ctx, 1)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if !result.OK || result.Count != goroutines*perGoroutine {
		t.Fatalf("Verify() = %#v, want OK count %d", result, goroutines*perGoroutine)
	}
}

func TestM1AppendOnlyGuard(t *testing.T) {
	t.Parallel()

	root := repoRoot(t)
	var offenders []string
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if filepath.Ext(path) != ".go" && filepath.Ext(path) != ".sql" {
			return nil
		}

		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		upper := strings.ToUpper(string(data))
		if strings.Contains(upper, "UPDATE AUDIT_EVENTS") || strings.Contains(upper, "DELETE FROM AUDIT_EVENTS") {
			offenders = append(offenders, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}
	if len(offenders) > 0 {
		t.Fatalf("append-only guard found audit mutation statements in non-test source: %v", offenders)
	}
}

func TestM1CanonicalJSONDeterminismAcceptance(t *testing.T) {
	t.Parallel()

	seen := map[string]struct{}{}
	for i := 0; i < 1000; i++ {
		value := map[string]any{
			"tool": "s3.list_buckets",
			"args": map[string]any{
				"region":  "eu-west-1",
				"account": "123456789012",
			},
			"items": []any{
				map[string]any{"b": "two", "a": "one"},
				map[string]any{"d": "four", "c": "three"},
			},
		}
		encoded, err := audit.CanonicalJSON(value)
		if err != nil {
			t.Fatalf("CanonicalJSON() error = %v", err)
		}
		seen[string(encoded)] = struct{}{}
	}
	if len(seen) != 1 {
		t.Fatalf("CanonicalJSON() produced %d encodings, want 1", len(seen))
	}
}

func newStore(t *testing.T) (*sqlite.Store, string) {
	t.Helper()

	dbPath := filepath.Join(t.TempDir(), "awsgw.db")
	store, err := sqlite.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open() error = %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("store.Close() error = %v", err)
		}
	})
	return store, dbPath
}

func newAuditor(store core.Store) *audit.Auditor {
	start := time.Date(2026, 7, 11, 12, 0, 0, 0, time.UTC)
	return audit.NewAuditor(store, core.NewFakeClock(start, time.Millisecond))
}

func appendEvents(t *testing.T, store core.Store, count int) {
	t.Helper()

	ctx := context.Background()
	auditor := newAuditor(store)
	for i := 0; i < count; i++ {
		if _, err := auditor.Record(ctx, testEvent(i)); err != nil {
			t.Fatalf("Record(%d) error = %v", i, err)
		}
	}
}

func testEvent(i int) core.AuditEvent {
	return core.AuditEvent{
		EventType:     "REQUEST_RECEIVED",
		CorrelationID: ulid.Make().String(),
		SessionID:     ulid.Make().String(),
		ActorKind:     core.ActorKindAgent,
		ActorID:       "codex-test",
		Subject: map[string]any{
			"tool":         "sts.whoami",
			"tool_version": "1",
			"ordinal":      fmt.Sprintf("%03d", i),
		},
		Payload: map[string]any{
			"message": fmt.Sprintf("event-%03d", i),
		},
	}
}

func openRawDB(t *testing.T, dbPath string) *sql.DB {
	t.Helper()

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open() error = %v", err)
	}
	return db
}

func repoRoot(t *testing.T) string {
	t.Helper()

	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller() failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}
