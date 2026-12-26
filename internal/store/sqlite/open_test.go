package sqlite

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mm-camelcase/agentgate/internal/core"
	"github.com/mm-camelcase/agentgate/internal/store/migrations"
)

// Several agentgate commands can start at once against a database that does not
// exist yet. Every one of them must open it, and each migration must be
// recorded once.
func TestOpenConcurrentlyOnNewDatabase(t *testing.T) {
	t.Parallel()

	const (
		databases = 4
		openers   = 8
	)
	entries, err := migrations.FS.ReadDir(".")
	if err != nil {
		t.Fatalf("read migrations: %v", err)
	}

	for range databases {
		ctx := context.Background()
		path := filepath.Join(t.TempDir(), "data", "awsgw.db")
		stores := make([]*Store, openers)
		errs := make([]error, openers)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range openers {
			wg.Go(func() {
				<-start
				stores[i], errs[i] = Open(ctx, path)
				if errs[i] == nil {
					errs[i] = stores[i].AppendAudit(ctx, startEvent(i))
				}
			})
		}
		close(start)
		wg.Wait()

		var open *Store
		for i, store := range stores {
			if errs[i] != nil {
				t.Errorf("opener %d: %v", i, errs[i])
			}
			if store != nil {
				defer store.Close()
				open = store
			}
		}
		if t.Failed() {
			return
		}

		var applied int
		if err := open.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_migrations").Scan(&applied); err != nil {
			t.Fatalf("count migrations: %v", err)
		}
		if applied != len(entries) {
			t.Fatalf("recorded migrations = %d, want %d", applied, len(entries))
		}
		var mode string
		if err := open.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
			t.Fatalf("read journal mode: %v", err)
		}
		if mode != "wal" {
			t.Fatalf("journal mode = %q, want wal", mode)
		}
		result, err := open.Verify(ctx, 1)
		if err != nil {
			t.Fatalf("Verify() error = %v", err)
		}
		events, err := open.AuditEvents(ctx, 1)
		if err != nil {
			t.Fatalf("AuditEvents() error = %v", err)
		}
		if !result.OK || len(events) != openers {
			t.Fatalf("Verify() = %#v with %d events, want OK with %d", result, len(events), openers)
		}
	}
}

func startEvent(i int) core.AuditEvent {
	return core.AuditEvent{
		EventID:    string(rune('a' + i)),
		EventType:  "SYSTEM_START",
		OccurredAt: time.Date(2026, 7, 11, 12, 0, 0, 0, time.UTC),
		ActorKind:  core.ActorKindSystem,
		ActorID:    "awsgw",
	}
}
