package accept_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/mm-camelcase/agentgate/internal/core"
)

// parkWatcher closes parked the first time an approval is read as pending.
// Read the row through another store, as pendingApproval does, or the test's
// own read counts.
type parkWatcher struct {
	core.Store
	once   sync.Once
	parked chan struct{}
}

func (w *parkWatcher) GetApproval(ctx context.Context, id string) (core.Approval, bool, error) {
	approval, ok, err := w.Store.GetApproval(ctx, id)
	if err == nil && ok && approval.Status == core.ApprovalStatusPending {
		w.once.Do(func() { close(w.parked) })
	}
	return approval, ok, err
}

func waitFor(t *testing.T, done <-chan struct{}, failure string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal(failure)
	}
}
