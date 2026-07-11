package audit_test

import (
	"testing"

	"github.com/mm-camelcase/agentgate/internal/audit"
)

func TestCanonicalJSONDeterministic(t *testing.T) {
	t.Parallel()

	seen := map[string]struct{}{}
	for i := 0; i < 1000; i++ {
		value := map[string]any{
			"z": "last",
			"a": map[string]any{
				"d": "delta",
				"b": "bravo",
				"c": []any{map[string]any{"y": "yes", "x": "ex"}},
			},
		}
		encoded, err := audit.CanonicalJSON(value)
		if err != nil {
			t.Fatalf("CanonicalJSON() error = %v", err)
		}
		seen[string(encoded)] = struct{}{}
	}
	if len(seen) != 1 {
		t.Fatalf("CanonicalJSON() produced %d unique encodings, want 1", len(seen))
	}
}
