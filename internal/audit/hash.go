package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/mm-camelcase/agentgate/internal/core"
)

const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

func PayloadDigest(payload map[string]any) (string, error) {
	canonical, err := CanonicalObject(payload)
	if err != nil {
		return "", fmt.Errorf("canonical payload: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func PayloadDigestRaw(raw []byte) (string, error) {
	canonical, err := CanonicalJSONRaw(raw)
	if err != nil {
		return "", fmt.Errorf("canonical payload: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func EventHash(prevHash string, e core.AuditEvent) (string, error) {
	prevHash = strings.ToLower(prevHash)
	prevBytes, err := hex.DecodeString(prevHash)
	if err != nil {
		return "", fmt.Errorf("decode prev_hash: %w", err)
	}
	if len(prevBytes) != sha256.Size {
		return "", fmt.Errorf("decode prev_hash: expected %d bytes, got %d", sha256.Size, len(prevBytes))
	}

	doc := map[string]any{
		"event_id":       e.EventID,
		"seq":            e.Seq,
		"event_type":     e.EventType,
		"occurred_at":    e.OccurredAt.UTC().Format(time.RFC3339Nano),
		"correlation_id": e.CorrelationID,
		"session_id":     e.SessionID,
		"actor_kind":     string(e.ActorKind),
		"actor_id":       e.ActorID,
		"subject":        objectOrEmpty(e.Subject),
		"payload_digest": e.PayloadDigest,
	}
	canonical, err := CanonicalJSON(doc)
	if err != nil {
		return "", fmt.Errorf("canonical event hash input: %w", err)
	}

	hash := sha256.New()
	hash.Write(prevBytes)
	hash.Write(canonical)
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func objectOrEmpty(v map[string]any) map[string]any {
	if v == nil {
		return map[string]any{}
	}
	return v
}
