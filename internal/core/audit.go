package core

import "time"

type ActorKind string

const (
	ActorKindAgent  ActorKind = "agent"
	ActorKindSystem ActorKind = "system"
	ActorKindUser   ActorKind = "user"
)

type AuditEvent struct {
	EventID       string         `json:"event_id"`
	Seq           int64          `json:"seq"`
	EventType     string         `json:"event_type"`
	OccurredAt    time.Time      `json:"occurred_at"`
	CorrelationID string         `json:"correlation_id"`
	SessionID     string         `json:"session_id"`
	ActorKind     ActorKind      `json:"actor_kind"`
	ActorID       string         `json:"actor_id"`
	Subject       map[string]any `json:"subject"`
	Payload       map[string]any `json:"payload"`
	PayloadDigest string         `json:"payload_digest"`
	PrevHash      string         `json:"prev_hash"`
	EventHash     string         `json:"event_hash"`
}

type AuditQuery struct {
	EventType     string
	CorrelationID string
	Since         time.Time
	Limit         int
}
