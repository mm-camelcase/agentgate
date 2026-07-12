package core

import (
	"encoding/json"
	"errors"
	"time"
)

type ApprovalChannel string

const (
	ApprovalChannelInBand    ApprovalChannel = "in_band"
	ApprovalChannelOutOfBand ApprovalChannel = "out_of_band"
)

type ApprovalStatus string

const (
	ApprovalStatusPending  ApprovalStatus = "pending"
	ApprovalStatusApproved ApprovalStatus = "approved"
	ApprovalStatusDenied   ApprovalStatus = "denied"
	ApprovalStatusExpired  ApprovalStatus = "expired"
)

var (
	ErrApprovalNotFound = errors.New("approval not found")
	ErrApprovalConflict = errors.New("approval conflict")
)

type Approval struct {
	ApprovalID       string          `json:"approval_id"`
	SessionID        string          `json:"session_id"`
	Tool             string          `json:"tool"`
	ToolVersion      int             `json:"tool_version"`
	ArgsCanonical    json.RawMessage `json:"args_canonical"`
	ArgsDigest       string          `json:"args_digest"`
	Target           PolicyTarget    `json:"target"`
	Decision         Decision        `json:"decision"`
	Channel          ApprovalChannel `json:"channel"`
	Status           ApprovalStatus  `json:"status"`
	RequestedAt      time.Time       `json:"requested_at"`
	ExpiresAt        time.Time       `json:"expires_at"`
	ResolvedAt       *time.Time      `json:"resolved_at,omitempty"`
	ResolvedBy       string          `json:"resolved_by,omitempty"`
	ResolutionReason string          `json:"resolution_reason,omitempty"`
	PresentedDigest  string          `json:"presented_digest,omitempty"`
}

type ApprovalResolution struct {
	Status           ApprovalStatus `json:"status"`
	ResolvedAt       time.Time      `json:"resolved_at"`
	ResolvedBy       string         `json:"resolved_by"`
	ResolutionReason string         `json:"resolution_reason,omitempty"`
	PresentedDigest  string         `json:"presented_digest,omitempty"`
}
