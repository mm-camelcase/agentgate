package core

import "encoding/json"

// Invocation is the unit handed to broker and executor (specs/M4).
type Invocation struct {
	CorrelationID string // ULID; also the STS session name
	SessionID     string
	Tool          ToolDef
	Args          json.RawMessage // schema-validated, canonical source of truth
	ArgsDigest    string          // sha256 hex of canonical args
	Target        PolicyTarget
}

// ExecResult is what an Executor returns: output already filtered
// (redacted + size-capped) and safe for the model context.
type ExecResult struct {
	Output      json.RawMessage
	OutputBytes int // size AFTER filtering (what the agent saw)
	Truncated   bool
}
