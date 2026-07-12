CREATE TABLE IF NOT EXISTS approvals (
  approval_id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  tool TEXT NOT NULL,
  tool_version INTEGER NOT NULL,
  args_canonical TEXT NOT NULL CHECK (json_valid(args_canonical)),
  args_digest TEXT NOT NULL,
  target TEXT NOT NULL CHECK (json_valid(target)),
  decision TEXT NOT NULL CHECK (json_valid(decision)),
  channel TEXT NOT NULL CHECK (channel IN ('in_band', 'out_of_band')),
  status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'expired')),
  requested_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  resolved_at TEXT,
  resolved_by TEXT,
  resolution_reason TEXT,
  presented_digest TEXT,
  CHECK (status = 'pending' OR resolved_at IS NOT NULL),
  CHECK (status != 'denied' OR resolution_reason IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status);
CREATE INDEX IF NOT EXISTS idx_approvals_expires_at ON approvals(expires_at);
CREATE INDEX IF NOT EXISTS idx_approvals_tool ON approvals(tool, tool_version);
