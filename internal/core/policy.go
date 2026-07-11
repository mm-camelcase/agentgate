package core

type PolicyInput struct {
	Agent      PolicyAgent   `json:"agent"`
	User       PolicyUser    `json:"user"`
	Session    PolicySession `json:"session"`
	Tool       PolicyTool    `json:"tool"`
	Target     PolicyTarget  `json:"target"`
	ArgsDigest string        `json:"args_digest"`
	Now        string        `json:"now"`
}

type PolicyAgent struct {
	ID       string `json:"id"`
	Platform string `json:"platform"`
}

type PolicyUser struct {
	ID string `json:"id"`
}

type PolicySession struct {
	ID           string `json:"id"`
	OpenedAt     string `json:"opened_at"`
	PriorDenials int    `json:"prior_denials"`
}

type PolicyTool struct {
	Name        string    `json:"name"`
	Version     int       `json:"version"`
	RiskClass   RiskClass `json:"risk_class"`
	Permissions []string  `json:"permissions"`
}

type PolicyTarget struct {
	Account string `json:"account"`
	Region  string `json:"region"`
	Env     string `json:"env"`
}

type Decision struct {
	Effect           DecisionEffect      `json:"effect"`
	ReasonClass      string              `json:"reason_class"`
	Obligations      DecisionObligations `json:"obligations,omitempty"`
	PolicyBundleHash string              `json:"policy_bundle_hash"`
	ErrorClass       string              `json:"error_class,omitempty"`
}

type DecisionEffect string

const (
	DecisionAllow           DecisionEffect = "allow"
	DecisionDeny            DecisionEffect = "deny"
	DecisionRequireApproval DecisionEffect = "require_approval"
)

type DecisionObligations struct {
	CredentialTTLSeconds int      `json:"credential_ttl_seconds,omitempty"`
	RestrictRegions      []string `json:"restrict_regions,omitempty"`
	ApprovalChannel      string   `json:"approval_channel,omitempty"`
}
