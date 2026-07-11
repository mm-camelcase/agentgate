package core

type RiskClass string

const (
	RiskClassReadOnly    RiskClass = "read_only"
	RiskClassMutating    RiskClass = "mutating"
	RiskClassPrivileged  RiskClass = "privileged"
	RiskClassDestructive RiskClass = "destructive"
)

type ToolDef struct {
	Tool         string          `json:"tool" yaml:"tool"`
	Version      int             `json:"version" yaml:"version"`
	Title        string          `json:"title" yaml:"title"`
	Description  string          `json:"description,omitempty" yaml:"description"`
	RiskClass    RiskClass       `json:"risk_class" yaml:"risk_class"`
	InputSchema  map[string]any  `json:"input_schema" yaml:"input_schema"`
	OutputPolicy *OutputPolicy   `json:"output_policy,omitempty" yaml:"output_policy"`
	Bindings     ToolBindings    `json:"bindings" yaml:"bindings"`
	Constraints  ToolConstraints `json:"constraints" yaml:"constraints"`
}

type OutputPolicy struct {
	MaxBytes        int      `json:"max_bytes,omitempty" yaml:"max_bytes"`
	RedactJSONPaths []string `json:"redact_json_paths,omitempty" yaml:"redact_json_paths"`
}

type ToolBindings struct {
	AWS *AWSBinding `json:"aws,omitempty" yaml:"aws"`
}

type AWSBinding struct {
	Operation    string   `json:"operation" yaml:"operation"`
	Permissions  []string `json:"permissions" yaml:"permissions"`
	ResourceARNs []string `json:"resource_arns,omitempty" yaml:"resource_arns"`
}

type ToolConstraints struct {
	TimeoutSeconds       int `json:"timeout_seconds" yaml:"timeout_seconds"`
	RatePerSessionPerMin int `json:"rate_per_session_per_min,omitempty" yaml:"rate_per_session_per_min"`
}
