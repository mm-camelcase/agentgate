# Tenant baseline (design §6.4). Evaluated only when no guardrail fired.
# The decision object shape is schemas/policy-input.md; Go validates it
# strictly and fills policy_bundle_hash itself.
package awsgw.baseline

default decision := {"effect": "deny", "reason_class": "not_permitted"}

decision := allow_decision if {
	input.tool.risk_class == "read_only"
}

decision := allow_decision if {
	input.tool.risk_class == "mutating"
	input.target.env == "dev"
}

decision := {
	"effect": "require_approval",
	"reason_class": "risk_class_gate",
	"obligations": {"approval_channel": "in_band"},
} if {
	input.tool.risk_class == "mutating"
	input.target.env != "dev"
}

decision := {
	"effect": "require_approval",
	"reason_class": "risk_class_gate",
	"obligations": {"approval_channel": "out_of_band"},
} if {
	input.tool.risk_class in {"privileged", "destructive"}
}

allow_decision := {
	"effect": "allow",
	"reason_class": "ok",
	"obligations": {"credential_ttl_seconds": 900},
}
