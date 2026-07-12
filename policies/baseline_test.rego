package awsgw.baseline_test

import data.awsgw.baseline

test_read_only_allows_in_dev if {
	decision := baseline.decision with input as {"tool": {"risk_class": "read_only"}, "target": {"env": "dev"}}
	decision.effect == "allow"
	decision.reason_class == "ok"
	decision.obligations.credential_ttl_seconds == 900
}

test_read_only_allows_in_prod if {
	decision := baseline.decision with input as {"tool": {"risk_class": "read_only"}, "target": {"env": "prod"}}
	decision.effect == "allow"
}

test_mutating_allows_in_dev if {
	decision := baseline.decision with input as {"tool": {"risk_class": "mutating"}, "target": {"env": "dev"}}
	decision.effect == "allow"
	decision.obligations.credential_ttl_seconds == 900
}

test_mutating_gated_in_prod if {
	decision := baseline.decision with input as {"tool": {"risk_class": "mutating"}, "target": {"env": "prod"}}
	decision.effect == "require_approval"
	decision.reason_class == "risk_class_gate"
	decision.obligations.approval_channel == "in_band"
}

test_mutating_gated_in_unknown_env if {
	decision := baseline.decision with input as {"tool": {"risk_class": "mutating"}, "target": {"env": "unknown"}}
	decision.effect == "require_approval"
}

test_privileged_gated_everywhere if {
	decision := baseline.decision with input as {"tool": {"risk_class": "privileged"}, "target": {"env": "dev"}}
	decision.effect == "require_approval"
	decision.obligations.approval_channel == "out_of_band"
}

test_destructive_gated_everywhere if {
	decision := baseline.decision with input as {"tool": {"risk_class": "destructive"}, "target": {"env": "dev"}}
	decision.effect == "require_approval"
	decision.obligations.approval_channel == "out_of_band"
}

test_unknown_class_falls_to_default_deny if {
	decision := baseline.decision with input as {"tool": {"risk_class": "surprise"}, "target": {"env": "dev"}}
	decision.effect == "deny"
	decision.reason_class == "not_permitted"
}
