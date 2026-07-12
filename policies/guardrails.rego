# Platform guardrails (design §6.2 layer 1). A reason here is a
# non-overridable DENY: Go checks deny_reasons before baseline and never
# lets baseline override it.
package awsgw.guardrails

# IAM mutation is never invocable through the gateway. Read-only IAM
# (Get*/List*) stays possible for tools like iam.get_role.
deny_reasons contains "iam_write_permission" if {
	some permission in input.tool.permissions
	startswith(permission, "iam:")
	action := substring(permission, 4, -1)
	not startswith(action, "Get")
	not startswith(action, "List")
}

# The gateway's own account is never a target.
deny_reasons contains "gateway_account_target" if {
	data.awsgw_config.gateway_account != ""
	input.target.account == data.awsgw_config.gateway_account
}

# Unknown risk classes fail closed.
deny_reasons contains "unknown_risk_class" if {
	not input.tool.risk_class in {"read_only", "mutating", "privileged", "destructive"}
}
