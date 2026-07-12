package awsgw.guardrails_test

import data.awsgw.guardrails

test_iam_write_denied if {
	"iam_write_permission" in guardrails.deny_reasons with input as {
		"tool": {"risk_class": "mutating", "permissions": ["iam:DeleteRole"]},
		"target": {"account": "222222222222", "env": "dev"},
	}
}

test_iam_read_not_denied if {
	count(guardrails.deny_reasons) == 0 with input as {
		"tool": {"risk_class": "read_only", "permissions": ["iam:GetRole", "iam:ListRoles"]},
		"target": {"account": "222222222222", "env": "dev"},
	}
}

test_gateway_account_denied if {
	"gateway_account_target" in guardrails.deny_reasons with input as {
		"tool": {"risk_class": "read_only", "permissions": ["ec2:DescribeInstances"]},
		"target": {"account": "111111111111", "env": "dev"},
	}
		with data.awsgw_config as {"gateway_account": "111111111111"}
}

test_other_account_not_denied if {
	count(guardrails.deny_reasons) == 0 with input as {
		"tool": {"risk_class": "read_only", "permissions": ["ec2:DescribeInstances"]},
		"target": {"account": "222222222222", "env": "dev"},
	}
		with data.awsgw_config as {"gateway_account": "111111111111"}
}

test_empty_gateway_account_never_matches if {
	count(guardrails.deny_reasons) == 0 with input as {
		"tool": {"risk_class": "read_only", "permissions": ["ec2:DescribeInstances"]},
		"target": {"account": "", "env": "unknown"},
	}
		with data.awsgw_config as {"gateway_account": ""}
}

test_unknown_risk_class_denied if {
	"unknown_risk_class" in guardrails.deny_reasons with input as {
		"tool": {"risk_class": "surprise", "permissions": []},
		"target": {"account": "222222222222", "env": "dev"},
	}
}
