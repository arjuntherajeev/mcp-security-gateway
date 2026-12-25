package diary.gateway_test

import rego.v1
import data.diary.gateway.decision

principal := {"id": "local-analyst", "role": "analyst"}

test_lookup_allowed if {
    decision.effect == "allow" with input as {"principal": principal, "domain": "suspicious.example", "action": "domain.lookup", "stage": "lookup", "approval_state": "absent"}
}

test_write_requires_approval if {
    decision.effect == "require_approval" with input as {"principal": principal, "domain": "suspicious.example", "action": "domain.block", "stage": "request", "approval_state": "absent"}
}

test_unapproved_execution_denied if {
    decision.effect == "deny" with input as {"principal": principal, "domain": "suspicious.example", "action": "domain.block", "stage": "execute", "approval_state": "absent"}
}

test_approved_execution_allowed if {
    decision.effect == "allow" with input as {"principal": principal, "domain": "suspicious.example", "action": "domain.block", "stage": "execute", "approval_state": "approved"}
}

test_protected_domain_denied if {
    decision.effect == "deny" with input as {"principal": principal, "domain": "protected.example", "action": "domain.block", "stage": "execute", "approval_state": "approved"}
}

test_unknown_action_denied if {
    decision.effect == "deny" with input as {"principal": principal, "domain": "suspicious.example", "action": "shell.exec", "stage": "execute", "approval_state": "approved"}
}

test_wrong_role_denied if {
    decision.effect == "deny" with input as {"principal": {"id": "local-analyst", "role": "viewer"}, "domain": "suspicious.example", "action": "domain.lookup", "stage": "lookup", "approval_state": "absent"}
}

test_real_domain_denied if {
    decision.effect == "deny" with input as {"principal": principal, "domain": "example.com", "action": "domain.lookup", "stage": "lookup", "approval_state": "absent"}
}

test_missing_fields_denied if {
    decision.effect == "deny" with input as {}
}
