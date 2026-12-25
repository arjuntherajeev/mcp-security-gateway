package diary.gateway

import rego.v1

default decision := {"effect": "deny", "reason": "not_permitted"}

analyst if {
    input.principal.id == "local-analyst"
    input.principal.role == "analyst"
}

demo_domain if {
    is_string(input.domain)
    endswith(input.domain, ".example")
}

decision := {"effect": "allow", "reason": "read_only_lookup"} if {
    analyst
    demo_domain
    input.action == "domain.lookup"
    input.stage == "lookup"
    input.approval_state == "absent"
}

decision := {"effect": "require_approval", "reason": "write_requires_human_approval"} if {
    analyst
    demo_domain
    input.domain != "protected.example"
    input.action == "domain.block"
    input.stage == "request"
    input.approval_state == "absent"
}

decision := {"effect": "allow", "reason": "approved_simulation"} if {
    analyst
    demo_domain
    input.domain != "protected.example"
    input.action == "domain.block"
    input.stage == "execute"
    input.approval_state == "approved"
}
