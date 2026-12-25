package system.authz_test

import rego.v1
import data.system.authz.allow

test_decision_query_allowed if {
    allow with input as {"method": "POST", "path": ["v1", "data", "diary", "gateway", "decision"]}
}

test_health_allowed if {
    allow with input as {"method": "GET", "path": ["health"]}
}

test_policy_write_denied if {
    not allow with input as {"method": "PUT", "path": ["v1", "policies", "gateway"]}
}

test_data_write_denied if {
    not allow with input as {"method": "PUT", "path": ["v1", "data", "diary", "gateway", "decision"]}
}

test_arbitrary_query_denied if {
    not allow with input as {"method": "POST", "path": ["v1", "query"]}
}
