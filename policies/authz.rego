package system.authz

import rego.v1

default allow := false

# Permit only the decision query and narrow health probe.
# No policy/data writes, arbitrary queries, or compile endpoint.
allow if {
    input.method == "POST"
    input.path == ["v1", "data", "diary", "gateway", "decision"]
}

allow if {
    input.method == "GET"
    input.path == ["health"]
}
