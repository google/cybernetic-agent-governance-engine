package system.authz

import rego.v1

# Runtime policy-store immutability (R-15, F-19, POAM-2026-266):
# Enforce --authorization=basic across both Kubernetes UDS sidecars and Docker
# Compose so PUT, PATCH, or DELETE on /v1/policies or /v1/data, root
# /v1/data dumps, /v1/data/system/* queries, or ad-hoc compile/query fail closed.
default allow := false

# Health probes.
allow if {
	input.method == "GET"
	count(input.path) >= 1
	input.path[0] == "health"
}

# Gateway startup policy handshake (OPAClient.verify_domain_policy & verify_authz_immutable).
allow if {
	input.method == "GET"
	input.path == ["v1", "policies"]
}

# Read-only policy decisions on active domain packages
# (e.g. POST/GET /v1/data/trade/governance and ?explain=full).
allow if {
	input.method in {"GET", "POST"}
	count(input.path) >= 3
	input.path[0] == "v1"
	input.path[1] == "data"
	input.path[2] != "system"
}
