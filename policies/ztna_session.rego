package ztna.session

import rego.v1

default allow := false
default reason := "denied: device posture, identity scope, or target service not approved for ZTNA"

allow if {
	input.device_compliant == true
	input.mfa_verified == true
	input.target_service in {"internal-k8s-api", "corp-git-relay", "db-bastion-proxy"}
	input.identity_role in {"platform-eng", "sec-ops", "app-dev"}
}

reason := "allowed: identity-aware ZTNA access granted without broad VPN network reachability" if {
	allow
}
