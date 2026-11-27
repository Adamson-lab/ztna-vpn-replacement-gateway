package ztna.window

import rego.v1

default allow := false
default reason := "denied: elevated ZTNA session outside UTC window without active incident break-glass"

# Permit off-window privileged ZTNA sessions up to 15 minutes under an active incident reference.
incident_breakglass if {
	input.breakglass.active == true
	count(input.breakglass.incident_id) >= 4
	input.breakglass.extra_minutes <= 15
	input.identity_role in {"platform-eng", "sec-ops"}
}

allow if {
	incident_breakglass
}

allow if {
	not incident_breakglass
	input.identity_role in {"platform-eng", "sec-ops", "app-dev"}
	input.utc_hour >= 1
	input.utc_hour <= 23
}

reason := "allowed via active 15m incident break-glass" if {
	allow
	incident_breakglass
}

reason := "allowed within UTC ZTNA access window" if {
	allow
	not incident_breakglass
}
