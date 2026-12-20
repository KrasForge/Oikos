package envoy.authz

import rego.v1

# Edge authorization for Modulo behind Envoy. Envoy's jwt_authn filter verifies the bearer
# token (signature against the identity provider's JWKS, issuer, audience, expiry) and
# passes the verified payload as filter metadata. This policy never decodes the
# Authorization header itself: a token Envoy did not verify carries no claims here.

default allow := false

public_paths := {"/actuator/health", "/health", "/ready"}

allow if input.attributes.request.http.path in public_paths

allow if has_required_permission(claims)

# The verified JWT payload, present only when jwt_authn accepted the token.
claims := input.attributes.metadataContext.filterMetadata["envoy.filters.http.jwt_authn"].verified_jwt

roles := {r | some r in claims.realm_access.roles}

has_required_permission(c) if "admin" in roles

has_required_permission(c) if {
	"editor" in roles
	not restricted_admin_path
}

has_required_permission(c) if {
	"user" in roles
	allowed_user_path
}

path := input.attributes.request.http.path

restricted_admin_path if path == "/api/admin"

restricted_admin_path if startswith(path, "/api/admin/")

allowed_user_path if path == "/api/me"

allowed_user_path if {
	regex.match(`^/api/notes(/.*)?$`, path)
	input.attributes.request.http.method in {"GET", "POST"}
}

problem(status, title, detail) := {
	"allowed": false,
	"http_status": status,
	"headers": {"content-type": "application/problem+json"},
	"body": json.marshal({"title": title, "status": status, "detail": detail, "instance": path}),
}

response := problem(401, "Unauthorized", "Authentication token is missing or invalid") if {
	not allow
	not claims
}

response := problem(403, "Forbidden", "Insufficient permissions for this resource") if {
	not allow
	claims
}

# What the opa-envoy plugin returns to Envoy (config.yaml: query data.envoy.authz.decision).
decision := {"allowed": true} if allow

decision := response if not allow
