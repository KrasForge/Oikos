package envoy.authz

import rego.v1

req(path, method) := {"attributes": {"request": {"http": {"path": path, "method": method}}}}

verified(path, method, rs) := object.union(req(path, method), {"attributes": {"metadataContext": {"filterMetadata": {"envoy.filters.http.jwt_authn": {"verified_jwt": {"sub": "u1", "realm_access": {"roles": rs}}}}}}})

# A bearer header alone (unverified, possibly forged) grants nothing.
forged(path) := object.union(req(path, "GET"), {"attributes": {"request": {"http": {"headers": {"authorization": "Bearer eyJhbGciOiJub25lIn0.eyJyZWFsbV9hY2Nlc3MiOnsicm9sZXMiOlsiYWRtaW4iXX19."}}}}})

test_public_paths_allowed if {
	every p in ["/actuator/health", "/health", "/ready"] {
		allow with input as req(p, "GET")
	}
}

test_unauthenticated_denied_with_401 if {
	not allow with input as req("/api/me", "GET")
	response.http_status == 401 with input as req("/api/me", "GET")
}

test_forged_admin_token_denied if {
	not allow with input as forged("/api/admin/users")
	response.http_status == 401 with input as forged("/api/admin/users")
}

test_admin_everything if {
	allow with input as verified("/api/admin/users", "DELETE", ["admin"])
}

test_editor_not_admin_paths if {
	allow with input as verified("/api/notes/1", "PUT", ["editor"])
	not allow with input as verified("/api/admin", "GET", ["editor"])
	not allow with input as verified("/api/admin/users", "GET", ["editor"])
	response.http_status == 403 with input as verified("/api/admin", "GET", ["editor"])
}

test_user_paths if {
	allow with input as verified("/api/me", "GET", ["user"])
	allow with input as verified("/api/notes", "GET", ["user"])
	allow with input as verified("/api/notes/7", "POST", ["user"])
	not allow with input as verified("/api/notes/7", "DELETE", ["user"])
	not allow with input as verified("/api/notesextra", "GET", ["user"])
	not allow with input as verified("/api/settings", "GET", ["user"])
}

test_no_roles_denied_with_403 if {
	not allow with input as verified("/api/me", "GET", [])
	response.http_status == 403 with input as verified("/api/me", "GET", [])
}

test_response_body_is_problem_json if {
	r := response with input as req("/api/me", "GET")
	r.headers["content-type"] == "application/problem+json"
	json.unmarshal(r.body).instance == "/api/me"
}

test_decision_object if {
	decision == {"allowed": true} with input as req("/health", "GET")
	d := decision with input as req("/api/me", "GET")
	d.allowed == false
	d.http_status == 401
}
