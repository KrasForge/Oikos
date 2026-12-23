package envoy.authz

import rego.v1

# Two throwaway keys made for this file: Authelia's, and an attacker's with the same key id.
authelia_key := {"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256", "n": "2yV5BNAVaDmUM_eSEMA0TnZaTM_8w-e5nFm5JLuoXv22r1qng79xVa2gAgvOtwbOaL3L6sZdwtlnOfTuzVqG6V1nkGnYghuDQPtUtjXoDvueSMsSAEk3bFHtxeSytSKKX4BKBLk3n0B4EdzTtmHn8tupGgpRmC44ViWhTvY3k8s", "e": "AQAB", "d": "o9sO86RKfVWgFIMl-dRcx9YCirBxBGH9DIShxG9z4yK9N7wGyKGaMj_SBfWiKIO0Teir0e1kKc64OkODUpQ_jlbrTvJL5E5YLe1lu5jbr3VA7HWXVAHC6FJstB4uKmp5UVde6kXe4PaWd-4ednQkGGMEJ4T8jLl5SJzjxV4NXuE", "p": "-4TLZ8AVDmaeRwVyp_ZZlYIdXAuSxodNbh3Ze-ia-McG3UHqG6XYtefJLE97dVUOUTtIda3Csu1NWLpIicZvQw", "q": "3w0GMuLCUhSJWRBueVqUPZ6xyfhtxsbDIloU9J73q0uQozKO7Li-iluMIcGCCKgZvSy-BoIIy1mRX15F6PFs2Q", "dp": "sxllafSKSd3iuPn1Igs20VJ8q42GL54rEc1pj2Ub7Sh0B9um45ceELIDO21BoVQ2xLstJrbbnGOEHzlO6-SEVw", "dq": "Pw8PkZNKHKpxqhxbHzPcdQ9IdDEn1-qZgDy3b_EBVAwo9_pzLbmNJNB87Y4nlQrxO-pKTsy0b8kCsFOWsCSRAQ", "qi": "0RUitod2QXEpofqL6HybngiET4cjuShjfZOitkzA42yciGDHLSptrNbdGmONaDEb4EyGL-JN9COEztji9HbU1w"}

other_key := {"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256", "n": "s8l95pZe0QGNhPnUMnqYW03MP7Hrr_U7sMTHJJQ31_C2U0UwzwXjGAq69q8HeJZ47mxo3xT94FIKWSpUFO9R4R90YZBxssOVk5S_ocVVTqbYD4sE28nVqjLl8tU5HULk06zmN-DGxsy6B2RQONcB_JhU_ugkRZ5vatA1P7gB0a0", "e": "AQAB", "d": "S2sm6WgC9mJUX4f9v_81knecSsv0NqgFFi41695RXsCXe272_qFVlmxJ6dmapLdam4nWpF5F8af4t1bOVsnd6oHsLyfqWF1CriozzpQd_Do5aFkMRrer1h9wEtzpOoOXO4k6FPNVcW65kgaoccwubsFVv_qW0g1NU_Dz_IY2XAE", "p": "4j1_k2lwqzVcG6PaQq2uhDTuhO1C5tzppFPofilSz-XzvVt5624JVgZnxsEgzr-pVz6DwdorDBzH2LZAsTIPQQ", "q": "y2-2Ql9gdJJRzHMK0ReWX-TFmKdytW6MYV6Bjye1eK2cB6A2oEn7qjlL9MTWXBApw1YpWf_wS3wBs9GPOi-TbQ", "dp": "hFmbv13oho_xsU26ilVWiYr5mhO-lpXXrMVVdjCwfGS2oSjZewvlNEkM_q3OhoSDCUHODGKX2j8f_jwoPkDdwQ", "dq": "taxXmUJPgwrAHdKG0F8-HPjSNRckaz4EA1hAXzVY7CIt-ulqnw4yvrtYR4gY3jJY-WZSm1rinqZpZso4HAAsqQ", "qi": "e99f-G6d6VqK038u2HTUT7CF-Xcre7LtOuAlkJXM6kVgUouL5ZMA4j1MOIGTzfP-gpLhgQ25CoR3DfwW8AHRVA"}

jwks := {"keys": [
	object.filter(authelia_key, {"kty", "kid", "use", "alg", "n", "e"}),
	{"kty": "RSA", "kid": "enc", "use": "enc", "alg": "RSA-OAEP", "n": other_key.n, "e": "AQAB"},
]}

# Stands in for http.send and answers only for the configured JWKS address.
idp(request) := {"status_code": 200, "body": jwks} if request.url == data.edge.jwks_url

idp_down(_) := {"status_code": 0, "error": {"message": "connection refused"}}

now := time.now_ns() / 1000000000

payload(rs) := {"iss": data.edge.issuer, "aud": ["modulo-api"], "client_id": "modulo-frontend", "sub": "u1", "exp": floor(now) + 600, "groups": rs}

signed(claims, key) := io.jwt.encode_sign({"alg": "RS256", "kid": "k1", "typ": "JWT"}, claims, key)

req(path, method, headers) := {
	"parsed_path": split(trim_left(path, "/"), "/"),
	"attributes": {"request": {"http": {"path": path, "method": method, "headers": headers}}},
}

with_token(path, method, token) := req(path, method, {"authorization": sprintf("Bearer %s", [token])})

signed_in(role, path, method) := with_token(path, method, signed(payload([role]), authelia_key))

status(request) := code if {
	code := decision.http_status with input as request with http.send as idp
}

allowed(request) if {
	decision.allowed with input as request with http.send as idp
}

test_public_routes if {
	every p in ["/api/health", "/api/s/abc", "/ws", "/ws/info", "/api/taxii2/", "/api/public/gmail/callback"] {
		allowed(req(p, "GET", {}))
	}
}

test_documentation_and_actuator_are_not_public if {
	every p in ["/api/actuator/env", "/api-docs", "/swagger-ui/index.html", "/actuator/env", "/"] {
		status(req(p, "GET", {})) == 401
	}
}

test_no_token_is_401 if {
	status(req("/api/me", "GET", {})) == 401
	status(req("/api/notes", "POST", {})) == 401
}

# Identity never comes from a header a client can write.
test_identity_headers_are_ignored if {
	status(req("/api/plugins", "GET", {"x-user": "admin", "x-roles": "admin", "x-jwt-payload": base64.encode("{\"groups\":[\"admin\"]}")})) == 401
}

# Nor from filter metadata, which this policy used to trust.
test_metadata_is_ignored if {
	request := json.patch(req("/api/me", "GET", {}), [{"op": "add", "path": "attributes/metadataContext", "value": {"filterMetadata": {"envoy.filters.http.jwt_authn": {"verified_jwt": payload(["admin"])}}}}])
	status(request) == 401
}

test_forged_tokens_are_401 if {
	unsigned := concat(".", ["eyJhbGciOiJub25lIn0", base64url.encode_no_pad(json.marshal(payload(["admin"]))), ""])
	status(with_token("/api/me", "GET", unsigned)) == 401
	status(with_token("/api/me", "GET", signed(payload(["admin"]), other_key))) == 401
	hmac := io.jwt.encode_sign({"alg": "HS256", "kid": "k1"}, payload(["admin"]), {"kty": "oct", "k": authelia_key.n})
	status(with_token("/api/me", "GET", hmac)) == 401
}

test_wrong_claims_are_401 if {
	every change in [
		{"exp": floor(now) - 60},
		{"iss": "https://other.oikos.example/sso"},
		{"aud": "account"},
	] {
		status(with_token("/api/me", "GET", signed(object.union(payload(["admin"]), change), authelia_key))) == 401
	}
	every claim in ["exp", "iss", "aud"] {
		status(with_token("/api/me", "GET", signed(object.remove(payload(["admin"]), [claim]), authelia_key))) == 401
	}
}

test_two_credentials_are_401 if {
	token := signed(payload(["admin"]), authelia_key)
	status(req("/api/me", "GET", {"authorization": sprintf("Bearer %s,Bearer %s", [token, token])})) == 401
}

test_no_keys_no_access if {
	d := decision with input as signed_in("admin", "/api/me", "GET") with http.send as idp_down
	d.http_status == 401
	allow with input as req("/api/health", "GET", {}) with http.send as idp_down
}

test_admin_everywhere if {
	allowed(signed_in("admin", "/api/plugins/install", "POST"))
	allowed(signed_in("admin", "/api/notes/1", "DELETE"))
}

test_editor_writes_but_does_not_administer if {
	allowed(signed_in("editor", "/api/notes/1", "PUT"))
	allowed(signed_in("editor", "/api/plugins/calendar-task-manager/tasks", "POST"))
	every p in ["/api/plugins", "/api/plugins/install", "/api/marketplace/trust/publishers/1/revoke", "/api/security/testing/test-xss", "/api/admin"] {
		status(signed_in("editor", p, "POST")) == 403
	}
}

test_viewer_only_reads if {
	allowed(signed_in("viewer", "/api/notes", "GET"))
	allowed(signed_in("viewer", "/api/notes", "HEAD"))
	every m in ["POST", "PUT", "PATCH", "DELETE", "OPTIONS"] {
		status(signed_in("viewer", "/api/notes", m)) == 403
	}
	status(signed_in("viewer", "/api/plugins", "GET")) == 403
}

test_plugin_roles_reach_submissions if {
	every r in ["plugin-developer", "plugin-reviewer"] {
		allowed(signed_in(r, "/api/plugins/submissions/7", "PUT"))
		status(signed_in(r, "/api/notes", "GET")) == 403
	}
}

test_no_role_is_403 if {
	status(with_token("/api/me", "GET", signed(payload([]), authelia_key))) == 403
	status(with_token("/api/me", "GET", signed(object.remove(payload([]), ["groups"]), authelia_key))) == 403
}

test_path_tricks_do_not_reach_admin_routes if {
	every p in ["/api/plugins;x=1/install", "/api/health/../plugins", "/api/./plugins", "/api//plugins", "/api/health\\..\\plugins"] {
		status(signed_in("editor", p, "GET")) == 403
		status(req(p, "GET", {})) == 401
	}
}

test_preflight if {
	allowed(req("/api/notes", "OPTIONS", {"origin": "https://localhost", "access-control-request-method": "GET"}))
	status(req("/api/notes", "OPTIONS", {})) == 401
	status(req("/api/notes", "GET", {"origin": "https://localhost", "access-control-request-method": "GET"})) == 401
}

test_denials_are_problem_json if {
	d := decision with input as req("/api/me", "GET", {}) with http.send as idp
	d.headers == {"content-type": "application/problem+json", "www-authenticate": "Bearer"}
	json.unmarshal(d.body).status == 401
}

test_logs_hide_credentials if {
	hidden := data.system.log.mask with input as {"input": {"parsed_path": ["api", "s", "secret-link"]}}
	hidden["/input/attributes/request/http/headers"]
	hidden["/input/attributes/request/http/path"]
	hidden["/input/parsed_path"]
	kept := data.system.log.mask with input as {"input": {"parsed_path": ["api", "notes"]}}
	not kept["/input/parsed_path"]
}

# The release gate has no groups and may do what an editor may, no other client may.
test_release_gate_is_an_editor if {
	gate := signed(object.union(object.remove(payload([]), ["groups"]), {"client_id": "modulo-load-test"}), authelia_key)
	allowed(with_token("/api/notes", "POST", gate))
	status(with_token("/api/plugins", "GET", gate)) == 403
	status(with_token("/api/notes", "GET", signed(payload([]), authelia_key))) == 403
}
