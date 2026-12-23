"""Writes DIR/jwks.json and DIR/tokens.json: the keys and tokens of a stub Authelia.

    python3 tests/edge/tokens.py DIR
"""
import base64
import json
import subprocess
import sys
import time

directory = sys.argv[1]
for name in ("key", "other"):
    subprocess.run(["openssl", "genrsa", "-out", f"{directory}/{name}.pem", "2048"], check=True, capture_output=True)


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def token(roles, key="key", exp=7200, alg="RS256", aud="modulo-api", issuer="modulo.oikos.example", client="modulo-frontend"):
    now = int(time.time())
    claims = {"iss": f"https://{issuer}/sso", "aud": [aud], "sub": "u1", "client_id": client,
              "iat": now, "exp": now + exp, **({"groups": roles} if roles else {})}
    text = ".".join(b64(json.dumps(part).encode()) for part in ({"alg": alg, "kid": "k1", "typ": "at+jwt"}, claims))
    if alg == "none":
        return f"{text}."
    signature = subprocess.run(["openssl", "dgst", "-sha256", "-sign", f"{directory}/{key}.pem"], input=text.encode(), capture_output=True, check=True).stdout
    return f"{text}.{b64(signature)}"


modulus = subprocess.run(["openssl", "rsa", "-in", f"{directory}/key.pem", "-noout", "-modulus"], capture_output=True, text=True, check=True).stdout.split("=")[1].strip()
with open(f"{directory}/jwks.json", "w") as file:
    json.dump({"keys": [{"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256", "n": b64(bytes.fromhex(modulus)), "e": "AQAB"}]}, file)
with open(f"{directory}/tokens.json", "w") as file:
    json.dump({"viewer": token(["viewer"]), "editor": token(["editor"]), "admin": token(["admin"]),
               "forged_none": token(["admin"], alg="none"), "wrong_key": token(["admin"], key="other"), "expired": token(["admin"], exp=-600),
               "other_client": token(["admin"], aud="grafana"), "other_issuer": token(["admin"], issuer="evil.example"),
               "gate": token([], client="modulo-load-test"), "nobody": token([])}, file)
