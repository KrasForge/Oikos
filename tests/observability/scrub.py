#!/usr/bin/env python3
"""Sends secrets of many shapes through Alloy and reads the stores back: no secret may be there,
and the harmless text around it must be. Usage: scrub.py ALLOY VICTORIALOGS TEMPO (base URLs)."""
import base64
import json
import secrets
import sys
import time
import urllib.parse

import otlp

RUN = secrets.token_hex(6)


def b64(text):
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def rnd(size):
    return (secrets.token_hex(size) + "Zq9")[-size:]


# Built at run time, so that no secret scanner finds anything in this file.
password, jwt = f"Hunter-{rnd(10)}", ".".join((b64('{"alg":"RS256"}'), b64('{"sub":"' + rnd(12) + '"}'), rnd(40)))
basic = base64.b64encode(f"admin:{password}".encode()).decode()
pem = "\n".join(("-----BEGIN EC " + "PRIVATE KEY-----", rnd(64), rnd(64), "-----END EC " + "PRIVATE KEY-----"))
phrase = [f"correct{rnd(6)}", f"horse{rnd(6)}"]
opaque, cookie = rnd(32), rnd(24)

# name: (text, the parts that must be gone)
SHAPES = {
    "bearer-header": (f"GET /v1/health Authorization: Bearer {opaque} keep", [opaque]),
    "basic-header": (f"authorization: Basic {basic} keep", [basic]),
    "bare-token-header": (f"keep > Authorization: {opaque}", [opaque]),
    "bearer-in-text": (f"calling upstream with bearer {opaque}, keep", [opaque]),
    "cookie-header": (f"keep Cookie: theme=dark; session={cookie}; csrf={opaque}", [cookie, opaque]),
    "json": (json.dumps({"msg": "keep", "headers": {"Authorization": f"Bearer {opaque}"}, "password": password}), [opaque, password]),
    "json-list-header": (json.dumps({"headers": {"authorization": [f"Bearer {opaque}"]}, "msg": "keep"}), [opaque]),
    "json-spaces-in-value": (json.dumps({"password": " ".join(phrase), "msg": "keep"}, indent=1), phrase),
    "json-escaped-quote": (json.dumps({"client_secret": f'{phrase[0]}"{phrase[1]}', "msg": "keep"}), phrase),
    "json-number": (json.dumps({"token": int(rnd(1).encode().hex() + "48151623421"), "msg": "keep"}), ["48151623421"]),
    "json-in-json": (json.dumps({"event": json.dumps({"api_key": opaque, "refresh_token": jwt}), "msg": "keep"}), [opaque, jwt[-40:]]),
    "logfmt": (f'level=info msg=keep password={password} db_password="{" ".join(phrase)}"', [password, *phrase]),
    "yaml": (f"keep\nsecretAccessKey: {opaque}\n", [opaque]),
    "java-to-string": (f"Settings(user=keep, apiKey={opaque}, password='{password}')", [opaque, password]),
    "query-string": (f"GET /keep?api_key={opaque} HTTP/1.1", [opaque]),
    "command-line": (f"keep: psql --password {password}", [password]),
    "url-credentials": (f"keep postgres://modulo:{password}@db:5432/modulodb", [password]),
    "api-key-header": (f"X-Api-Key: {opaque} keep", [opaque]),
    "jwt": (f"keep {jwt} rejected", [jwt[-40:], jwt.split(".")[1]]),
    "github-token": ("keep gh" + f"p_{rnd(36)}", ["p_" + "x"]),
    "aws-key-id": ("keep AKI" + "A" + rnd(16).upper(), ["AKI" + "A"]),
    "anthropic-key": ("keep s" + f"k-ant-api03-{rnd(40)}", ["k-ant"]),
    "slack-token": ("keep xox" + f"b-{rnd(12)}-{rnd(12)}", ["xox" + "b"]),
    "vault-token": ("keep hv" + f"s.{rnd(24)}", ["hv" + "s."]),
    "private-key": (f"keep {pem}", pem.split("\n")[1:3]),
}
# Text that only looks close must pass unchanged.
HARMLESS = ["praxis.usage input_tokens=4521 output_tokens=77", "password must not be empty", "GET http://noesis:8000/v1/health 200",
            "eu_ecb_rates: published, 5120 rows, 3 set aside", "image sha256:" + "ab" * 32]


def main(alloy, logs, tempo):
    resource = {"service.name": "scrub-test", "run": RUN, "deploy.api_key": opaque}
    records, spans = [], []
    for name, (text, _) in SHAPES.items():
        # The same text as a log line, inside a structured body, and as a log attribute.
        records += [otlp.log(text, shape=name, place="body"), otlp.log({"shape": name, "deep": [{"text": text}]}, shape=name, place="map"),
                    otlp.log("keep", shape=name, place="attribute", text=text, nested={"list": [text]})]
        event = {"timeUnixNano": str(time.time_ns()), "name": "exception", "attributes": otlp.attributes({"exception.message": text})}
        spans.append(otlp.span(f"{name} {text}", attrs={"shape": name, "text": text, "list": [text], "http.request.header.authorization": [opaque],
                     "http.request.header.cookie": cookie, "db.password": password, "gen_ai.usage.input_tokens": 4521},
                     events=[event], status={"code": 2, "message": text}))
    records += [otlp.log(text, shape="harmless") for text in HARMLESS]
    otlp.send(alloy, "logs", resource, records)
    otlp.send(alloy, "traces", resource, spans)

    query = urllib.parse.urlencode({"query": f'run:="{RUN}"', "limit": 1000})
    rows, traces = [], {}
    for _ in range(30):
        time.sleep(2)
        rows = [json.loads(line) for line in otlp.http(f"{logs}/select/logsql/query?{query}").splitlines()]
        for item in spans:
            if item["traceId"] not in traces:
                try:
                    traces[item["traceId"]] = otlp.http(f"{tempo}/api/v2/traces/{item['traceId']}", headers={"Accept": "application/json"})
                except OSError:
                    break
        if len(rows) == len(records) and len(traces) == len(spans):
            break
    failed = [f"{len(rows)} of {len(records)} log records and {len(traces)} of {len(spans)} traces arrived"] \
        if (len(rows), len(traces)) != (len(records), len(spans)) else []

    for (name, (_, leaks)), item in zip(SHAPES.items(), spans):
        stored = {row["place"]: json.dumps(row) for row in rows if row.get("shape") == name}
        stored["span"] = traces.get(item["traceId"], "")
        for place, text in stored.items():
            failed += [f"{name} leaks from {place}: {text[:400]}" for leak in {*leaks, opaque, cookie, password} if leak in text]
            if "keep" not in text or "REDACTED" not in text:
                failed.append(f"{name} in {place} lost more than the secret: {text[:400]}")
        if "4521" not in stored["span"]:
            failed.append(f"{name}: the token count is gone from the span")
    kept = {row["_msg"] for row in rows if row.get("shape") == "harmless"}
    failed += [f"harmless text was changed: {text}" for text in HARMLESS if text not in kept]
    for problem in failed:
        print("FAIL", problem)
    if not failed:
        print(f"ok   {len(SHAPES)} secret shapes scrubbed from log bodies, structured bodies, log attributes and spans")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
