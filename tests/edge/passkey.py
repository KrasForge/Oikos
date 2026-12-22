"""Registers a passkey in a real browser and signs in with nothing but that passkey.

    python3 tests/edge/passkey.py START_URL CALLBACK_PREFIX ADDRESS:PORT CERTIFICATE USER PASSWORD

Chrome's virtual authenticator holds the key. Talks to chromedriver directly (WebDriver protocol), so
nothing has to be installed on a GitHub runner.
"""
import base64
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

start, callback, address, certificate, user, password = sys.argv[1:]
host = start.split("/")[2]
public_key = subprocess.run(f"openssl x509 -in {certificate} -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary",
                            shell=True, capture_output=True, check=True).stdout
driver = subprocess.Popen([os.path.join(os.environ.get("CHROMEWEBDRIVER", ""), "chromedriver"), "--port=9515", "--log-level=SEVERE"])
ELEMENT = "element-6066-11e4-a52e-4f735466cecf"
session = ""


def call(method, path, body=None):
    request = urllib.request.Request(f"http://127.0.0.1:9515{session}{path}", method=method, headers={"content-type": "application/json"},
                                     data=json.dumps(body or {}).encode() if method == "POST" else None)
    with urllib.request.urlopen(request, timeout=60) as answer:
        return json.load(answer)["value"]


def attempt(function, seconds=30):
    end = time.time() + seconds
    while True:
        try:
            result = function()
            if result:
                return result
        except urllib.error.HTTPError as error:
            message = error.read().decode()[:300]
        except urllib.error.URLError as error:
            message = str(error)
        else:
            message = "not there yet"
        if time.time() > end:
            sys.exit(f"gave up at {call('GET', '/url')}: {message}\n{call('GET', '/source')[:3000]}")
        time.sleep(0.5)


def element(selector):
    return attempt(lambda: call("POST", "/element", {"using": "css selector", "value": selector})[ELEMENT])


def click(selector):
    call("POST", f"/element/{element(selector)}/click")


def arrived():
    return call("GET", "/url").startswith(callback) and "code=" in call("GET", "/url")


try:
    options = {"binary": "/usr/bin/google-chrome", "args": ["--headless=new", "--no-sandbox", f"--host-resolver-rules=MAP {host}:443 {address}",
                                                             f"--ignore-certificate-errors-spki-list={base64.b64encode(public_key).decode()}"]}
    attempt(lambda: call("GET", "/status")["ready"])
    session = "/session/" + call("POST", "/session", {"capabilities": {"alwaysMatch": {"browserName": "chrome", "webauthn:virtualAuthenticators": True, "goog:chromeOptions": options}}})["sessionId"]
    authenticator = call("POST", "/webauthn/authenticator", {"protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True, "isUserVerified": True})

    # First sign-in with the password; the account has to register a passkey.
    call("POST", "/url", {"url": start})
    for field, text in (("#username", user), ("#password", password)):
        call("POST", f"/element/{element(field)}/value", {"text": text})
    click("#kc-login")
    click("#registerWebAuthn")
    attempt(lambda: call("POST", "/alert/accept") is None)  # asks for a label
    attempt(arrived)
    keys = call("GET", f"/webauthn/authenticator/{authenticator}/credentials")
    print(f"registered: {len(keys)} passkey for {keys[0]['rpId']}, resident: {keys[0]['isResidentCredential']}")

    # A new visitor, who types nothing. Cookies are deleted for the page's path, so ask a page of
    # the realm first: that is where the session cookies belong.
    call("POST", "/url", {"url": start.split("/protocol/")[0] + "/.well-known/openid-configuration"})
    call("DELETE", "/cookie")
    call("POST", "/url", {"url": start})
    if not arrived():
        try:
            click("#authenticateWebAuthnButton")
        except urllib.error.HTTPError:
            pass  # the browser's autofill has already signed the visitor in
    attempt(arrived)
    print("signed in with the passkey alone")
finally:
    driver.terminate()
