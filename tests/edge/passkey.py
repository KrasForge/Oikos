"""Registers a passkey in a real browser and signs in with nothing but that passkey.

    python3 tests/edge/passkey.py START_URL CALLBACK_PREFIX ADDRESS:PORT CERTIFICATE USER PASSWORD COMMAND...

COMMAND prints the message with the one-time code that Authelia asks for before it adds a passkey.

Chrome's virtual authenticator holds the key. Talks to chromedriver directly (WebDriver protocol), so
nothing has to be installed on a GitHub runner.
"""
import base64
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

start, callback, address, certificate, user, password, *code_command = sys.argv[1:]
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
    attempt(lambda: call("POST", f"/element/{element(selector)}/click") is None)  # a dialog may still be opening


def write(selector, text):
    call("POST", f"/element/{element(selector)}/value", {"text": text})


def one_time_code():
    message = subprocess.run(code_command, capture_output=True, text=True).stdout
    return re.search(r"-{10,}\s+([A-Z0-9]{8})\s+-{10,}", message)


def arrived():
    return call("GET", "/url").startswith(callback) and "code=" in call("GET", "/url")


try:
    options = {"binary": "/usr/bin/google-chrome", "args": ["--headless=new", "--no-sandbox", f"--host-resolver-rules=MAP {host}:443 {address}",
                                                             f"--ignore-certificate-errors-spki-list={base64.b64encode(public_key).decode()}"]}
    attempt(lambda: call("GET", "/status")["ready"])
    session = "/session/" + call("POST", "/session", {"capabilities": {"alwaysMatch": {"browserName": "chrome", "webauthn:virtualAuthenticators": True, "goog:chromeOptions": options}}})["sessionId"]
    authenticator = call("POST", "/webauthn/authenticator", {"protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True, "isUserVerified": True})

    # First sign-in with the password.
    call("POST", "/url", {"url": start})
    write("#username-textfield", user)
    write("#password-textfield", password)
    click("#sign-in-button")
    attempt(arrived)

    # Add a passkey, which asks for a one-time code first.
    portal = start.split("/api/")[0]
    call("POST", "/url", {"url": f"{portal}/settings/two-factor-authentication"})
    click("#webauthn-credential-add")
    element("#one-time-code")
    write("#one-time-code", attempt(one_time_code)[1])
    click("#dialog-verify")
    write("#webauthn-credential-description", "test")
    click("#dialog-next")
    keys = attempt(lambda: call("GET", f"/webauthn/authenticator/{authenticator}/credentials"))
    print(f"registered: {len(keys)} passkey for {keys[0]['rpId']}, resident: {keys[0]['isResidentCredential']}")

    element("#webauthn-credential-0-information")

    # A new visitor, who types nothing.
    call("DELETE", "/cookie")
    call("POST", "/url", {"url": start})
    click("#passkey-sign-in-button")
    attempt(arrived)
    print("signed in with the passkey alone")
finally:
    driver.terminate()
