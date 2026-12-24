"""Ed25519 envelopes in the form of Modulo's signed decisions (Praxis, src/praxis/host/decisions.py)."""
import base64
import hashlib
import json
import pathlib
import subprocess
import tempfile

from .profile import Refused

DECISION = "modulo.approval.decision.v1"
FIELDS = ("format", "keyId", "decisionId", "requestId", "requestRevision", "runId", "runAttempt", "nodeId", "blueprintDigest",
          "evidenceDigest", "policyDigest", "nonceDigest", "checkpoint", "actor", "outcome", "comment", "commentDigest", "decidedAt",
          "idempotencyKey")


def openssl(*arguments, **options):
    return subprocess.run(["openssl", *arguments], capture_output=True, **options)


def key_id(key, private=False):
    out = openssl("pkey", *([] if private else ["-pubin"]), "-in", str(key), "-pubout", "-outform", "DER", check=True).stdout
    return hashlib.sha256(out).hexdigest()


def sign(statement, key):
    with tempfile.TemporaryDirectory() as work:
        text = pathlib.Path(work, "statement")
        text.write_text(statement)
        signature = openssl("pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-in", str(text), check=True).stdout
    return {"formatVersion": 1, "algorithm": "Ed25519", "keyId": key_id(key, private=True), "statement": statement,
            "signature": base64.b64encode(signature).decode()}


def opened(envelope, public_key):
    """The statement, if this very key signed it."""
    try:
        statement, signature = envelope["statement"], base64.b64decode(envelope["signature"], validate=True)
        fits = envelope["algorithm"] == "Ed25519" and envelope["formatVersion"] == 1 and envelope["keyId"] == key_id(public_key)
    except (KeyError, TypeError, ValueError):
        raise Refused("not a signed envelope") from None
    if not fits:
        raise Refused("signed with another key")
    with tempfile.TemporaryDirectory() as work:
        text, sig = pathlib.Path(work, "statement"), pathlib.Path(work, "signature")
        text.write_text(statement)
        sig.write_bytes(signature)
        if openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(public_key), "-in", str(text), "-sigfile", str(sig)).returncode:
            raise Refused("the signature is not valid")
    return statement


def approval(envelope, public_key, request, evidence):
    values = json.loads(opened(envelope, public_key))
    if not isinstance(values, list) or len(values) != len(FIELDS):
        raise Refused("not a decision of Modulo")
    fields = dict(zip(FIELDS, values))
    if fields["format"] != DECISION or fields["requestId"] != request or fields["evidenceDigest"] != evidence:
        raise Refused("the approval is for something else")
    if fields["outcome"] != "APPROVE" or not fields["actor"]:
        raise Refused("this is not an approval")
    return fields
