"""Ed25519 envelopes for Modulo's modulo.signoff-v1 (and legacy modulo.approval.decision.v1) receipts."""
import base64
import hashlib
import json
import pathlib
import subprocess
import tempfile

from . import sphragis
from .profile import Refused

SIGNOFF = "modulo.signoff-v1"
SIGNOFF_FIELDS = ("format", "key_id", "receipt_id", "card_id", "card_revision", "source", "kind", "external_id",
                  "artifact_sha256", "artifact_checked", "outcome", "principal", "rationale", "decided_at")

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


def sign_receipt_envelope(receipt, key):
    """Wrap a receipt payload in a signed ReceiptEnvelope (receipt.v1.json)."""
    statement = json.dumps(receipt, sort_keys=True, separators=(",", ":"))
    envelope = sign(statement, key)
    envelope["schema"] = "receipt.v1.json"
    envelope["kind"] = "ReceiptEnvelope"
    return envelope


def sign_signoff(fields, key):
    """Sign a canonical modulo.signoff-v1 statement (matching Modulo ApprovalSigningService.signoff)."""
    kid = key_id(key, private=True)
    merged = {**dict.fromkeys(SIGNOFF_FIELDS, ""), **fields, "format": SIGNOFF, "key_id": kid}
    statement = json.dumps([merged[f] for f in SIGNOFF_FIELDS], separators=(",", ":"))
    envelope = sign(statement, key)
    envelope["decisionId"] = merged["receipt_id"]
    return envelope


def _is_key_ring(public_key):
    if isinstance(public_key, dict):
        return True
    path = pathlib.Path(public_key)
    if path.suffix.lower() == ".json":
        return True
    try:
        return path.read_text(errors="replace").lstrip().startswith("{")
    except OSError:
        return False


def _verify_raw_signature(statement, signature, public_key_path):
    with tempfile.TemporaryDirectory() as work:
        text, sig = pathlib.Path(work, "statement"), pathlib.Path(work, "signature")
        text.write_text(statement)
        sig.write_bytes(signature)
        if openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(public_key_path), "-in", str(text), "-sigfile", str(sig)).returncode:
            raise Refused("the signature is not valid")


def opened(envelope, public_key, *, signed_at=None, now=None):
    """The statement, if a trusted key (single PEM public key or trusted_keys.json ring) signed it."""
    try:
        statement, signature = envelope["statement"], base64.b64decode(envelope["signature"], validate=True)
        if envelope["algorithm"] != "Ed25519" or envelope["formatVersion"] != 1 or not isinstance(envelope["keyId"], str):
            raise Refused("not a signed envelope")
        kid = envelope["keyId"]
    except (KeyError, TypeError, ValueError):
        raise Refused("not a signed envelope") from None

    if _is_key_ring(public_key):
        ring = sphragis.load_trusted_keys(public_key)
        entry = ring.get(kid)
        if entry is None:
            raise Refused("signed with another key")
        if entry["status"] == "revoked":
            raise Refused(f"signing key {kid[:12]} is revoked")
        with tempfile.TemporaryDirectory() as work:
            pub = pathlib.Path(work, "key.pub")
            pub.write_text(entry["public_key_pem"])
            _verify_raw_signature(statement, signature, pub)
        effective_ts = signed_at if signed_at is not None else sphragis.extract_statement_timestamp(statement)
        sphragis.check_key_validity(entry, signed_at=effective_ts, now=now)
        return statement

    if kid != key_id(public_key):
        raise Refused("signed with another key")
    _verify_raw_signature(statement, signature, public_key)
    return statement


def approval(envelope, public_key, request, evidence, allow_legacy=True, *, now=None):
    """Verify a Modulo modulo.signoff-v1 receipt (with optional fallback to modulo.approval.decision.v1)."""
    values = json.loads(opened(envelope, public_key, now=now))
    if not isinstance(values, list) or not values:
        raise Refused("not a decision of Modulo")

    if values[0] == SIGNOFF:
        if len(values) != len(SIGNOFF_FIELDS):
            raise Refused("not a modulo.signoff-v1 receipt")
        fields = dict(zip(SIGNOFF_FIELDS, values))
        if fields["key_id"] != envelope["keyId"]:
            raise Refused("signoff key_id does not match envelope keyId")
        if fields["external_id"] != request or fields["artifact_sha256"] != evidence:
            raise Refused("the approval is for something else")
        if fields["artifact_checked"] not in ("upstream", "card", "true"):
            raise Refused("the artifact was not verified before signoff")
        if fields["outcome"] != "APPROVED" or not fields["principal"] or not fields["receipt_id"]:
            raise Refused("this is not an approval")
        return {
            **fields,
            "decisionId": fields["receipt_id"],
            "actor": fields["principal"],
            "requestId": fields["external_id"],
            "evidenceDigest": fields["artifact_sha256"],
        }

    if allow_legacy and values[0] == DECISION:
        if len(values) != len(FIELDS):
            raise Refused("not a decision of Modulo")
        fields = dict(zip(FIELDS, values))
        if fields["requestId"] != request or fields["evidenceDigest"] != evidence:
            raise Refused("the approval is for something else")
        if fields["outcome"] != "APPROVE" or not fields["actor"]:
            raise Refused("this is not an approval")
        return fields

    raise Refused("not a decision of Modulo")
