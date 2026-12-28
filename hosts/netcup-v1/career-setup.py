"""Asks for the contact data of job applications, makes the keys, and connects Praxis, Noesis and Modulo with the worker.

Run it as root, again whenever the contact data change: keys that exist stay. Values go into files that only the user of
their service can read, and are never printed. `--contact FILE` takes the answers from a JSON file.

With the key of a model an agent operates the browser. It gets the labels and questions of a form, not your data. Without
one a script does it, which knows fewer forms. Neither can send what you have not signed.
"""

import argparse
import base64
import getpass
import hashlib
import json
import os
import pwd
import re
import secrets
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HOME = Path("/var/lib/praxis-career/keys")
SHARED = Path("/var/lib/oikos/keys")
HOST = Path("/var/lib/praxis/host.toml")
HTTPS = r"https://\S+"
QUESTIONS = [  # key, question, required, pattern
    ("first_name", "First name", True, r".+"), ("last_name", "Last name", True, r".+"),
    ("email", "E-mail address for applications", True, r"[^@\s]+@[^@\s]+\.[^@\s]+"),
    ("phone_e164", "Phone with country code, like +49301234567", False, r"\+[1-9]\d{6,14}"),
    ("city", "City", False, r".+"), ("country", "Country", False, r".+"), ("postal_address", "Postal address, on one line", False, r".+"),
    ("linkedin_url", "LinkedIn (https://…)", False, HTTPS), ("github_url", "GitHub (https://…)", False, HTTPS),
    ("website_url", "Website (https://…)", False, HTTPS),
]


def write(path: Path, content: bytes, user: str) -> None:
    """In place in one step, and never readable for anybody else."""
    account = pwd.getpwnam(user)
    new = path.with_name(path.name + ".new")
    new.unlink(missing_ok=True)
    with os.fdopen(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
        out.write(content)
        os.fchown(out.fileno(), account.pw_uid, account.pw_gid)
        out.flush()
        os.fsync(out.fileno())
    os.replace(new, path)


def contact(given: Path | None) -> dict[str, str]:
    known = HOME / "contact.json"
    old = json.loads(known.read_text()) if known.exists() else {}
    answers = json.loads(given.read_text()) if given else None
    if answers is not None and set(answers) - {q[0] for q in QUESTIONS}:
        sys.exit("unknown keys: " + ", ".join(sorted(set(answers) - {q[0] for q in QUESTIONS})))
    found = {}
    for key, question, required, pattern in QUESTIONS:
        while True:
            if answers is not None:
                value = str(answers.get(key, "")).strip()
            else:
                hint = " [Enter keeps the present one, - removes it]" if key in old else "" if required else " [optional]"
                value = input(f"{question}{hint}: ").strip()
                value = old.get(key, "") if not value else "" if value == "-" else value
            if value and re.fullmatch(pattern, value) and len(value) <= 200 and value.isprintable() or not value and not required:
                break
            if answers is not None:
                sys.exit(f"{key}: missing or not valid")
            print("  This is not valid.")
        if value:
            found[key] = value
    return {**found, "full_name": f"{found['first_name']} {found['last_name']}"}


def identity(me: dict[str, str]) -> dict[str, object]:
    """The head of the CV."""
    links = [("LinkedIn", "linkedin_url"), ("GitHub", "github_url"), ("Website", "website_url")]
    place = ", ".join(me[k] for k in ("city", "country") if k in me)
    return {"name": me["full_name"], "contact": [v for v in (me["email"], me.get("phone_e164"), place) if v],
            "links": [{"label": label, "url": me[key]} for label, key in links if key in me]}


def model_key(given: Path | None, asked: bool, old: str) -> str:
    if given:
        value = given.read_text().strip()
    elif asked:
        hint = "Enter keeps the present one, - removes it" if old else "Enter: no agent, a script fills in the forms"
        value = getpass.getpass(f"Anthropic API key for the agent that operates the browser [{hint}]: ").strip()
        value = "" if value == "-" else value or old
    else:
        value = old
    if value and not re.fullmatch(r"[A-Za-z0-9_-]{20,300}", value):
        sys.exit("This is no API key.")
    return value


def gate_key() -> str:
    path = SHARED / "noesis-career-gate.pem"
    if not path.exists():
        write(path, Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()), "praxis")
    key = serialization.load_pem_private_key(path.read_bytes(), None)
    return base64.b64encode(key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()


def connect_praxis(token: str) -> bool:
    """Adds the worker and the key of the gate to host.toml. What is there already stays as it is."""
    from praxis.host.config import load_host_config

    text = HOST.read_text()
    now, digest = tomllib.loads(text), hashlib.sha256(token.encode()).hexdigest()
    more = ""
    if "remote" not in now:
        more += f'\n[remote]\nleased_executors = ["career_cell"]\n# An application waits while the worker restarts.\nqueue_seconds = 3600\n\n[[remote.workers]]\nid = "career"\ntoken_sha256 = "{digest}"\n'
    elif "career_cell" not in now["remote"].get("leased_executors", []) or not any(
            w.get("id") == "career" and w.get("token_sha256") == digest for w in now["remote"].get("workers", [])):
        sys.exit(f'{HOST} has a [remote] section already. Add "career_cell" to its leased_executors and a [[remote.workers]] with '
                 f'id = "career" and token_sha256 = "{digest}", then run this again.')
    if "career" not in now:
        more += f'\n[career]\ngate_public_key = "{gate_key()}"\n'
    if not more:
        return False
    trial = HOST.with_name("host.toml.trial")
    try:
        write(trial, (text.rstrip("\n") + "\n" + more).encode(), "praxis")
        load_host_config(trial)
        shutil.copy2(HOST, HOST.with_name("host.toml.before-career"))
        os.replace(trial, HOST)
    finally:
        trial.unlink(missing_ok=True)
    return True


def main() -> None:
    parser = argparse.ArgumentParser(prog="oikos-career-setup", description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--contact", type=Path, help="JSON file with the answers")
    parser.add_argument("--model-key", type=Path, help="file with the API key for the agent")
    options = parser.parse_args()
    given = options.contact
    if os.geteuid() != 0:
        sys.exit("Run this with sudo.")
    signer = SHARED / "modulo-approval.pub.der"
    if not signer.exists():
        sys.exit(f"{signer} is missing: Modulo has no key to sign decisions with.")
    me = contact(given)

    account = pwd.getpwnam("praxis-career")
    for directory in (HOME.parent, HOME):
        directory.mkdir(mode=0o700, exist_ok=True)
        os.chown(directory, account.pw_uid, account.pw_gid)
    write(HOME / "contact.json", json.dumps(me, ensure_ascii=False).encode(), "praxis-career")
    write(HOME / "identity.json", json.dumps(identity(me), ensure_ascii=False).encode(), "praxis-career")
    if not (HOME / "state.key").exists():
        write(HOME / "state.key", secrets.token_bytes(32), "praxis-career")

    shared = SHARED / "career-worker.token"
    if not shared.exists():
        write(shared, secrets.token_hex(32).encode(), "modulo")
    write(HOME / "modulo.token", shared.read_bytes(), "praxis-career")

    env = HOME / "worker.env"
    known = dict(line.split("=", 1) for line in env.read_text().splitlines()) if env.exists() else {}
    token = known.get("CAREER_WORKER_TOKEN") or secrets.token_hex(32)
    public = base64.b64encode(signer.read_bytes()).decode()
    values = {"CAREER_WORKER_TOKEN": token, "PRAXIS_CAREER_SIGNER": public, "TECHNE_CAREER_SIGNER": public}
    if key := model_key(options.model_key, given is None, known.get("TECHNE_CAREER_MODEL_KEY", "")):
        values |= {"TECHNE_CAREER_AGENT": os.environ["CAREER_AGENT_CONFIG"], "TECHNE_CAREER_MODEL_KEY": key}
    write(env, "".join(f"{name}={value}\n" for name, value in values.items()).encode(), "praxis-career")

    changed = connect_praxis(token)
    if changed:
        subprocess.run(["systemctl", "restart", "praxis-orchestrator.service", "noesis-engine.service"], check=True)
    subprocess.run(["systemctl", "restart", "praxis-career-worker.service"], check=True)
    print(f"Done. {'An agent' if key else 'A script'} operates the browser. The worker runs: systemctl status praxis-career-worker")


if __name__ == "__main__":
    main()
