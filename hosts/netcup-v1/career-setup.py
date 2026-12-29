"""Asks for the contact data of job applications, makes the keys, and connects Praxis, Noesis and Modulo with the worker.

Run it as root, again whenever the contact data change: keys that exist stay. Values go into files that only the user of
their service can read, and are never printed. `--contact FILE` takes the answers from a JSON file.

Claude Code or Antigravity writes the CV for each vacancy and operates the browser, with your login and no API key. It reads
your career dossier, the posting, and the labels and questions of a form, not your contact data. With neither a script fills
in the forms it knows, and nothing writes a CV. None of them can send what you have not signed.
For Claude Code run `claude setup-token` on any computer and paste the token here; Antigravity shows a link to sign in.
`--agent claude|antigravity|none` changes only this, and needs no contact data.

`--dossier DIR` replaces the dossier by a folder of Markdown notes. `--clients FILE` names those that must never get an
application because of an NDA, one a line; an empty file says there are none. Until that was said once, every employer is refused.
"""

import argparse
import base64
import hashlib
import json
import os
import pwd
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from oikos_worker import NAMES, SHARED, connect, directory, engine_env, login, noesis_token, restart, settings, write

HOME = Path("/var/lib/praxis-career/keys")
USER = "praxis-career"
HTTPS = r"https://\S+"
QUESTIONS = [  # key, question, required, pattern
    ("first_name", "First name", True, r".+"), ("last_name", "Last name", True, r".+"),
    ("email", "E-mail address for applications", True, r"[^@\s]+@[^@\s]+\.[^@\s]+"),
    ("phone_e164", "Phone with country code, like +49301234567", False, r"\+[1-9]\d{6,14}"),
    ("city", "City", False, r".+"), ("country", "Country", False, r".+"), ("postal_address", "Postal address, on one line", False, r".+"),
    ("linkedin_url", "LinkedIn (https://…)", False, HTTPS), ("github_url", "GitHub (https://…)", False, HTTPS),
    ("website_url", "Website (https://…)", False, HTTPS),
]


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


def agent(chosen: str | None, token: Path | None, asked: bool, old: dict[str, str]) -> dict[str, str]:
    """Which program does the work, signed in. What is there already stays, unless another one is chosen."""
    now, key = Path(old.get("TECHNE_CAREER_AGENT", "none")).stem, old.get("TECHNE_CAREER_MODEL_KEY", "")
    while chosen is None:
        if not asked:
            chosen = now
            break
        said = input(f"Who writes the CV and operates the browser: claude, antigravity or none [{now}]: ").strip().lower() or now
        chosen = said if said in ("claude", "antigravity", "none") else None
    if chosen == "none":
        return {}
    key = login(USER, HOME.parent, chosen, now, key, token, asked)
    return {"TECHNE_CAREER_AGENT": f"/etc/praxis-career/{chosen}.toml"} | ({"TECHNE_CAREER_MODEL_KEY": key} if key else {})


def import_dossier(notes: Path, clients: Path | None) -> str:
    """With the engine stopped, because it holds the files, and as its user."""
    account = pwd.getpwnam("praxis")
    with tempfile.TemporaryDirectory(prefix="career-dossier-", dir="/run") as name:
        here = Path(name)
        (here / "notes").mkdir()
        for note in sorted(notes.glob("*.md")):
            shutil.copyfile(note, here / "notes" / note.name)
        if clients:
            shutil.copyfile(clients, here / "clients")
        for path in (here, *here.rglob("*")):
            os.chown(path, account.pw_uid, account.pw_gid)
        command = [os.environ["CAREER_NOESIS_PYTHON"], "-P", "-m", "noesis", "career-import", str(here / "notes"),
                   *(["--clients", str(here / "clients")] if clients else [])]
        env = {k: v.strip("\"'") for k, v in engine_env().items()} | {"PYTHONPATH": os.environ["CAREER_NOESIS_SOURCE"], "PATH": os.environ["PATH"]}
        subprocess.run(["systemctl", "stop", "noesis-engine.service"], check=True)
        try:
            done = subprocess.run(command, env=env, cwd=here, user="praxis", group="praxis", extra_groups=[], umask=0o077, capture_output=True, text=True)
        finally:
            subprocess.run(["systemctl", "start", "noesis-engine.service"], check=True)
    if done.returncode:
        sys.exit(f"The dossier was not imported: {(done.stdout + done.stderr).strip()[-1500:]}")
    return done.stdout.strip()


def gate_key() -> str:
    path = SHARED / "noesis-career-gate.pem"
    if not path.exists():
        write(path, Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()), "praxis")
    key = serialization.load_pem_private_key(path.read_bytes(), None)
    return base64.b64encode(key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()


def main() -> None:
    parser = argparse.ArgumentParser(prog="oikos-career-setup", description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--contact", type=Path, help="JSON file with the answers")
    parser.add_argument("--agent", choices=("claude", "antigravity", "none"), help="who writes the CV and operates the browser")
    parser.add_argument("--claude-token", type=Path, help="file with the token of `claude setup-token`")
    parser.add_argument("--dossier", type=Path, help="folder with the notes of the career dossier")
    parser.add_argument("--clients", type=Path, help="file with the clients under NDA, one a line, empty for none; with --dossier")
    options = parser.parse_args()
    if options.dossier and not list(options.dossier.glob("*.md")) or options.clients and not (options.dossier and options.clients.is_file()):
        sys.exit("--dossier is a folder with .md files, and --clients a file that is given with it.")
    given = options.contact
    if options.claude_token and options.agent != "claude":
        sys.exit("--claude-token belongs to --agent claude.")
    if os.geteuid() != 0:
        sys.exit("Run this with sudo.")
    signer = SHARED / "modulo-approval.pub.der"
    if not signer.exists():
        sys.exit(f"{signer} is missing: Modulo has no key to sign decisions with.")
    only_agent = options.agent is not None and given is None and (HOME / "contact.json").exists()
    me = json.loads((HOME / "contact.json").read_text()) if only_agent else contact(given)

    for path in (HOME.parent, HOME):
        directory(path, USER)
    write(HOME / "contact.json", json.dumps(me, ensure_ascii=False).encode(), USER)
    write(HOME / "identity.json", json.dumps(identity(me), ensure_ascii=False).encode(), USER)
    if not (HOME / "state.key").exists():
        write(HOME / "state.key", secrets.token_bytes(32), USER)

    shared = SHARED / "career-worker.token"
    if not shared.exists():
        write(shared, secrets.token_hex(32).encode(), "modulo")
    write(HOME / "modulo.token", shared.read_bytes(), USER)

    env = HOME / "worker.env"
    known = settings(env)
    token = known.get("CAREER_WORKER_TOKEN") or secrets.token_hex(32)
    public = base64.b64encode(signer.read_bytes()).decode()
    values = {"CAREER_WORKER_TOKEN": token, "PRAXIS_CAREER_SIGNER": public, "TECHNE_CAREER_SIGNER": public}
    values |= agent(options.agent, options.claude_token, given is None, known)
    write(env, "".join(f"{name}={value}\n" for name, value in values.items()).encode(), USER)

    # It may read the dossier and the rest of what is not private, and change nothing.
    renewed = noesis_token(HOME / "noesis.token", USER, {"client_id": "career", "scopes": ["knowledge:read", "noesis:kb:kb_career_dossier:read"]})
    worker = {"id": "career", "token_sha256": hashlib.sha256(token.encode()).hexdigest(), "url": "http://127.0.0.1:9"}
    if connect(worker, "career_cell", tables={"career": f'gate_public_key = "{gate_key()}"'}):
        restart("praxis-orchestrator")
        renewed = True
    if renewed:
        restart("noesis-engine")
    if options.dossier:
        print("Dossier:", import_dossier(options.dossier, options.clients))
    restart("praxis-career-worker")
    who = NAMES.get(Path(values.get("TECHNE_CAREER_AGENT", "")).stem, "A script")
    print(f"Done. {who} operates the browser. The worker runs: systemctl status praxis-career-worker")


if __name__ == "__main__":
    main()
