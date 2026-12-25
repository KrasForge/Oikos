"""Secrets: made once, kept sealed with SOPS and age, opened only into RUN (a tmpfs).

ROOT/vault/pki/secrets.sops.json holds one JSON object. Only an age identity opens it (SOPS_AGE_KEY_FILE,
or a YubiKey through age-plugin-yubikey). What the containers read is rendered from it with the
templates the cluster uses (apps/), so tokens and roles are the same on every tier.
"""
import base64
import getpass
import hashlib
import io
import json
import os
import pathlib
import re
import secrets as random
import subprocess
import sys
import tarfile
import tempfile

from . import compose
from .profile import ROOT, Refused, choose

TOKENS = ("PRAXIS_MODULO", "PRAXIS_OPS", "PRAXIS_MONITORING", "PRAXIS_REGISTRY", "PRAXIS_DISPATCH", "PRAXIS_REMOTE_WORKER",
          "NOESIS_MCP_PRAXIS", "NOESIS_MCP_TECHNE", "NOESIS_MCP_MODULO", "METRON_TECHNE", "LOGOS_PRAXIS", "LOGOS_TECHNE",
          "CHORA_PRAXIS", "CHORA_TECHNE", "MORPHE_PRAXIS", "MORPHE_TECHNE", "AUDIT_CORE_TECHNE", "LAPLACE")
KEYS = ("POSTGRES_PASSWORD", "AUTHELIA_DB_PASSWORD", "MODULO_SECURITY_JWT_SECRET", "MODULO_SECURITY_API_KEY",
        "MODULO_SECURITY_ENCRYPTION_KEY", "MODULO_REMOTE_CREDENTIAL_KEY", "NOESIS_JWT_SECRET", "NOESIS_API_KEY_SALT",
        "RESTIC_PASSWORD")
SIGN_IN = ("session", "storage", "hmac", "jwks")
PRAXIS_GRAPHS_DIR = "/etc/praxis/graphs"
PRAXIS_TRIGGER_RULES = (
    {
        "id": "modulo_capture_triage",
        "kind": "webhook_mtls",
        "allowed_client": "modulo",
        "graph_template": f"{PRAXIS_GRAPHS_DIR}/capture_triage.v2.json",
        "idempotency_field": "event_id",
        "heavy": False,
        "event_type": "modulo.capture.created",
    },
    {
        "id": "modulo_ledger_reconcile",
        "kind": "webhook_mtls",
        "allowed_client": "modulo",
        "graph_template": f"{PRAXIS_GRAPHS_DIR}/ledger_reconcile.v2.json",
        "idempotency_field": "event_id",
        "heavy": False,
        "event_type": "modulo.ledger.reconcile",
    },
    {
        "id": "modulo_review_week",
        "kind": "webhook_mtls",
        "allowed_client": "modulo",
        "graph_template": f"{PRAXIS_GRAPHS_DIR}/review_week.v2.json",
        "idempotency_field": "event_id",
        "heavy": False,
        "event_type": "modulo.review.week",
    },
)


def render_praxis_declarative_triggers(praxis_toml, rules=PRAXIS_TRIGGER_RULES):
    """Append PRAXIS-201 declarative [[trigger_rules]] for Modulo outbox workflows (heavy = false)."""
    if "[[trigger_rules]]" in praxis_toml:
        return praxis_toml
    blocks = []
    for rule in rules:
        lines = [
            "[[trigger_rules]]",
            f'id = {json.dumps(rule["id"])}',
            f'kind = {json.dumps(rule["kind"])}',
            f'allowed_client = {json.dumps(rule["allowed_client"])}',
            f'graph_template = {json.dumps(rule["graph_template"])}',
            f'idempotency_field = {json.dumps(rule["idempotency_field"])}',
            f'heavy = {"true" if rule.get("heavy", False) else "false"}',
        ]
        if rule.get("event_type"):
            lines.append(f'event_type = {json.dumps(rule["event_type"])}')
        if rule.get("owner"):
            lines.append(f'owner = {json.dumps(rule["owner"])}')
        blocks.append("\n".join(lines))
    return praxis_toml.rstrip() + "\n\n" + "\n\n".join(blocks) + "\n"


def render(text, values):
    """The part of Go's templates that apps/ uses: a value, its SHA-256, and `range $i := until N`."""
    def lookup(match):
        value = values[match[1]]
        return hashlib.sha256(value.encode()).hexdigest() if match[2] else value

    def repeat(match):
        return "".join(match[2].replace("{{ $i }}", str(i)).replace("{{ $.", "{{ .") for i in range(min(int(match[1]), 1)))

    text = re.sub(r"\{\{- range \$i := until (\d+) \}\}(.*?)\{\{- end \}\}", repeat, text, flags=re.S)
    text = re.sub(r"\{\{ \.(\w+)( \| sha256sum)? \}\}", lookup, text)
    left = re.search(r"\{\{.*?\}\}", text)
    if left:
        raise Refused(f"cannot render {left[0]}")
    return text


def render_praxis_remote_burst(praxis_toml, remote_token, executors=("heavy-remote",), port=9444,
                               worker_id="remote-burst-0", worker_url=None):
    """Enable Praxis leased remote-burst workers and mTLS [worker_server] (Tier S nano)."""
    digest = hashlib.sha256(remote_token.encode()).hexdigest()
    leased_list = ", ".join(json.dumps(e) for e in executors)
    worker_origin = worker_url or os.environ.get("OIKOS_REMOTE_WORKER_URL", "https://remote-burst-0.oikos.ts.net:8710")
    patched = re.sub(
        r"(?m)^(\[remote\]\n)",
        rf"\1leased_executors = [{leased_list}]\nlease_seconds = 30\n",
        praxis_toml,
        count=1,
    )
    burst_block = (
        f"\n[[remote.workers]]\n"
        f'id = "{worker_id}"\n'
        f'url = "{worker_origin}"\n'
        f'token_sha256 = "{digest}"\n'
        f'ca_file = "/etc/praxis/ca/oikos-internal-ca.pem"\n'
        f'client_certfile = "/etc/praxis/tls/tls.crt"\n'
        f'client_keyfile = "/etc/praxis/tls/tls.key"\n'
        f"\n[worker_server]\n"
        f'host = "0.0.0.0"\n'
        f"port = {int(port)}\n"
        f'tls_certfile = "/etc/praxis/tls/tls.crt"\n'
        f'tls_keyfile = "/etc/praxis/tls/tls.key"\n'
        f'tls_client_ca = "/etc/praxis/ca/oikos-internal-ca.pem"\n'
    )
    return patched.rstrip() + "\n" + burst_block


def render_remote_worker_toml(host, port=9444, capacity=2, worker_id="remote-burst-0", executors=("heavy-remote",)):
    """Config for a compact/expanded worker pulling leased jobs from a nano host over Tailscale mTLS."""
    exec_list = ", ".join(json.dumps(e) for e in executors)
    return (
        f'worker_id = "{worker_id}"\n'
        f"lease = true\n"
        f"executors = [{exec_list}]\n"
        f'data_dir = "/var/lib/praxis-harness"\n'
        f'registry_url = "https://{host}:{int(port)}"\n'
        f'registry_token_env = "PRAXIS_REMOTE_WORKER_TOKEN"\n'
        f'registry_ca_file = "/etc/techne/ca/oikos-internal-ca.pem"\n'
        f'registry_client_certfile = "/etc/techne/tls/tls.crt"\n'
        f'registry_client_keyfile = "/etc/techne/tls/tls.key"\n'
        f"capacity = {int(capacity)}\n"
        f"heartbeat_seconds = 5\n"
        f"lease_seconds = 30\n"
        f"drain_seconds = 90\n"
    )


def rendered(s, name):
    """path below RUN/secrets -> (text, uid)."""
    t = s["tokens"]
    me = os.getuid()  # docker compose reads *.env as this user
    k = s["keys"]

    def env(**values):
        return "".join(f"{key}={value}\n" for key, value in values.items() if value), me

    from .profile import load
    profile_values = load(name)
    praxis = render((ROOT / "apps/praxis/host.toml").read_text(), {
        "modulo": t["PRAXIS_MODULO"], "ops": t["PRAXIS_OPS"], "monitoring": t["PRAXIS_MONITORING"], "registry": t["PRAXIS_REGISTRY"]})
    praxis_triggers = render_praxis_declarative_triggers(praxis)
    if os.environ.get("OIKOS_PRAXIS_TRIGGERS_HOST_TOML") == "true":
        praxis = praxis_triggers
    remote_token = t.get("PRAXIS_REMOTE_WORKER", t["PRAXIS_REGISTRY"])
    remote_burst = profile_values.get("OIKOS_REMOTE_BURST") == "true"
    worker_port = int(os.environ.get("OIKOS_WORKER_SERVER_PORT", "9444"))
    burst_executors = tuple(profile_values.get("OIKOS_REMOTE_BURST_EXECUTORS", "heavy-remote").split()) or ("heavy-remote",)
    praxis_remote = render_praxis_remote_burst(praxis_triggers, remote_token, executors=burst_executors, port=worker_port) if remote_burst else None
    if remote_burst and os.environ.get("OIKOS_REMOTE_BURST_HOST_TOML") == "true":
        praxis = praxis_remote
    noesis = {"praxis": t["NOESIS_MCP_PRAXIS"], "techne": t["NOESIS_MCP_TECHNE"], "modulo": t["NOESIS_MCP_MODULO"],
              "praxis_api": s["noesis_keys"]["praxis"], "modulo_api": s["noesis_keys"]["modulo"]}
    worker = re.sub(r"(?m)^capacity = \d+", f"capacity = {profile_values['TECHNE_MAX_PARALLEL_SUBAGENTS']}", (ROOT / "apps/techne/worker.toml").read_text())

    def clients(**scopes):
        return json.dumps({t[token]: {"client_id": token.rsplit("_", 1)[1].lower(), "scopes": allowed} for token, allowed in scopes.items()})

    files = {
        "caddy.env": env(MODULO_BREAK_GLASS_API_KEY="mod_" + k["MODULO_SECURITY_API_KEY"]),
        "postgres.env": env(POSTGRES_PASSWORD=k["POSTGRES_PASSWORD"], AUTHELIA_DB_PASSWORD=k["AUTHELIA_DB_PASSWORD"]),
        "authelia.env": env(AUTHELIA_STORAGE_POSTGRES_PASSWORD=k["AUTHELIA_DB_PASSWORD"]),
        "modulo.env": env(SPRING_DATASOURCE_PASSWORD=k["POSTGRES_PASSWORD"], MODULO_SECURITY_JWT_SECRET=k["MODULO_SECURITY_JWT_SECRET"],
                          MODULO_SECURITY_API_KEY="mod_" + k["MODULO_SECURITY_API_KEY"], MODULO_SECURITY_ENCRYPTION_KEY=k["MODULO_SECURITY_ENCRYPTION_KEY"],
                          MODULO_REMOTE_CREDENTIAL_KEY=base64.b64encode(bytes.fromhex(k["MODULO_REMOTE_CREDENTIAL_KEY"])).decode(), PRAXIS_MODULO_TOKEN=t["PRAXIS_MODULO"],
                          NOESIS_API_KEY=s["noesis_keys"]["modulo"]),
        "praxis.env": env(PRAXIS_DISPATCH_TOKEN=t["PRAXIS_DISPATCH"], PRAXIS_REMOTE_WORKER_TOKEN=remote_token),
        "noesis.env": env(JWT_SECRET_KEY=k["NOESIS_JWT_SECRET"], API_KEY_SALT=k["NOESIS_API_KEY_SALT"]),
        "techne.env": env(PRAXIS_HARNESS_REGISTRY_TOKEN=t["PRAXIS_REGISTRY"], PRAXIS_HARNESS_KERNEL_TOKEN=t["PRAXIS_DISPATCH"],
                          GEMINI_API_KEY=s["external"].get("GEMINI_API_KEY") or "unset", NOESIS_MCP_TOKEN=t["NOESIS_MCP_TECHNE"],
                          LAPLACE_MCP_TOKEN=t["LAPLACE"], METRON_MCP_TOKEN=t["METRON_TECHNE"], LOGOS_MCP_TOKEN=t["LOGOS_TECHNE"],
                          MORPHE_MCP_TOKEN=t["MORPHE_TECHNE"], CHORA_MCP_TOKEN=t["CHORA_TECHNE"]),
        "praxis/host.toml": (praxis, 10002),
        "praxis/host-triggers.toml": (praxis_triggers, 10002),
        "praxis/noesis-token": (s["noesis_keys"]["praxis"], 10002),
        "praxis/logos-token": (t["LOGOS_PRAXIS"], 10002),
        "praxis/chora-token": (t["CHORA_PRAXIS"], 10002),
        "praxis/morphe-token": (t["MORPHE_PRAXIS"], 10002),
        "noesis/mcp-tokens.json": (render((ROOT / "apps/noesis/mcp-tokens.json").read_text(), noesis), 10001),
        "noesis/api-keys.json": (render((ROOT / "apps/noesis/api-keys.json").read_text(), noesis), 10001),
        "metron/mcp-tokens.json": (clients(METRON_TECHNE=["metron:read"]), 1000),
        "techne/worker.toml": (worker, 1000),
        "techne/hardware-engineer.md": ((ROOT / "apps/techne/hardware-engineer.md").read_text(), 1000),
        "logos/mcp-tokens.json": (clients(LOGOS_PRAXIS=["logos:check"], LOGOS_TECHNE=["logos:check", "logos:prove"]), 1000),
        "chora/tokens.json": (clients(CHORA_TECHNE=["chora:use"], CHORA_PRAXIS=["chora:validate"]), 10001),
        "morphe/tokens.json": (clients(MORPHE_TECHNE=["morphe:read", "morphe:build"], MORPHE_PRAXIS=["morphe:validate"]), 1000),
        "audit-core/clients.json": (clients(AUDIT_CORE_TECHNE=["audit:run"]), 1000),
        "receipts/key.pem": (s["receipt_key"], me),
        "restic-password": (k["RESTIC_PASSWORD"], me),
        "authelia/users/users.yml": (s["users"], 0),
        "break-glass/ca.crt": (s["break_glass"]["ca.crt"], 0),
        "drill/tls.crt": (s["break_glass"]["drill.crt"], me),
        "drill/tls.key": (s["break_glass"]["drill.key"], me),
    }
    if remote_burst:
        ts_host = os.environ.get("OIKOS_TAILSCALE_HOST", os.environ.get("OIKOS_HOST", "praxis.oikos.ts.net"))
        files["praxis/host-remote-burst.toml"] = (praxis_remote, 10002)
        files["techne/remote-worker.toml"] = (
            render_remote_worker_toml(ts_host, port=worker_port, executors=burst_executors),
            1000,
        )
        files["remote-worker.env"] = env(PRAXIS_REMOTE_WORKER_TOKEN=remote_token)
    for key in SIGN_IN:
        files[f"authelia/secrets/{key}"] = (s["sign_in"][key], 0)
    for path, text in s["step_ca"].items():
        files[f"step-ca/{path}"] = (text, 0)
    for path, text in s.get("files", {}).items():  # what only an owner has, for example chora/key.pem
        files[path] = (text, {"chora": 10001}.get(path.split("/")[0], 1000))
    return files


def deposit(directory, files):
    """Puts files with their owners below a directory. Through Docker, because only root may give files away."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        seen = set()
        for path, (text, uid) in files.items():
            for parent in reversed(pathlib.PurePosixPath(path).parents[:-1]):
                if str(parent) not in seen:
                    seen.add(str(parent))
                    entry = tarfile.TarInfo(str(parent))
                    entry.type, entry.mode, entry.uid, entry.gid = tarfile.DIRTYPE, 0o700, uid, uid
                    archive.addfile(entry)
            data = text.encode()
            entry = tarfile.TarInfo(path)
            entry.size, entry.mode, entry.uid, entry.gid = len(data), 0o400, uid, uid
            archive.addfile(entry, io.BytesIO(data))
    subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", "-v", f"{directory}:/out", compose.images()["ALPINE_IMAGE"],
                    "tar", "-x", "-C", "/out"], input=buffer.getvalue(), check=True)


def sealed_file():
    return compose.paths()[0] / "vault" / "pki" / "secrets.sops.json"


def sops(*arguments, **options):
    try:
        # From /, because sops would otherwise read this repository's .sops.yaml, which is for the cluster.
        return subprocess.run(["sops", *arguments], check=True, capture_output=True, text=True, cwd="/", **options).stdout
    except FileNotFoundError:
        raise Refused("sops is missing: `mise install`, then run this through `mise exec --`") from None
    except subprocess.CalledProcessError as error:
        raise Refused("sops: " + error.stderr.strip().splitlines()[-1]) from None


def seal(content, recipients, target):
    if not recipients or not all(re.fullmatch(r"age1[0-9a-z]+", r) for r in recipients):
        raise Refused("--recipient needs the public key of age (age1...); the secret half stays offline")
    text = sops("encrypt", "--age", ",".join(recipients), "--input-type", "json", "--output-type", "json", "/dev/stdin", input=json.dumps(content))
    if "ENC[AES256_GCM" not in text:
        raise Refused("sops wrote something that is not encrypted")
    deposit(target.parent, {target.name: (text, os.getuid())})


def unseal(name):
    file = sealed_file()
    if not file.exists():
        raise Refused(f"no secrets at {file}: run `oikosctl init` first")
    content = json.loads(sops("decrypt", "--input-type", "json", "--output-type", "json", str(file)))
    run = compose.paths()[1]
    files = {f"secrets/{path}": value for path, value in rendered(content, name).items()}
    egress = [json.dumps(compose.egress_config((ROOT / f"security/egress_proxy/{names}.txt").read_text())) for names in ("allowlist", "models")]
    image = compose.images()["ALPINE_IMAGE"]
    # The directories stay, because running containers have them mounted; only the files are new.
    names = " ".join(line.split()[0] for line in (ROOT / "security/pki/services.txt").read_text().splitlines() if line and line[0] != "#")
    subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{run}:/out", image, "sh", "-ec",
                    f"mkdir -p /out/secrets /out/egress; find /out/secrets /out/egress -type f -delete; mkdir -p /out/secrets /out/egress /out/locks /out/tls/ca; cd /out/tls; mkdir -p {names};"
                    f"chmod 755 /out/secrets /out/egress; chown 10002:{os.getgid()} /out/locks; chmod 2775 /out/locks"], check=True)
    deposit(run, files)
    subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", "-v", f"{run}/egress:/out", image, "sh", "-c",
                    "read -r fetch; read -r models; printf '%s' \"$fetch\" > /out/envoy.json; printf '%s' \"$models\" > /out/models.json; chmod 444 /out/*.json"],
                   input="".join(f"{config}\n" for config in egress).encode(), check=True)
    return content


def certificates():
    """The internal CA with step-ca's files, and the break-glass CA with its two client certificates."""
    image = compose.images()["STEP_CA_IMAGE"]
    names = [n for line in (ROOT / "security/pki/services.txt").read_text().splitlines() if line and line[0] != "#" for n in line.split()[2:]]
    script = r"""
set -eu; umask 077; cd /tmp; export STEPPATH=/tmp/ca; mkdir ca out out/offline
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > password
{ step ca init --deployment-type standalone --name Oikos --dns step-ca.oikos --dns localhost --address :9000 \
  --provisioner oikos --password-file password --provisioner-password-file password --no-db; } >/dev/null 2>&1
jq --arg names "$NAMES" '.authority.claims = {"minTLSCertDuration": "5m", "maxTLSCertDuration": "72h", "defaultTLSCertDuration": "24h"}
  | .authority.policy = {"x509": {"allow": {"dns": ($names | split(" "))}}} | del(.logger) | .root = "/etc/step-ca/certs/root_ca.crt"
  | .crt = "/etc/step-ca/certs/intermediate_ca.crt" | .key = "/etc/step-ca/secrets/intermediate_ca_key"' ca/config/ca.json > ca/config/new
mv ca/config/new ca/config/ca.json
mkdir -p out/step/config out/step/certs out/step/secrets
cp ca/config/ca.json out/step/config/; cp ca/certs/*.crt out/step/certs/; cp ca/secrets/intermediate_ca_key out/step/secrets/; cp password out/step/password
cp ca/secrets/root_ca_key out/offline/internal-root.key; cp password out/offline/internal-root.password
mkdir out/bg
step certificate create "Oikos break glass" out/bg/ca.crt out/offline/break-glass-ca.key --profile root-ca --no-password --insecure >/dev/null 2>&1
for who in owner drill; do
  step certificate create "oikos-$who" $who.crt $who.key --profile leaf --not-after 8760h --ca out/bg/ca.crt --ca-key out/offline/break-glass-ca.key --no-password --insecure >/dev/null 2>&1
done
mv drill.crt drill.key out/bg/; mv owner.crt out/offline/break-glass-owner.crt; mv owner.key out/offline/break-glass-owner.key
cd out; find . -type f | while read -r f; do jq -n --arg k "${f#./}" --rawfile v "$f" '{($k): $v}'; done | jq -s add
"""
    out = subprocess.run(["docker", "run", "--rm", "--network", "none", "--tmpfs", "/tmp:mode=1777", "-e", "NAMES=" + " ".join(names + ["localhost", "step-ca.oikos"]),
                          "--entrypoint", "sh", image, "-c", script], check=True, capture_output=True, text=True).stdout
    found = json.loads(out)

    def part(prefix):
        return {k[len(prefix):]: v for k, v in found.items() if k.startswith(prefix)}
    return part("step/"), part("bg/"), part("offline/")


def init(args):
    choose(args)
    root, _ = compose.paths()
    target = sealed_file()
    if target.exists():
        raise Refused(f"{target} exists; its keys open the data that is there. To change it: `oikosctl edit`")
    offline = pathlib.Path(args.offline)
    if offline.exists() and any(offline.iterdir()):
        raise Refused(f"{offline} is not empty")
    password = os.environ.get("SIGN_IN_PASSWORD") or getpass.getpass(f"Password for {args.user} (12 characters or more): ")
    folders = "vault/postgres:999 vault/postgres-wal:999 vault/noesis:10001 vault/metron:1000 vault/packs:1000 vault/modulo/blobs:1001 vault/praxis:10002 vault/chora:10001 " \
              "vault/morphe:1000 vault/pki/caddy:0 vault/receipts:0 scratch/metron_spill:1000 scratch/praxis_sandboxes:1000 scratch/basanos_journals:1000 " \
              "scratch/laplace:1000 scratch/fetch:65534 scratch/telemetry:0"
    owner = f"{os.getuid()}:{os.getgid()}"
    subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{root}:/out", compose.images()["ALPINE_IMAGE"], "sh", "-ec",
                    f'cd /out; for f in {folders}; do mkdir -p "${{f%:*}}"; chown "${{f#*:}}:${{f#*:}}" "${{f%:*}}"; chmod 750 "${{f%:*}}"; done;'
                    f"chown {owner} vault vault/pki vault/receipts scratch/telemetry; chmod 755 scratch/telemetry; chmod 700 vault/pki"], check=True)
    step_ca, break_glass, kept = certificates()
    with tempfile.TemporaryDirectory(dir=os.environ.get("XDG_RUNTIME_DIR")) as work:
        subprocess.run([str(ROOT / "infrastructure/30-identity-gateway/authelia/init.sh"), work, args.user, args.email, args.name],
                       env={**os.environ, "SIGN_IN_PASSWORD": password}, check=True, stdout=subprocess.DEVNULL)
        sign_in = {key: pathlib.Path(work, "secrets", key).read_text() for key in SIGN_IN}
        users = pathlib.Path(work, "users", "users.yml").read_text()
    content = {
        "tokens": {name: random.token_hex(24) for name in TOKENS},
        "keys": {name: random.token_hex(32) for name in KEYS},
        "noesis_keys": {name: "nn_" + random.token_hex(24) for name in ("praxis", "modulo")},
        "external": {"GEMINI_API_KEY": os.environ.get("GEMINI_API_KEY", "")},
        "receipt_key": subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519"], check=True, capture_output=True, text=True).stdout,
        "sign_in": sign_in, "users": users, "step_ca": step_ca, "break_glass": break_glass, "files": {},
    }
    seal(content, args.recipient, target)
    offline.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name, text in kept.items():
        file = offline / name
        file.touch(mode=0o600)
        file.write_text(text)
    print(f"sealed: {target}\nMove {offline} to a medium that stays offline, and delete it here: it has the root key and the break-glass certificate.")


def seal_cmd(args):
    """Seal a plaintext JSON secrets file (or re-seal existing secrets.sops.json) with SOPS + age."""
    target = pathlib.Path(args.output) if args.output else sealed_file()
    if args.input:
        raw = sys.stdin.read() if args.input == "-" else pathlib.Path(args.input).read_text()
        try:
            content = json.loads(raw)
        except json.JSONDecodeError as error:
            raise Refused(f"invalid JSON input: {error}") from None
    else:
        source = sealed_file()
        if not source.exists():
            raise Refused(f"no secrets at {source}: pass --input FILE or run `oikosctl init` first")
        content = json.loads(sops("decrypt", "--input-type", "json", "--output-type", "json", str(source)))
    seal(content, args.recipient, target)
    print(f"sealed: {target}")


def edit(args):
    return subprocess.run(["sops", "edit", str(sealed_file())]).returncode


def scan(args):
    """Refuses a file in Git that looks sealed by its name but is not, and any .env with a value for a secret."""
    listed = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True, text=True).stdout.split("\0")
    bad = []
    for name in filter(None, listed):
        file = ROOT / name
        if not file.is_file():
            continue
        if re.search(r"[^/]\.sops\.(ya?ml|json|env)$", name) and "ENC[AES256_GCM" not in file.read_text(errors="replace"):
            bad.append(f"{name} is not encrypted")
        if re.search(r"(^|/)\.env(\.|$)", name) and not name.endswith(".example"):
            for line in file.read_text(errors="replace").splitlines():
                if re.match(r"\s*\w*(PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)\w*\s*=\s*[^\s$]", line):
                    bad.append(f"{name}: {line.split('=')[0].strip()} has a value")
    for line in bad:
        print("FAIL " + line)
    return 1 if bad else 0


def register(commands):
    parser = commands.add_parser("init", help="directories, keys and certificates of a new installation")
    for flag, text in (("--user", "sign-in name"), ("--email", "its address"), ("--name", "its full name"),
                       ("--offline", "directory for what must not stay on this machine")):
        parser.add_argument(flag, required=True, help=text)
    parser.add_argument("--recipient", action="append", required=True, help="public age key; repeat it for a second key")
    parser.set_defaults(run=init)
    seal_parser = commands.add_parser("seal", help="seal plaintext JSON secrets or re-seal secrets.sops.json for new age recipients")
    seal_parser.add_argument("--recipient", action="append", required=True, help="public age key (age1...); repeat for multiple keys")
    seal_parser.add_argument("--input", metavar="FILE", help="plaintext JSON file (or '-' for stdin); defaults to re-sealing existing secrets.sops.json")
    seal_parser.add_argument("--output", metavar="FILE", help="target SOPS file (default: OIKOS_ROOT/vault/pki/secrets.sops.json)")
    seal_parser.set_defaults(run=seal_cmd)
    commands.add_parser("unseal", help="write the secrets into RUN").set_defaults(run=lambda a: unseal(choose(a)) and None)
    commands.add_parser("edit", help="change sealed secrets in an editor").set_defaults(run=edit)
    commands.add_parser("secret-scan", help="no plaintext secrets among the files in Git").set_defaults(run=scan)
