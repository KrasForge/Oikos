"""Docker Compose with the files, limits, images and paths of one profile."""
import os
import pathlib
import re
import shutil
import subprocess

from .profile import ROOT, Refused, choose, load, parse

COMPOSE = ROOT / "compose"
SECCOMP = ROOT / "security" / "seccomp"
PLACEHOLDER = "0" * 64


def paths():
    return (pathlib.Path(os.environ.get("OIKOS_ROOT", "/srv/oikos")),
            pathlib.Path(os.environ.get("OIKOS_RUN", "/run/oikos")))


def images():
    """compose/images.env, and the digests that apps/ pins, so both kinds of deployment run the same."""
    found = {}
    for file in sorted((ROOT / "apps").glob("*/kustomization.yaml")):
        for name, digest in re.findall(r"- name: (\S+)\n\s+digest: sha256:([0-9a-f]{64})", file.read_text()):
            if digest != PLACEHOLDER:
                found[name.rsplit("/", 1)[1].replace("-", "_").upper() + "_IMAGE"] = f"{name}@sha256:{digest}"
    return {**parse((COMPOSE / "images.env").read_text()), **found}


def environment(name):
    root, run = paths()
    host = os.environ.get("OIKOS_HOST", "modulo.localhost")
    port = os.environ.get("OIKOS_HTTPS_PORT", "443")
    env = {**images(), **load(name)}
    env.update(OIKOS_ROOT=str(root), OIKOS_RUN=str(run), OIKOS_HOST=host,
               OIKOS_PUBLIC_HOST=host if port == "443" else f"{host}:{port}")
    for device, variable in (("/dev/kvm", "OIKOS_KVM_GID"), ("/dev/dri/renderD128", "OIKOS_RENDER_GID")):
        if os.path.exists(device):
            env[variable] = str(os.stat(device).st_gid)
    # What the operator exports wins, but not over a limit: those come from the profile alone.
    limits = set(load(name))
    return {**env, **{k: v for k, v in os.environ.items() if k not in limits}}


def command(name, *arguments):
    if name == "cluster":
        raise Refused("the tier `cluster` is not Compose: docs/operations/cold-bootstrap.md")
    project = os.environ.get("OIKOS_COMPOSE_PROJECT", "oikos")
    files = ["docker-compose.base.yml", f"docker-compose.{name}.yml"]
    extra = os.environ.get("OIKOS_SITE_FILE")
    listed = [part for file in files for part in ("-f", str(COMPOSE / file))] + (["-f", extra] if extra else [])
    return ["docker", "compose", "-p", project, "--project-directory", str(COMPOSE), *listed, *arguments]


def call(name, *arguments, **options):
    options.setdefault("check", True)
    return subprocess.run(command(name, *arguments), env=environment(name), **options)


def egress_config(text):
    """Envoy as a forward proxy: CONNECT to the listed names on 443, and 403 for everything else."""
    names = []
    for line in text.splitlines():
        entry = line.split("#")[0].strip()
        if not entry:
            continue
        if not re.fullmatch(r"(\*\.)?([a-z0-9-]+\.)+[a-z][a-z0-9-]*", entry):
            raise Refused(f"allowlist: not a host name: {entry}")
        names.append(f"{entry}:443")
    cache = {"name": "names", "dns_lookup_family": "V4_ONLY"}
    typed = "type.googleapis.com/envoy.extensions."
    connection = {
        "@type": typed + "filters.network.http_connection_manager.v3.HttpConnectionManager",
        "stat_prefix": "egress",
        "access_log": [{"name": "stdout", "typed_config": {
            "@type": typed + "access_loggers.stream.v3.StdoutAccessLog",
            "log_format": {"text_format_source": {"inline_string": "%START_TIME% %REQ(:AUTHORITY)% %RESPONSE_CODE% %BYTES_RECEIVED% %BYTES_SENT%\n"}}}}],
        "route_config": {"virtual_hosts": [{"name": "allowed", "domains": names, "routes": [{
            "match": {"connect_matcher": {}},
            "route": {"cluster": "outside", "timeout": "900s", "upgrade_configs": [{"upgrade_type": "CONNECT", "connect_config": {}}]}}]},
            {"name": "refused", "domains": ["*"], "routes": [
                {"match": {"connect_matcher": {}}, "direct_response": {"status": 403}},
                {"match": {"prefix": "/"}, "direct_response": {"status": 403}}]}]},
        "http_filters": [
            {"name": "names", "typed_config": {"@type": typed + "filters.http.dynamic_forward_proxy.v3.FilterConfig", "dns_cache_config": cache}},
            {"name": "router", "typed_config": {"@type": typed + "filters.http.router.v3.Router"}}],
        "http2_protocol_options": {"allow_connect": True},
        "upgrade_configs": [{"upgrade_type": "CONNECT"}],
    }
    return {"static_resources": {
        "listeners": [{"name": "proxy", "address": {"socket_address": {"address": "0.0.0.0", "port_value": 3128}},
                       "filter_chains": [{"filters": [{"name": "http", "typed_config": connection}]}]}],
        "clusters": [{"name": "outside", "lb_policy": "CLUSTER_PROVIDED", "connect_timeout": "10s", "cluster_type": {
            "name": "names", "typed_config": {"@type": typed + "clusters.dynamic_forward_proxy.v3.ClusterConfig", "dns_cache_config": cache}}}]}}


def run(args):
    name = choose(args)
    arguments = args.arguments
    if arguments[:1] == ["--"]:
        arguments = arguments[1:]
    return call(name, *arguments, check=False).returncode


def up(args):
    from . import secrets
    name = choose(args)
    secrets.unseal(name)
    return call(name, "up", "--detach", "--wait", "--wait-timeout", "600", *args.services, check=False).returncode


def host_files(name):
    """What the kernel and systemd need, from the profile. `host-setup --write` puts it under /etc."""
    from .profile import budget
    values = load(name)
    parts = budget(values)["parts"]
    control = sum(int(values[f"{u}_MEM_MB"]) for u in values["OIKOS_RESIDENT"].split() if u not in ("NOESIS", "TECHNE", "METRON_MCP"))
    workers = parts["resident"] - control + parts["light"] + parts["heavy"] + parts["idle"]
    units = ROOT / "ops" / "systemd"
    files = {f"etc/systemd/system/{p.name}": p.read_text().replace("@OIKOS@", str(ROOT))
             for p in sorted(units.iterdir()) if p.suffix in (".slice", ".service", ".timer")}
    files["etc/systemd/system/oikos-control.slice.d/profile.conf"] = f"[Slice]\nMemoryLow={control}M\n"
    files["etc/systemd/system/oikos-workers.slice.d/profile.conf"] = f"[Slice]\nMemoryMax={workers}M\n"
    files["etc/systemd/zram-generator.conf"] = (
        f"# oikosctl host-setup, profile {name}\n[zram0]\nzram-size = {values['OIKOS_ZRAM_MB']}\n"
        "compression-algorithm = lz4\nswap-priority = 100\n")
    files["etc/sysctl.d/80-oikos.conf"] = f"vm.swappiness = {values['OIKOS_SWAPPINESS']}\nvm.page-cluster = 0\n"
    files["etc/tmpfiles.d/oikos.conf"] = "d /run/oikos 0755 root root -\nd /run/oikos/locks 0755 10002 10002 -\n"
    files["etc/oikos/profile.env"] = f"OIKOS_PROFILE={name}\n"
    return files


def host_setup(args):
    files = host_files(choose(args))
    target = pathlib.Path(args.write) if args.write else None
    for relative, text in files.items():
        if target is None:
            print(f"# /{relative}\n{text}")
            continue
        file = target / relative
        file.parent.mkdir(parents=True, exist_ok=True)
        if file.exists() and file.read_text() != text and not file.with_name(file.name + ".before-oikos").exists():
            shutil.copy2(file, file.with_name(file.name + ".before-oikos"))
        file.write_text(text)
    if target:
        print("written; now: systemd-tmpfiles --create oikos.conf; sysctl --system; systemctl daemon-reload")


def register(commands):
    parser = commands.add_parser("up", help="unseal the secrets and start the profile")
    parser.add_argument("services", nargs="*")
    parser.set_defaults(run=up)
    parser = commands.add_parser("compose", help="any other docker compose command, for example `compose ps`")
    parser.add_argument("arguments", nargs="...")
    parser.set_defaults(run=run)
    parser = commands.add_parser("host-setup", help="slices, ZRAM, timers: prints them, or writes them below a directory")
    parser.add_argument("--write", metavar="DIR", help="for example / (as root)")
    parser.set_defaults(run=host_setup)
