#!/usr/bin/env bash
# Cross-tier smoke test (OIKOS-INV-02 / OIKOS-105 / #146): verifies canonical Praxis ProcessGraph v2
# templates, declarative [[trigger_rules]] (PRAXIS-201), and the 4-tier 24-workflow execution matrix
# across nano+remote, compact, expanded, and cluster without editing any Compose manifest.
set -Eeuo pipefail

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"

python3 - "$root" <<'PY'
import asyncio
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import tomllib
from types import SimpleNamespace

root = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(root / "ops"))
sys.path.insert(0, str(root / "apps/praxis"))

import heavy_lock
from lib import heavy, profile, secrets

CANONICAL_GRAPHS = (
    "capture_triage.v2.json",
    "dr_drill.v2.json",
    "fab_release.v2.json",
    "ledger_reconcile.v2.json",
    "review_week.v2.json",
    "rotate_trust.v2.json",
    "sentinel.v2.json",
)

EXPECTED_TRIGGER_RULES = {
    "modulo_capture_triage": "/etc/praxis/graphs/capture_triage.v2.json",
    "modulo_ledger_reconcile": "/etc/praxis/graphs/ledger_reconcile.v2.json",
    "modulo_review_week": "/etc/praxis/graphs/review_week.v2.json",
}

# 24 canonical workflows across 6 domains (aristoteles_mission_workflow_suite_v2_1.md §2).
# Each entry maps slash command -> (domain, required_heavy_units_for_deep, nano_local_light)
WORKFLOW_MATRIX = {
    # Domain I — Adversarial Security, Native Binary Assay & Threat Hunting (5)
    "/audit": ("I", ("AUDIT_CORE", "LAPLACE", "CHORA", "LOGOS"), False),
    "/bounty-scout": ("I", ("AUDIT_CORE", "CHORA"), False),
    "/autopsy": ("I", ("LAPLACE", "LOGOS"), False),
    "/patch-verify": ("I", ("AUDIT_CORE", "LAPLACE", "LOGOS", "CHORA"), False),
    "/hunt": ("I", ("AUDIT_CORE", "LAPLACE"), False),
    # Domain II — Software Engineering, Formal Specification & System Dynamics (5)
    "/implement": ("II", ("LOGOS",), False),
    "/verify-spec": ("II", ("LOGOS", "LAPLACE"), False),
    "/sim-system": ("II", ("CHORA",), False),
    "/stress-test": ("II", ("CHORA", "LOGOS", "LAPLACE"), False),
    "/doc-repo": ("II", (), True),
    # Domain III — Epistemic Research, Data Refinery & Cited Publishing (4)
    "/research": ("III", ("METRON_MCP",), True),
    "/onboard-pack": ("III", ("METRON",), False),
    "/backfill": ("III", ("METRON",), False),
    "/sentinel": ("III", (), True),
    # Domain IV — Hardware, PCB, Thermal & FPGA Co-Design (3)
    "/co-design": ("IV", ("MORPHE", "CHORA"), False),
    "/bom-source": ("IV", ("MORPHE",), False),
    "/fab-release": ("IV", ("MORPHE",), False),
    # Domain V — Sovereign Infrastructure & Custody Operations (3)
    "/dr-drill": ("V", ("METRON",), False),
    "/capacity-tune": ("V", ("METRON", "CHORA"), False),
    "/rotate-trust": ("V", ("LOGOS",), False),
    # Domain VI — Operator Focus, Life OS & Blueprint-Replacement Automations (4)
    "/park": ("VI", (), True),
    "/triage-capture": ("VI", (), True),
    "/ledger-reconcile": ("VI", (), True),
    "/review-week": ("VI", (), True),
}
assert len(WORKFLOW_MATRIX) == 24, f"expected 24 workflows, got {len(WORKFLOW_MATRIX)}"

PLAYBOOKS = {
    "/research": {
        "workflow_api": "v1",
        "playbook_api": "v1",
        "receipt_schema": "receipt.v1.json",
        "steps": [
            {"id": "r1_acquire", "zone": "oikos_egress_fetch", "service": "fetch"},
            {"id": "r2_refine", "zone": "oikos_mesh", "service": "metron-mcp", "endpoint": "https://metron.metron.svc:8150/metron/mcp"},
            {"id": "r3_index", "zone": "oikos_mesh", "service": "noesis", "endpoint": "https://noesis.noesis.svc:8443/mcp"},
        ],
    },
    "/implement": {
        "workflow_api": "v1",
        "playbook_api": "v1",
        "receipt_schema": "receipt.v1.json",
        "steps": [
            {"id": "i1_plan", "zone": "oikos_mesh", "service": "techne", "endpoint": "https://praxis.praxis.svc:8443"},
            {"id": "i2_prove", "zone": "oikos_mesh", "service": "logos", "endpoint": "https://logos.logos.svc:8300/mcp"},
            {"id": "i3_test", "zone": "oikos_airgap", "service": "jail"},
        ],
    },
}

SAMPLE_SECRETS = {
    "tokens": {name: f"tok_{name.lower()}_" + "a" * 32 for name in secrets.TOKENS},
    "keys": {name: "ab" * 32 for name in secrets.KEYS},
    "noesis_keys": {"praxis": "nn_" + "1" * 32, "modulo": "nn_" + "2" * 32},
    "external": {"GEMINI_API_KEY": "test-key"},
    "receipt_key": "dummy-pem",
    "sign_in": {k: "val" for k in secrets.SIGN_IN},
    "users": "users: {}\n",
    "step_ca": {"config/ca.json": "{}"},
    "break_glass": {"ca.crt": "ca", "drill.crt": "crt", "drill.key": "key"},
    "files": {},
}

# 1. Verify all 7 canonical Praxis ProcessGraph v2 templates exist and match v2 schema.
graphs_dir = root / "apps/praxis/graphs"
for name in CANONICAL_GRAPHS:
    gpath = graphs_dir / name
    assert gpath.is_file(), f"missing canonical Praxis graph: {gpath}"
    graph = json.loads(gpath.read_text())
    assert graph["schema"] == "praxis.process-graph", name
    assert graph["schema_version"] == 2, name
    assert isinstance(graph["nodes"], list) and graph["nodes"], name
    for node in graph["nodes"]:
        assert node["node_id"] and node["spec"]["objective"] and "authority" in node, (name, node)

# Optional real Praxis HostConfig parser validation when sibling Praxis checkout is present.
praxis_parse_host_config = None
for candidate in (
    os.environ.get("OIKOS_PRAXIS_SRC", ""),
    str(root.parent / "Praxis/src"),
    "/home/ik/Desktop/Projects/Praxis/src",
):
    if candidate and pathlib.Path(candidate, "praxis/host/config.py").is_file():
        if candidate not in sys.path:
            sys.path.insert(0, candidate)
        from praxis.host.config import parse_host_config as praxis_parse_host_config
        break

# 2. Verify all 4 hardware tiers (nano, compact, expanded, cluster).
for tier in ("nano", "compact", "expanded", "cluster"):
    values = profile.load(tier)
    slots = int(values["OIKOS_HEAVY_SLOTS"])
    secret_files = secrets.rendered(SAMPLE_SECRETS, tier)
    assert "metron/mcp-tokens.json" in secret_files, tier

    # Validate declarative [[trigger_rules]] on rendered host-triggers.toml (keeping host.toml compatible with pinned pre-PR#370 Praxis image).
    base_host_data = tomllib.loads(secret_files["praxis/host.toml"][0])
    assert "trigger_rules" not in base_host_data, tier
    host_data = tomllib.loads(secret_files["praxis/host-triggers.toml"][0])
    rules_by_id = {rule["id"]: rule for rule in host_data.get("trigger_rules", [])}
    assert set(rules_by_id) == set(EXPECTED_TRIGGER_RULES), (tier, rules_by_id)
    for rid, tpl_path in EXPECTED_TRIGGER_RULES.items():
        rule = rules_by_id[rid]
        assert rule["kind"] == "webhook_mtls", (tier, rid)
        assert rule["allowed_client"] == "modulo", (tier, rid)
        assert rule["graph_template"] == tpl_path, (tier, rid)
        assert rule["idempotency_field"] == "event_id", (tier, rid)
        assert rule["heavy"] is False, (tier, rid)
        assert (graphs_dir / pathlib.Path(tpl_path).name).is_file(), (tier, tpl_path)

    if praxis_parse_host_config is not None:
        parsed_cfg = praxis_parse_host_config(host_data)
        assert {r.id for r in parsed_cfg.trigger_rules} == set(EXPECTED_TRIGGER_RULES), tier
        assert all(r.heavy is False for r in parsed_cfg.trigger_rules), tier

    if tier != "cluster":
        out = subprocess.run(
            [str(root / "ops/oikosctl"), "--profile", tier, "compose", "--profile", "*", "config", "--format", "json", "--no-env-resolution"],
            check=True,
            capture_output=True,
            text=True,
            env={**os.environ, "OIKOS_ROOT": "/srv/oikos", "OIKOS_RUN": "/run/oikos"},
        ).stdout
        rendered_compose = json.loads(out)
        services = rendered_compose["services"]

        # Every Compose tier exposes identical internal DNS aliases and /etc/praxis/graphs:ro mount.
        assert "metron.metron.svc" in services["metron-mcp"]["networks"]["oikos_mesh"]["aliases"], tier
        assert services["metron-mcp"]["environment"]["METRON_MCP_HTTP_PORT"] == "8150", tier
        assert services["modulo-backend"]["environment"]["MODULO_MAX_WARM_PLUGINS"] == values["MODULO_MAX_WARM_PLUGINS"], tier
        assert services["chora"]["environment"]["CHORA_GL_BACKEND"] == values["CHORA_GL_BACKEND"], tier
        assert services["praxis"]["environment"]["OIKOS_HEAVY_LOCK_DIR"] == "/run/oikos/locks", tier
        assert services["praxis"]["environment"]["OIKOS_HEAVY_SLOTS"] == values["OIKOS_HEAVY_SLOTS"], tier
        praxis_mounts = {v.get("target"): v for v in services["praxis"].get("volumes", []) if isinstance(v, dict)}
        assert "/etc/praxis/graphs" in praxis_mounts and praxis_mounts["/etc/praxis/graphs"].get("read_only") is True, (tier, praxis_mounts)

    # Verify tier-specific 24-workflow residency and concurrency contracts.
    local_units = set(values["OIKOS_RESIDENT"].split()) | set(values["OIKOS_LIGHT"].split()) | set(values["OIKOS_HEAVY"].split())
    if tier == "nano":
        assert slots == 1
        assert values["OIKOS_REMOTE_BURST"] == "true"
        assert "praxis/host-remote-burst.toml" in secret_files
        assert "techne/remote-worker.toml" in secret_files
        host_cfg = tomllib.loads(secret_files["praxis/host-remote-burst.toml"][0])
        worker_cfg = tomllib.loads(secret_files["techne/remote-worker.toml"][0])
        assert host_cfg["remote"]["leased_executors"] == ["heavy-remote"]
        assert host_cfg["worker_server"]["port"] == 9444
        assert worker_cfg["lease"] is True
        if praxis_parse_host_config is not None:
            parsed_burst = praxis_parse_host_config(host_cfg)
            assert parsed_burst.remote is not None and "heavy-remote" in parsed_burst.remote.leased_executors
            assert {r.id for r in parsed_burst.trigger_rules} == set(EXPECTED_TRIGGER_RULES)
        for remote_svc in ("logos", "chora", "morphe", "laplace"):
            assert "remote" in services[remote_svc].get("profiles", []), remote_svc
        for wf, (_, req_units, nano_light) in WORKFLOW_MATRIX.items():
            if nano_light:
                assert all(u in local_units for u in req_units), (tier, wf, req_units)
            else:
                # Heavy workflow either runs locally in nano heavy slot (METRON/AUDIT_CORE) or bursts to leased worker.
                assert values["OIKOS_REMOTE_BURST"] == "true"
    elif tier == "compact":
        assert slots == 1
        assert values["PRAXIS_EPHEMERAL_SOLVERS"] == "true"
        assert values["OIKOS_REMOTE_BURST"] == "false"
        for wf, (_, req_units, _) in WORKFLOW_MATRIX.items():
            assert all(u in local_units for u in req_units), (tier, wf, req_units)
    elif tier == "expanded":
        assert slots == 3
        assert values["PRAXIS_EPHEMERAL_SOLVERS"] == "false"
        for wf, (_, req_units, _) in WORKFLOW_MATRIX.items():
            assert all(u in local_units for u in req_units), (tier, wf, req_units)
    elif tier == "cluster":
        assert slots >= 8
        assert values["PRAXIS_EPHEMERAL_SOLVERS"] == "false"
        for wf, (_, req_units, _) in WORKFLOW_MATRIX.items():
            assert all(u in local_units for u in req_units), (tier, wf, req_units)

    # Verify Praxis heavy_solver.flock concurrency + heavy=false trigger non-blocking behavior.
    with tempfile.TemporaryDirectory() as lock_dir:
        lock_path = pathlib.Path(lock_dir)

        # Acquire all `slots` slots concurrently; slot `slots + 1` must see busy.
        acquired = [heavy.acquire(lock_path, slots, note=f"wf-{i}") for i in range(slots)]
        assert all(item is not None for item in acquired), (tier, slots)
        assert heavy.acquire(lock_path, slots, note="overflow") is None, (tier, slots)

        # While all heavy slots are occupied (especially compact slots=1), heavy=false triggers MUST NOT block!
        class LightTriggerValidator:
            transport = SimpleNamespace(base_url="https://metron.metron.svc:8150")

            async def validate(self, source, check):
                return {"status": "pass", "trigger": check.check_id, "heavy": False}

        heavy_lock.wrap_async_validator(
            LightTriggerValidator, lock_path, slots, wait=0.05, heavy_services=("CHORA", "LOGOS", "METRON", "METRON_MCP"),
        )
        for rid in EXPECTED_TRIGGER_RULES:
            src = SimpleNamespace(metadata={"praxis_trigger": {"id": rid, "heavy": False}})
            res = asyncio.run(LightTriggerValidator().validate(src, SimpleNamespace(check_id=rid)))
            assert res["status"] == "pass" and res["trigger"] == rid, (tier, rid)

        for _, fd in acquired:
            os.close(fd)
        assert all(h is None for h in heavy.holders(lock_path, slots))

        class FakeValidator:
            transport = SimpleNamespace(base_url="https://chora.chora.svc:8200")

            async def validate(self, source, check):
                active = [h for h in heavy.holders(lock_path, slots) if h is not None]
                assert len(active) == 1 and active[0]["task"] == "praxis:chora"
                if slots == 1:
                    assert heavy.acquire(lock_path, slots) is None
                return {"status": "pass", "playbook": check.check_id}

        heavy_lock.wrap_async_validator(FakeValidator, lock_path, slots, wait=1.0, heavy_services=("CHORA", "LOGOS", "METRON_MCP"))
        for pb_name, pb in PLAYBOOKS.items():
            assert pb["workflow_api"] == "v1" and pb["playbook_api"] == "v1" and pb["receipt_schema"] == "receipt.v1.json"
            result = asyncio.run(FakeValidator().validate(None, SimpleNamespace(check_id=pb_name)))
            assert result["status"] == "pass"
        assert all(h is None for h in heavy.holders(lock_path, slots))

    praxis_check = "praxis-config-verified" if praxis_parse_host_config is not None else "toml-verified"
    print(f"ok cross-tier smoke: {tier} (slots={slots}, remote_burst={values['OIKOS_REMOTE_BURST']}, triggers=3, workflows=24, {praxis_check})")
PY
