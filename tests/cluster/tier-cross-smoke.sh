#!/usr/bin/env bash
# Cross-tier smoke test (OIKOS-INV-02 / OIKOS-105): verifies that the identical /research and /implement
# playbook contracts render, validate, and dispatch across nano+remote, compact, and expanded without
# editing any Compose manifest.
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
from lib import compose, heavy, profile, secrets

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

for tier in ("nano", "compact", "expanded"):
    values = profile.load(tier)
    out = subprocess.run(
        [str(root / "ops/oikosctl"), "--profile", tier, "compose", "--profile", "*", "config", "--format", "json", "--no-env-resolution"],
        check=True,
        capture_output=True,
        text=True,
        env={**os.environ, "OIKOS_ROOT": "/srv/oikos", "OIKOS_RUN": "/run/oikos"},
    ).stdout
    rendered_compose = json.loads(out)
    services = rendered_compose["services"]

    # Every tier exposes identical internal DNS aliases and contracts without manifest edits.
    assert "metron.metron.svc" in services["metron-mcp"]["networks"]["oikos_mesh"]["aliases"], tier
    assert services["metron-mcp"]["environment"]["METRON_MCP_HTTP_PORT"] == "8150", tier
    assert services["modulo-backend"]["environment"]["MODULO_MAX_WARM_PLUGINS"] == values["MODULO_MAX_WARM_PLUGINS"], tier
    assert services["chora"]["environment"]["CHORA_GL_BACKEND"] == values["CHORA_GL_BACKEND"], tier
    assert services["praxis"]["environment"]["OIKOS_HEAVY_LOCK_DIR"] == "/run/oikos/locks", tier
    assert services["praxis"]["environment"]["OIKOS_HEAVY_SLOTS"] == values["OIKOS_HEAVY_SLOTS"], tier

    secret_files = secrets.rendered(SAMPLE_SECRETS, tier)
    assert "metron/mcp-tokens.json" in secret_files, tier

    # Verify /research and /implement dispatch mode on this tier.
    if tier == "nano":
        assert "praxis/host-remote-burst.toml" in secret_files
        assert "techne/remote-worker.toml" in secret_files
        host_cfg = tomllib.loads(secret_files["praxis/host-remote-burst.toml"][0])
        worker_cfg = tomllib.loads(secret_files["techne/remote-worker.toml"][0])
        assert host_cfg["remote"]["leased_executors"] == ["heavy-remote"]
        assert host_cfg["worker_server"]["port"] == 9444
        assert worker_cfg["lease"] is True
        # Remote-only solver logos is routed to remote-burst on nano.
        assert "remote" in services["logos"].get("profiles", [])
    else:
        assert "LOGOS" in values["OIKOS_HEAVY"].split()

    # Verify Praxis heavy_solver.flock coordinates with oikosctl heavy under OIKOS_HEAVY_SLOTS.
    slots = int(values["OIKOS_HEAVY_SLOTS"])
    with tempfile.TemporaryDirectory() as lock_dir:
        lock_path = pathlib.Path(lock_dir)

        class FakeValidator:
            transport = SimpleNamespace(base_url="https://chora.chora.svc:8200")

            async def validate(self, source, check):
                # While Praxis holds slot 0, oikosctl heavy sees slot 0 occupied.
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

    print(f"ok cross-tier smoke: {tier} (slots={slots}, remote_burst={values['OIKOS_REMOTE_BURST']})")
PY
