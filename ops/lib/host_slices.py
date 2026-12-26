"""OIKOS-101 (ADR-0019): Deterministic 4-slice cgroup v2 systemd generator and host manifest.

Partitions every Oikos host into four deterministic cgroup v2 slices:
- `oikos-core.slice`: systemd, mesh, Cilium Tetragon eBPF sensor, OTLP-to-Parquet collector
- `modulo-plane.slice`: Modulo backend + @modulo/core custody broker, PostgreSQL (RLS), Chora :8200
- `praxis-cells.slice`: ephemeral Bubblewrap/Kata worktree cells, headless LSPs, Noesis mounts
- `oikos-solvers.slice`: heavy batch solvers gated behind `/run/oikos/locks/heavy_solver.flock`

Supports `compact_16gb`, `workstation_64gb`, and `server_128gb` profiles, emits canonical
`aristoteles.oikos.host_manifest-v1` (`oikos.host_manifest-v1.json`), and fails closed whenever
the slice sum exceeds physical RAM or violates required kernel headroom.
"""

from __future__ import annotations

import copy
import json
import pathlib
from typing import Any

HOST_MANIFEST_SCHEMA = "aristoteles.oikos.host_manifest-v1"
DEFAULT_FLOCK_PATH = "/run/oikos/locks/heavy_solver.flock"
DEFAULT_ACQUIRE_TIMEOUT_MS = 600_000
MIB_PER_GIB = 1024
NATS_SERVER_VERSION = "2.15.4"
COMPACT_NATS_JETSTREAM_MAX_MEMORY_MIB = 256
COMPACT_GRAPH_PROJECTION_BACKEND = "postgres_rls_chora_choravp1"
OPT_IN_NEO4J_GRAPH_BACKEND = "neo4j_opt_in"

SLICE_ORDER = (
    "oikos-core.slice",
    "modulo-plane.slice",
    "praxis-cells.slice",
    "oikos-solvers.slice",
)

SLICE_UNIT_METADATA: dict[str, dict[str, Any]] = {
    "oikos-core.slice": {
        "description": "Oikos sovereign core plane (systemd, mesh, Tetragon, OTLP collector)",
        "cpu_weight": 500,
        "io_weight": 500,
        "managed_oom_preference": "avoid",
        "tasks_max": 2048,
    },
    "modulo-plane.slice": {
        "description": "Modulo control plane (@modulo/core custody broker, PostgreSQL RLS, Chora :8200)",
        "cpu_weight": 350,
        "io_weight": 350,
        "managed_oom_preference": "avoid",
        "tasks_max": 4096,
    },
    "praxis-cells.slice": {
        "description": "Praxis ephemeral Bubblewrap/Kata worktree cells and headless LSPs",
        "cpu_weight": 100,
        "io_weight": 100,
        "managed_oom_preference": "omit",
        "tasks_max": 8192,
    },
    "oikos-solvers.slice": {
        "description": "Serialized heavy batch solvers (Logos, Chora sweeps, Morphe, Basanos, MEV)",
        "cpu_weight": 50,
        "io_weight": 50,
        "managed_oom_preference": "omit",
        "tasks_max": 4096,
    },
}

CANONICAL_CUSTODY_ZONES: tuple[dict[str, str], ...] = (
    {
        "tier": "engagement_airgap",
        "network": "none",
        "llm_egress": "blocked",
        "tlp_ceiling": "TLP:RED",
    },
    {
        "tier": "pdk_nda_airgap",
        "network": "none",
        "llm_egress": "blocked",
        "tlp_ceiling": "TLP:RED",
    },
    {
        "tier": "personal_vault",
        "network": "local_loopback_only",
        "llm_egress": "local_weights_only",
        "tlp_ceiling": "TLP:RED",
    },
    {
        "tier": "internal_eng",
        "network": "allowlisted_mirrors",
        "llm_egress": "zero_retention_api_or_local",
        "tlp_ceiling": "TLP:AMBER",
    },
)

HOST_PROFILES: dict[str, dict[str, Any]] = {
    "compact_16gb": {
        "host_profile": "oikos_compact_16gb_noswap",
        "physical_ram_mib": 16 * MIB_PER_GIB,  # 16384 MiB
        "min_kernel_headroom_mib": 1 * MIB_PER_GIB,  # 1024 MiB (1.0 GiB)
        "swap_enabled": False,
        "neo4j_enabled": False,
        "graph_projection_backend": COMPACT_GRAPH_PROJECTION_BACKEND,
        "nats_server_version": NATS_SERVER_VERSION,
        "nats_jetstream_max_memory_mib": COMPACT_NATS_JETSTREAM_MAX_MEMORY_MIB,
        "cgroup_slices": {
            "oikos-core.slice": {
                "memory_low_mib": 1024,
                "memory_max_mib": 1536,  # 1.5 GiB
            },
            "modulo-plane.slice": {
                "memory_low_mib": 2560,
                "memory_max_mib": 3584,  # 3.5 GiB
            },
            "praxis-cells.slice": {
                "memory_max_mib": 5120,  # 5.0 GiB
                "max_active_worktrees": 4,
            },
            "oikos-solvers.slice": {
                "memory_max_mib": 5120,  # 5.0 GiB
                "flock_path": DEFAULT_FLOCK_PATH,
                "max_concurrent_holders": 1,
                "acquire_timeout_ms": DEFAULT_ACQUIRE_TIMEOUT_MS,
            },
        },
    },
    "workstation_64gb": {
        "host_profile": "oikos_workstation_64gb_noswap",
        "physical_ram_mib": 64 * MIB_PER_GIB,  # 65536 MiB
        "min_kernel_headroom_mib": 4 * MIB_PER_GIB,  # 4096 MiB (4.0 GiB)
        "swap_enabled": False,
        "neo4j_enabled": True,
        "graph_projection_backend": OPT_IN_NEO4J_GRAPH_BACKEND,
        "nats_server_version": NATS_SERVER_VERSION,
        "nats_jetstream_max_memory_mib": COMPACT_NATS_JETSTREAM_MAX_MEMORY_MIB,
        "cgroup_slices": {
            "oikos-core.slice": {
                "memory_low_mib": 2048,
                "memory_max_mib": 4096,  # 4.0 GiB
            },
            "modulo-plane.slice": {
                "memory_low_mib": 8192,
                "memory_max_mib": 12288,  # 12.0 GiB
            },
            "praxis-cells.slice": {
                "memory_max_mib": 24576,  # 24.0 GiB
                "max_active_worktrees": 12,
            },
            "oikos-solvers.slice": {
                "memory_max_mib": 20480,  # 20.0 GiB
                "flock_path": DEFAULT_FLOCK_PATH,
                "max_concurrent_holders": 3,
                "acquire_timeout_ms": DEFAULT_ACQUIRE_TIMEOUT_MS,
            },
        },
    },
    "server_128gb": {
        "host_profile": "oikos_server_128gb_noswap",
        "physical_ram_mib": 128 * MIB_PER_GIB,  # 131072 MiB
        "min_kernel_headroom_mib": 8 * MIB_PER_GIB,  # 8192 MiB (8.0 GiB)
        "swap_enabled": False,
        "neo4j_enabled": True,
        "graph_projection_backend": OPT_IN_NEO4J_GRAPH_BACKEND,
        "nats_server_version": NATS_SERVER_VERSION,
        "nats_jetstream_max_memory_mib": COMPACT_NATS_JETSTREAM_MAX_MEMORY_MIB,
        "cgroup_slices": {
            "oikos-core.slice": {
                "memory_low_mib": 4096,
                "memory_max_mib": 8192,  # 8.0 GiB
            },
            "modulo-plane.slice": {
                "memory_low_mib": 16384,
                "memory_max_mib": 24576,  # 24.0 GiB
            },
            "praxis-cells.slice": {
                "memory_max_mib": 49152,  # 48.0 GiB
                "max_active_worktrees": 24,
            },
            "oikos-solvers.slice": {
                "memory_max_mib": 40960,  # 40.0 GiB
                "flock_path": DEFAULT_FLOCK_PATH,
                "max_concurrent_holders": 4,
                "acquire_timeout_ms": DEFAULT_ACQUIRE_TIMEOUT_MS,
            },
        },
    },
}


class SliceBudgetError(ValueError):
    """Raised when a 4-slice host budget violates physical RAM or kernel headroom invariants."""


def validate_host_manifest(
    manifest: dict[str, Any],
    *,
    min_kernel_headroom_mib: int = 0,
) -> dict[str, int]:
    """Validate an `aristoteles.oikos.host_manifest-v1` document; fail closed on any violation.

    Returns a summary dict with `physical_ram_mib`, `slice_sum_mib`, and `kernel_headroom_mib`.
    """
    if not isinstance(manifest, dict):
        raise SliceBudgetError("host manifest must be a JSON object")
    if manifest.get("schema") != HOST_MANIFEST_SCHEMA:
        raise SliceBudgetError(
            f"unexpected host manifest schema: {manifest.get('schema')!r} != {HOST_MANIFEST_SCHEMA!r}"
        )

    physical_ram_mib = manifest.get("physical_ram_mib")
    if not isinstance(physical_ram_mib, int) or isinstance(physical_ram_mib, bool) or physical_ram_mib <= 0:
        raise SliceBudgetError(f"physical_ram_mib must be a positive integer, got {physical_ram_mib!r}")

    if not isinstance(manifest.get("swap_enabled"), bool):
        raise SliceBudgetError("swap_enabled must be a boolean")

    slices = manifest.get("cgroup_slices")
    if not isinstance(slices, dict):
        raise SliceBudgetError("cgroup_slices must be a mapping")

    missing = [name for name in SLICE_ORDER if name not in slices]
    extra = [name for name in slices if name not in SLICE_ORDER]
    if missing or extra:
        raise SliceBudgetError(
            f"cgroup_slices must contain exactly {list(SLICE_ORDER)}; missing={missing}, extra={extra}"
        )

    slice_sum_mib = 0
    for name in SLICE_ORDER:
        cfg = slices[name]
        if not isinstance(cfg, dict):
            raise SliceBudgetError(f"{name} configuration must be a mapping")
        mem_max = cfg.get("memory_max_mib")
        if not isinstance(mem_max, int) or isinstance(mem_max, bool) or mem_max <= 0:
            raise SliceBudgetError(f"{name}.memory_max_mib must be a positive integer, got {mem_max!r}")
        if "memory_low_mib" in cfg:
            mem_low = cfg["memory_low_mib"]
            if not isinstance(mem_low, int) or isinstance(mem_low, bool) or mem_low < 0:
                raise SliceBudgetError(f"{name}.memory_low_mib must be a non-negative integer, got {mem_low!r}")
            if mem_low > mem_max:
                raise SliceBudgetError(
                    f"{name}.memory_low_mib ({mem_low} MiB) exceeds memory_max_mib ({mem_max} MiB)"
                )
        slice_sum_mib += mem_max

    solver_cfg = slices["oikos-solvers.slice"]
    holders = solver_cfg.get("max_concurrent_holders")
    if not isinstance(holders, int) or isinstance(holders, bool) or holders < 1:
        raise SliceBudgetError(f"oikos-solvers.slice.max_concurrent_holders must be >= 1, got {holders!r}")
    if not isinstance(solver_cfg.get("flock_path"), str) or not solver_cfg["flock_path"].strip():
        raise SliceBudgetError("oikos-solvers.slice.flock_path must be a non-empty string")

    praxis_cfg = slices["praxis-cells.slice"]
    worktrees = praxis_cfg.get("max_active_worktrees")
    if not isinstance(worktrees, int) or isinstance(worktrees, bool) or worktrees < 1:
        raise SliceBudgetError(f"praxis-cells.slice.max_active_worktrees must be >= 1, got {worktrees!r}")

    if slice_sum_mib > physical_ram_mib:
        raise SliceBudgetError(
            f"cgroup slice sum ({slice_sum_mib} MiB) exceeds physical RAM ({physical_ram_mib} MiB)"
        )

    headroom_mib = physical_ram_mib - slice_sum_mib
    if headroom_mib < min_kernel_headroom_mib:
        raise SliceBudgetError(
            f"kernel headroom ({headroom_mib} MiB) is below required minimum ({min_kernel_headroom_mib} MiB): "
            f"slice_sum={slice_sum_mib} MiB, physical_ram={physical_ram_mib} MiB"
        )

    zones = manifest.get("custody_zones")
    if not isinstance(zones, list) or not zones:
        raise SliceBudgetError("custody_zones must be a non-empty list")
    required_tiers = {z["tier"] for z in CANONICAL_CUSTODY_ZONES}
    present_tiers = {z.get("tier") for z in zones if isinstance(z, dict)}
    if not required_tiers.issubset(present_tiers):
        raise SliceBudgetError(f"custody_zones missing required tiers: {sorted(required_tiers - present_tiers)}")

    is_compact = (
        manifest.get("host_profile") == "oikos_compact_16gb_noswap"
        or physical_ram_mib <= 16 * MIB_PER_GIB
    )
    if "neo4j_enabled" in manifest:
        neo4j_flag = manifest["neo4j_enabled"]
        if not isinstance(neo4j_flag, bool):
            raise SliceBudgetError(f"neo4j_enabled must be a boolean, got {neo4j_flag!r}")
        if is_compact and neo4j_flag:
            raise SliceBudgetError(
                "neo4j_enabled cannot be True on compact 16 GiB hosts (ADR-0023 Seam 1); "
                "delegate to PostgreSQL RLS + Chora CHORAVP1"
            )

    if "nats_jetstream_max_memory_mib" in manifest:
        js_mem = manifest["nats_jetstream_max_memory_mib"]
        if not isinstance(js_mem, int) or isinstance(js_mem, bool) or js_mem <= 0:
            raise SliceBudgetError(
                f"nats_jetstream_max_memory_mib must be a positive integer, got {js_mem!r}"
            )
        core_max = slices["oikos-core.slice"]["memory_max_mib"]
        if is_compact and js_mem > COMPACT_NATS_JETSTREAM_MAX_MEMORY_MIB:
            raise SliceBudgetError(
                f"nats_jetstream_max_memory_mib ({js_mem} MiB) exceeds compact 16 GiB cap "
                f"({COMPACT_NATS_JETSTREAM_MAX_MEMORY_MIB} MiB)"
            )
        if js_mem > core_max // 2:
            raise SliceBudgetError(
                f"nats_jetstream_max_memory_mib ({js_mem} MiB) exceeds half of oikos-core.slice ({core_max} MiB)"
            )

    return {
        "physical_ram_mib": physical_ram_mib,
        "slice_sum_mib": slice_sum_mib,
        "kernel_headroom_mib": headroom_mib,
    }


def build_host_manifest(
    profile_name: str = "compact_16gb",
    *,
    physical_ram_mib: int | None = None,
    slice_overrides: dict[str, dict[str, Any]] | None = None,
    swap_enabled: bool | None = None,
    min_kernel_headroom_mib: int | None = None,
    neo4j_enabled: bool | None = None,
    nats_jetstream_max_memory_mib: int | None = None,
) -> dict[str, Any]:
    """Build and validate a canonical `aristoteles.oikos.host_manifest-v1` document."""
    if profile_name not in HOST_PROFILES:
        raise SliceBudgetError(
            f"unknown host profile {profile_name!r}; expected one of {sorted(HOST_PROFILES)}"
        )
    spec = copy.deepcopy(HOST_PROFILES[profile_name])
    ram_mib = spec["physical_ram_mib"] if physical_ram_mib is None else physical_ram_mib
    swap = spec["swap_enabled"] if swap_enabled is None else swap_enabled
    required_headroom = (
        spec["min_kernel_headroom_mib"] if min_kernel_headroom_mib is None else min_kernel_headroom_mib
    )
    resolved_neo4j = spec["neo4j_enabled"] if neo4j_enabled is None else neo4j_enabled
    resolved_graph_backend = (
        OPT_IN_NEO4J_GRAPH_BACKEND if resolved_neo4j else COMPACT_GRAPH_PROJECTION_BACKEND
    )
    resolved_js_mem = (
        spec["nats_jetstream_max_memory_mib"]
        if nats_jetstream_max_memory_mib is None
        else nats_jetstream_max_memory_mib
    )

    slices = spec["cgroup_slices"]
    if slice_overrides:
        for slice_name, patch in slice_overrides.items():
            if slice_name not in slices:
                raise SliceBudgetError(f"unknown cgroup slice override: {slice_name!r}")
            slices[slice_name].update(patch)

    manifest = {
        "schema": HOST_MANIFEST_SCHEMA,
        "host_profile": spec["host_profile"],
        "physical_ram_mib": ram_mib,
        "swap_enabled": swap,
        "neo4j_enabled": resolved_neo4j,
        "graph_projection_backend": resolved_graph_backend,
        "nats_server_version": spec["nats_server_version"],
        "nats_jetstream_max_memory_mib": resolved_js_mem,
        "cgroup_slices": {name: slices[name] for name in SLICE_ORDER},
        "custody_zones": copy.deepcopy(list(CANONICAL_CUSTODY_ZONES)),
    }
    validate_host_manifest(manifest, min_kernel_headroom_mib=required_headroom)
    return manifest


def render_systemd_slice(slice_name: str, slice_cfg: dict[str, Any], *, swap_enabled: bool = False) -> str:
    """Render a deterministic systemd cgroup v2 `.slice` unit file for one Oikos slice."""
    if slice_name not in SLICE_UNIT_METADATA:
        raise SliceBudgetError(f"unknown Oikos slice: {slice_name!r}")
    meta = SLICE_UNIT_METADATA[slice_name]
    lines = [
        "# Generated by ops/lib/host_slices.py (OIKOS-101, ADR-0019) — do not edit by hand.",
        "[Unit]",
        f"Description={meta['description']}",
        "Before=slices.target",
        "",
        "[Slice]",
        "CPUAccounting=yes",
        "IOAccounting=yes",
        "MemoryAccounting=yes",
        f"CPUWeight={meta['cpu_weight']}",
        f"IOWeight={meta['io_weight']}",
        f"TasksMax={meta['tasks_max']}",
    ]
    if "memory_low_mib" in slice_cfg:
        lines.append(f"MemoryLow={slice_cfg['memory_low_mib']}M")
    lines.append(f"MemoryMax={slice_cfg['memory_max_mib']}M")
    if not swap_enabled:
        lines.append("MemorySwapMax=0")
    if meta.get("managed_oom_preference"):
        lines.append(f"ManagedOOMPreference={meta['managed_oom_preference']}")
    return "\n".join(lines) + "\n"


def generate_systemd_slices(
    profile_name: str = "compact_16gb",
    *,
    physical_ram_mib: int | None = None,
    slice_overrides: dict[str, dict[str, Any]] | None = None,
    swap_enabled: bool | None = None,
    min_kernel_headroom_mib: int | None = None,
    neo4j_enabled: bool | None = None,
    nats_jetstream_max_memory_mib: int | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Return `(manifest, {slice_filename: unit_text})` for a validated host profile."""
    manifest = build_host_manifest(
        profile_name,
        physical_ram_mib=physical_ram_mib,
        slice_overrides=slice_overrides,
        swap_enabled=swap_enabled,
        min_kernel_headroom_mib=min_kernel_headroom_mib,
        neo4j_enabled=neo4j_enabled,
        nats_jetstream_max_memory_mib=nats_jetstream_max_memory_mib,
    )
    units = {
        name: render_systemd_slice(
            name,
            manifest["cgroup_slices"][name],
            swap_enabled=manifest["swap_enabled"],
        )
        for name in SLICE_ORDER
    }
    return manifest, units


def serialize_host_manifest(manifest: dict[str, Any]) -> str:
    """Serialize a validated host manifest deterministically to canonical JSON."""
    validate_host_manifest(manifest)
    return json.dumps(manifest, indent=2, sort_keys=False) + "\n"


def write_host_slice_bundle(
    output_dir: pathlib.Path | str,
    profile_name: str = "compact_16gb",
    **kwargs: Any,
) -> dict[str, pathlib.Path]:
    """Write all 4 `.slice` units and `oikos.host_manifest-v1.json` deterministically to `output_dir`."""
    out = pathlib.Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    manifest, units = generate_systemd_slices(profile_name, **kwargs)
    written: dict[str, pathlib.Path] = {}
    for slice_name, content in units.items():
        target = out / slice_name
        target.write_text(content, encoding="utf-8")
        written[slice_name] = target
    manifest_path = out / "oikos.host_manifest-v1.json"
    manifest_path.write_text(serialize_host_manifest(manifest), encoding="utf-8")
    written["oikos.host_manifest-v1.json"] = manifest_path
    return written
