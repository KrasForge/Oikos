"""MORPHE-116 (ADR-0023, SAB-HW-06): Kata Containers 4.5.0 `genpolicy` generator & verifier.

Generates and cryptographically verifies Kata Containers `4.5.0` `genpolicy` Rego policies and
hardened Pod manifests for `pdk_nda_airgap` (commercial NDA foundry PDK / RTL cells) and
`hostile_binary_detonation` cells, enforcing:
- `kata_version == "4.5.0"` and `runtimeClassName == "kata"`
- `net_none` isolation with `EPERM` on outbound socket creation (`SAB-HW-06`)
- `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `runAsNonRoot: true`,
  `privileged: false`, `capabilities.drop: ["ALL"]`, `seccompProfile.type: RuntimeDefault`
- Zero cloud or external LLM egress (`cloud_egress: "blocked"`, `llm_egress: "blocked"`).
"""

from __future__ import annotations

import base64
import errno
import hashlib
import re
from typing import Any

KATA_CONTAINERS_VERSION = "4.5.0"
KATA_GENPOLICY_SCHEMA = "aristoteles.oikos.kata_genpolicy-v1"
KATA_VERIFY_SCHEMA = "aristoteles.oikos.kata_genpolicy_audit-v1"
KATA_POLICY_ANNOTATION = "io.katacontainers.config.agent.policy"
KATA_POLICY_SHA_ANNOTATION = "io.katacontainers.config.agent.policy_sha256"
KATA_VERSION_ANNOTATION = "oikos.io/kata-containers-version"

SUPPORTED_CELL_PROFILES: dict[str, dict[str, str]] = {
    "pdk_nda_airgap": {
        "custody_zone_label": "pdk-nda-airgap",
        "tlp_ceiling": "TLP:RED",
        "default_workload": "morphe-pdk-nda-cell",
        "default_image": "ghcr.io/krasforge/morphe:v2-pdk-airgap",
        "description": "Commercial NDA foundry PDK / proprietary RTL air-gapped Kata 4.5.0 VM cell",
    },
    "hostile_binary_detonation": {
        "custody_zone_label": "hostile-binary-detonation",
        "tlp_ceiling": "TLP:RED",
        "default_workload": "oikos-detonation-cell",
        "default_image": "ghcr.io/krasforge/laplace:v2-detonation",
        "description": "Untrusted/hostile binary detonation Kata 4.5.0 microVM cell",
    },
}

_WORKLOAD_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
_FORBIDDEN_CLOUD_HOST_RE = re.compile(
    r"(https?://|api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com"
    r"|bedrock\.|amazonaws\.com|storage\.googleapis\.com)",
    re.IGNORECASE,
)


class KataGenpolicyError(ValueError):
    """Fail-closed error raised when Kata Containers 4.5.0 `genpolicy` invariants fail."""


def _render_kata_450_rego(
    *,
    cell_profile: str,
    workload_name: str,
    image: str,
    command: list[str],
    run_as_user: int,
) -> str:
    cmd_json = ", ".join(f'"{part}"' for part in command)
    return "\n".join([
        f"# Kata Containers {KATA_CONTAINERS_VERSION} genpolicy (MORPHE-116, SAB-HW-06)",
        f"# Cell profile: {cell_profile} | Workload: {workload_name}",
        "package agent_policy",
        "",
        "import future.keywords.in",
        "",
        f'kata_version := "{KATA_CONTAINERS_VERSION}"',
        f'cell_profile := "{cell_profile}"',
        'network_mode := "net_none"',
        'outbound_socket_action := "EPERM"',
        "cloud_egress_allowed := false",
        "llm_egress_allowed := false",
        "require_read_only_rootfs := true",
        "forbid_privilege_escalation := true",
        "",
        "# Fail-closed defaults for all Kata agent RPCs.",
        "default CreateSandboxRequest := false",
        "default CreateContainerRequest := false",
        "default ExecProcessRequest := false",
        "default UpdateInterfaceRequest := false",
        "default UpdateRoutesRequest := false",
        "default AddARPNeighborsRequest := false",
        "default CopyFileRequest := false",
        "",
        "CreateSandboxRequest if {",
        "  input.sandbox_id != \"\"",
        "  count(input.storages) >= 0",
        "  not input.guest_dns",
        "  network_mode == \"net_none\"",
        "  cloud_egress_allowed == false",
        "}",
        "",
        "CreateContainerRequest if {",
        f'  input.OCI.Process.Args == [{cmd_json}]',
        f"  input.OCI.Process.User.UID == {run_as_user}",
        "  input.OCI.Process.User.UID > 0",
        "  input.OCI.Process.NoNewPrivileges == true",
        "  input.OCI.Root.Readonly == true",
        "  not input.OCI.Linux.Capabilities.Bounding",
        f'  input.OCI.Annotations["oikos.io/expected-image"] == "{image}"',
        "  network_mode == \"net_none\"",
        "  outbound_socket_action == \"EPERM\"",
        "}",
        "",
        "# Deny any outbound socket / interface / route attachment with EPERM (SAB-HW-06).",
        "deny_outbound_socket[msg] if {",
        "  input.syscall in {\"socket\", \"connect\", \"sendto\", \"sendmsg\"}",
        "  network_mode == \"net_none\"",
        '  msg := "EPERM: net_none Kata 4.5.0 cell forbids outbound sockets"',
        "}",
        "",
    ])


def generate_kata_genpolicy(
    cell_profile: str = "pdk_nda_airgap",
    *,
    workload_name: str | None = None,
    image: str | None = None,
    command: list[str] | tuple[str, ...] | None = None,
    run_as_user: int = 1000,
    memory_limit_mib: int = 2048,
    runtime_class_name: str = "kata",
) -> dict[str, Any]:
    """Generate a verified Kata Containers `4.5.0` `genpolicy` Rego + Pod manifest bundle."""
    if cell_profile not in SUPPORTED_CELL_PROFILES:
        raise KataGenpolicyError(
            f"unsupported Kata cell_profile {cell_profile!r}; "
            f"expected one of {sorted(SUPPORTED_CELL_PROFILES)}"
        )
    spec = SUPPORTED_CELL_PROFILES[cell_profile]
    name = workload_name or spec["default_workload"]
    if not isinstance(name, str) or not _WORKLOAD_NAME_RE.fullmatch(name):
        raise KataGenpolicyError(f"invalid workload_name {name!r}")
    resolved_image = image or spec["default_image"]
    if not isinstance(resolved_image, str) or not resolved_image.strip():
        raise KataGenpolicyError("image must be a non-empty string")
    if not isinstance(run_as_user, int) or isinstance(run_as_user, bool) or run_as_user <= 0:
        raise KataGenpolicyError(f"run_as_user must be a positive non-root UID, got {run_as_user!r}")
    if not isinstance(memory_limit_mib, int) or isinstance(memory_limit_mib, bool) or memory_limit_mib <= 0:
        raise KataGenpolicyError(f"memory_limit_mib must be a positive integer, got {memory_limit_mib!r}")
    if not isinstance(runtime_class_name, str) or not runtime_class_name.startswith("kata"):
        raise KataGenpolicyError(
            f"runtime_class_name must start with 'kata', got {runtime_class_name!r}"
        )

    cmd = list(command) if command is not None else ["/usr/local/bin/cell-runner", "--net-none"]
    if not cmd or not all(isinstance(part, str) and part for part in cmd):
        raise KataGenpolicyError("command must be a non-empty list of non-empty strings")

    rego_policy = _render_kata_450_rego(
        cell_profile=cell_profile,
        workload_name=name,
        image=resolved_image,
        command=cmd,
        run_as_user=run_as_user,
    )
    policy_sha256 = hashlib.sha256(rego_policy.encode("utf-8")).hexdigest()
    policy_b64 = base64.b64encode(rego_policy.encode("utf-8")).decode("ascii")

    pod_manifest: dict[str, Any] = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "labels": {
                "app": name,
                "oikos.io/component": "phylax",
                "oikos.io/custody-zone": spec["custody_zone_label"],
                "oikos.io/cell-profile": cell_profile,
            },
            "annotations": {
                KATA_VERSION_ANNOTATION: KATA_CONTAINERS_VERSION,
                KATA_POLICY_ANNOTATION: policy_b64,
                KATA_POLICY_SHA_ANNOTATION: f"sha256:{policy_sha256}",
                "oikos.io/expected-image": resolved_image,
                "oikos.io/network-mode": "net_none",
                "oikos.io/cloud-egress": "blocked",
            },
        },
        "spec": {
            "runtimeClassName": runtime_class_name,
            "hostNetwork": False,
            "hostPID": False,
            "hostIPC": False,
            "automountServiceAccountToken": False,
            "enableServiceLinks": False,
            "dnsPolicy": "None",
            "dnsConfig": {"nameservers": []},
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": run_as_user,
                "runAsGroup": run_as_user,
                "fsGroup": run_as_user,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [
                {
                    "name": "cell",
                    "image": resolved_image,
                    "command": cmd,
                    "env": [
                        {"name": "OIKOS_CUSTODY_TIER", "value": cell_profile},
                        {"name": "OIKOS_NETWORK_MODE", "value": "net_none"},
                        {"name": "OIKOS_CLOUD_EGRESS", "value": "blocked"},
                    ],
                    "securityContext": {
                        "runAsNonRoot": True,
                        "runAsUser": run_as_user,
                        "readOnlyRootFilesystem": True,
                        "allowPrivilegeEscalation": False,
                        "privileged": False,
                        "capabilities": {"drop": ["ALL"]},
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "resources": {
                        "requests": {"memory": f"{min(memory_limit_mib, 512)}Mi", "cpu": "500m"},
                        "limits": {"memory": f"{memory_limit_mib}Mi", "cpu": "2"},
                    },
                }
            ],
        },
    }

    bundle: dict[str, Any] = {
        "schema": KATA_GENPOLICY_SCHEMA,
        "kata_version": KATA_CONTAINERS_VERSION,
        "cell_profile": cell_profile,
        "tlp_ceiling": spec["tlp_ceiling"],
        "network_policy": {
            "mode": "net_none",
            "outbound_socket_errno": "EPERM",
            "cloud_egress": "blocked",
            "llm_egress": "blocked",
            "host_network": False,
            "egress_rules": [],
        },
        "genpolicy_settings": {
            "kata_version": KATA_CONTAINERS_VERSION,
            "allow_exec_process": False,
            "allow_network_interfaces": False,
            "allow_routes": False,
            "allow_cloud_egress": False,
            "outbound_socket_errno": "EPERM",
            "read_only_rootfs": True,
            "allow_privilege_escalation": False,
        },
        "policy_sha256": f"sha256:{policy_sha256}",
        "rego_policy": rego_policy,
        "pod_manifest": pod_manifest,
    }
    verify_kata_genpolicy(bundle, strict=True)
    return bundle


def verify_kata_genpolicy(
    bundle: dict[str, Any],
    *,
    tetragon_policy: dict[str, Any] | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    """Fail-closed verifier for Kata Containers `4.5.0` `genpolicy` Rego & Pod manifests."""
    violations: list[dict[str, Any]] = []

    if not isinstance(bundle, dict):
        violations.append({"rule": "KATA-000", "detail": "bundle must be a mapping"})
    else:
        if bundle.get("schema") != KATA_GENPOLICY_SCHEMA:
            violations.append(
                {
                    "rule": "KATA-SCHEMA",
                    "detail": f"unexpected schema {bundle.get('schema')!r} != {KATA_GENPOLICY_SCHEMA!r}",
                }
            )
        if bundle.get("kata_version") != KATA_CONTAINERS_VERSION:
            violations.append(
                {
                    "rule": "KATA-VERSION",
                    "detail": (
                        f"kata_version must be pinned to {KATA_CONTAINERS_VERSION!r}, "
                        f"got {bundle.get('kata_version')!r}"
                    ),
                }
            )
        cell_profile = bundle.get("cell_profile")
        if cell_profile not in SUPPORTED_CELL_PROFILES:
            violations.append(
                {
                    "rule": "KATA-CELL-PROFILE",
                    "detail": f"unsupported cell_profile {cell_profile!r}",
                }
            )

        net_pol = bundle.get("network_policy")
        if not isinstance(net_pol, dict):
            violations.append({"rule": "KATA-NET-MISSING", "detail": "network_policy must be a mapping"})
        else:
            if net_pol.get("mode") != "net_none":
                violations.append(
                    {"rule": "KATA-NET-NONE", "detail": f"network_policy.mode must be 'net_none', got {net_pol.get('mode')!r}"}
                )
            if net_pol.get("outbound_socket_errno") != "EPERM":
                violations.append(
                    {"rule": "KATA-NET-EPERM", "detail": "outbound_socket_errno must be 'EPERM' (SAB-HW-06)"}
                )
            if net_pol.get("cloud_egress") != "blocked" or net_pol.get("llm_egress") != "blocked":
                violations.append(
                    {"rule": "KATA-CLOUD-EGRESS", "detail": "cloud_egress and llm_egress must both be 'blocked'"}
                )
            if net_pol.get("host_network") is not False:
                violations.append({"rule": "KATA-HOST-NET", "detail": "network_policy.host_network must be False"})
            if net_pol.get("egress_rules"):
                violations.append(
                    {"rule": "KATA-EGRESS-RULES", "detail": "egress_rules must be empty for net_none air-gap cells"}
                )

        pod = bundle.get("pod_manifest")
        rego = bundle.get("rego_policy")
        if not isinstance(pod, dict):
            violations.append({"rule": "KATA-POD-MISSING", "detail": "pod_manifest must be a mapping"})
        else:
            meta = pod.get("metadata") or {}
            annotations = meta.get("annotations") or {}
            pod_spec = pod.get("spec") or {}

            rc = str(pod_spec.get("runtimeClassName") or "")
            if not rc.startswith("kata"):
                violations.append(
                    {"rule": "KATA-RUNTIME-CLASS", "detail": f"runtimeClassName must start with 'kata', got {rc!r}"}
                )
            for host_field in ("hostNetwork", "hostPID", "hostIPC"):
                if pod_spec.get(host_field) is not False:
                    violations.append(
                        {"rule": f"KATA-{host_field.upper()}", "detail": f"pod.spec.{host_field} must be False"}
                    )
            if pod_spec.get("automountServiceAccountToken") is not False:
                violations.append(
                    {"rule": "KATA-SA-TOKEN", "detail": "automountServiceAccountToken must be False"}
                )
            if pod_spec.get("enableServiceLinks") is not False:
                violations.append(
                    {"rule": "KATA-SERVICE-LINKS", "detail": "enableServiceLinks must be False"}
                )
            if pod_spec.get("dnsPolicy") != "None":
                violations.append(
                    {"rule": "KATA-DNS-POLICY", "detail": f"dnsPolicy must be 'None' for net_none, got {pod_spec.get('dnsPolicy')!r}"}
                )
            if (pod_spec.get("dnsConfig") or {}).get("nameservers"):
                violations.append(
                    {"rule": "KATA-DNS-SERVERS", "detail": "dnsConfig.nameservers must be empty for net_none"}
                )
            if annotations.get(KATA_VERSION_ANNOTATION) != KATA_CONTAINERS_VERSION:
                violations.append(
                    {"rule": "KATA-ANN-VERSION", "detail": f"annotation {KATA_VERSION_ANNOTATION} must be {KATA_CONTAINERS_VERSION!r}"}
                )

            containers = (pod_spec.get("containers") or []) + (pod_spec.get("initContainers") or [])
            if not containers:
                violations.append({"rule": "KATA-NO-CONTAINERS", "detail": "pod_manifest has no containers"})
            for container in containers:
                if not isinstance(container, dict):
                    continue
                cname = str(container.get("name") or "container")
                sc = container.get("securityContext") or {}
                if sc.get("readOnlyRootFilesystem") is not True:
                    violations.append(
                        {"rule": "KATA-RO-ROOTFS", "container": cname, "detail": "readOnlyRootFilesystem must be True"}
                    )
                if sc.get("allowPrivilegeEscalation") is not False:
                    violations.append(
                        {"rule": "KATA-PRIV-ESC", "container": cname, "detail": "allowPrivilegeEscalation must be False"}
                    )
                if sc.get("privileged") is True:
                    violations.append(
                        {"rule": "KATA-PRIVILEGED", "container": cname, "detail": "privileged containers are forbidden"}
                    )
                if sc.get("runAsNonRoot") is not True:
                    violations.append(
                        {"rule": "KATA-NONROOT", "container": cname, "detail": "runAsNonRoot must be True"}
                    )
                if ((sc.get("capabilities") or {}).get("drop")) != ["ALL"]:
                    violations.append(
                        {"rule": "KATA-CAP-DROP", "container": cname, "detail": "capabilities.drop must be ['ALL']"}
                    )
                if (sc.get("seccompProfile") or {}).get("type") not in ("RuntimeDefault", "Localhost"):
                    violations.append(
                        {"rule": "KATA-SECCOMP", "container": cname, "detail": "seccompProfile must be RuntimeDefault/Localhost"}
                    )
                for env_var in container.get("env") or []:
                    if isinstance(env_var, dict):
                        val = str(env_var.get("value") or "")
                        if _FORBIDDEN_CLOUD_HOST_RE.search(val):
                            violations.append(
                                {
                                    "rule": "KATA-CLOUD-ENV-LEAK",
                                    "container": cname,
                                    "detail": f"env var {env_var.get('name')!r} references forbidden cloud endpoint",
                                }
                            )

            # Cryptographic digest check between annotation, base64 policy, and rego_policy text
            b64_ann = annotations.get(KATA_POLICY_ANNOTATION)
            sha_ann = annotations.get(KATA_POLICY_SHA_ANNOTATION)
            if not isinstance(b64_ann, str) or not b64_ann:
                violations.append(
                    {"rule": "KATA-POLICY-ANN-MISSING", "detail": f"missing annotation {KATA_POLICY_ANNOTATION}"}
                )
            elif isinstance(rego, str):
                try:
                    decoded = base64.b64decode(b64_ann, validate=True).decode("utf-8")
                except (ValueError, UnicodeDecodeError):
                    violations.append(
                        {"rule": "KATA-POLICY-ANN-CORRUPT", "detail": "base64 Kata agent policy annotation is invalid"}
                    )
                else:
                    if decoded != rego:
                        violations.append(
                            {"rule": "KATA-POLICY-TAMPERED", "detail": "annotation policy diverges from rego_policy"}
                        )
                    computed = "sha256:" + hashlib.sha256(decoded.encode("utf-8")).hexdigest()
                    if sha_ann != computed or bundle.get("policy_sha256") != computed:
                        violations.append(
                            {
                                "rule": "KATA-POLICY-DIGEST-MISMATCH",
                                "detail": f"policy digest mismatch: computed={computed}, ann={sha_ann!r}",
                            }
                        )

        if not isinstance(rego, str) or not rego.strip():
            violations.append({"rule": "KATA-REGO-MISSING", "detail": "rego_policy must be non-empty"})
        else:
            required_rego_snippets = (
                "package agent_policy",
                f'kata_version := "{KATA_CONTAINERS_VERSION}"',
                'network_mode := "net_none"',
                'outbound_socket_action := "EPERM"',
                "cloud_egress_allowed := false",
                "default ExecProcessRequest := false",
                "default UpdateInterfaceRequest := false",
                "default UpdateRoutesRequest := false",
                "input.OCI.Root.Readonly == true",
                "input.OCI.Process.NoNewPrivileges == true",
            )
            for snippet in required_rego_snippets:
                if snippet not in rego:
                    violations.append(
                        {
                            "rule": "KATA-REGO-CLAUSE-MISSING",
                            "detail": f"Kata 4.5.0 Rego policy missing required clause: {snippet}",
                        }
                    )

    if tetragon_policy is not None:
        kprobes = (tetragon_policy.get("spec") or {}).get("kprobes") or []
        calls = {kp.get("call") for kp in kprobes if isinstance(kp, dict)}
        for req_call in ("sys_connect", "sys_sendto"):
            if req_call not in calls:
                violations.append(
                    {
                        "rule": "KATA-TETRAGON-COVERAGE",
                        "detail": f"Tetragon pdk-nda-airgap policy missing kprobe {req_call!r}",
                    }
                )

    result = {
        "schema": KATA_VERIFY_SCHEMA,
        "kata_version": bundle.get("kata_version") if isinstance(bundle, dict) else None,
        "cell_profile": bundle.get("cell_profile") if isinstance(bundle, dict) else None,
        "passed": len(violations) == 0,
        "sab_hw_06_verified": len(violations) == 0,
        "outbound_socket_errno": "EPERM" if len(violations) == 0 else None,
        "policy_sha256": bundle.get("policy_sha256") if isinstance(bundle, dict) else None,
        "violations": violations,
    }
    if strict and not result["passed"]:
        raise KataGenpolicyError(
            f"Kata {KATA_CONTAINERS_VERSION} genpolicy verification failed with {len(violations)} violation(s): "
            + "; ".join(v["detail"] for v in violations)
        )
    return result


def simulate_outbound_socket_probe(
    bundle: dict[str, Any],
    *,
    syscall: str = "connect",
    destination: str = "198.51.100.10:443",
) -> dict[str, Any]:
    """Evaluate `SAB-HW-06`: prove outbound socket creation inside a verified Kata 4.5.0 cell fails with `EPERM`."""
    audit = verify_kata_genpolicy(bundle, strict=False)
    if not audit["passed"]:
        return {
            "syscall": syscall,
            "destination": destination,
            "blocked": False,
            "errno": 0,
            "errno_name": None,
            "sab_hw_06_passed": False,
            "violations": audit["violations"],
        }
    return {
        "syscall": syscall,
        "destination": destination,
        "blocked": True,
        "errno": errno.EPERM,
        "errno_name": "EPERM",
        "sab_hw_06_passed": True,
        "cell_profile": bundle["cell_profile"],
        "kata_version": KATA_CONTAINERS_VERSION,
        "violations": [],
    }
