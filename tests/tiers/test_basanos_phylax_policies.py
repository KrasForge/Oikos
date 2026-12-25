"""ADR-0015 (BASANOS-252, BASANOS-256) tests: Phylax Tetragon worker policies, dry-run matcher & rootless audit-core wiring."""
import copy
import json
import pathlib
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
TETRAGON_DIR = ROOT / "policies/tetragon"
EXEC_POLICY_PATH = TETRAGON_DIR / "techne-worker-exec.yaml"
SYSCALL_POLICY_PATH = TETRAGON_DIR / "io-uring-and-ptrace-deny.yaml"
SCHEMA_PATH = TETRAGON_DIR / "schemas/cilium.io/tracingpolicy_v1alpha1.json"
AUDIT_CORE_MANIFEST = ROOT / "apps/audit-core/audit-core.yaml"
AUDIT_CORE_KUSTOMIZATION = ROOT / "apps/audit-core/kustomization.yaml"
AUDIT_CORE_CILIUM = ROOT / "policies/cilium/audit-core/policy.yaml"
TECHNE_CILIUM = ROOT / "policies/cilium/techne/policy.yaml"
MODULO_CILIUM = ROOT / "policies/cilium/modulo/policy.yaml"
SECURITY_APPS = ROOT / "infrastructure/10-security-policy/applications.yaml"
COMPOSE_BASE = ROOT / "compose/docker-compose.base.yml"


class ComposeLoader(yaml.SafeLoader):
    pass


ComposeLoader.add_multi_constructor("!", lambda loader, tag, node: loader.construct_sequence(node))


def _matches_pod_selector(selector, labels):
    """Evaluate Kubernetes LabelSelector (matchLabels + matchExpressions) against pod labels."""
    if not selector:
        return True
    for key, expected in (selector.get("matchLabels") or {}).items():
        if labels.get(key) != expected:
            return False
    for expr in selector.get("matchExpressions") or []:
        key = expr["key"]
        op = expr["operator"]
        values = expr.get("values") or []
        present = key in labels
        val = labels.get(key)
        if op == "In" and (not present or val not in values):
            return False
        if op == "NotIn" and (present and val in values):
            return False
        if op == "Exists" and not present:
            return False
        if op == "DoesNotExist" and present:
            return False
    return True


def _matches_arg(rule, value):
    """Evaluate a Tetragon kprobe matchArgs condition against an observed argument value."""
    op = rule["operator"]
    values = rule.get("values") or []
    sval = str(value)
    if op == "Prefix":
        return any(sval.startswith(v) for v in values)
    if op == "NotPrefix":
        return all(not sval.startswith(v) for v in values)
    if op == "Postfix":
        return any(sval.endswith(v) for v in values)
    if op == "NotPostfix":
        return all(not sval.endswith(v) for v in values)
    if op == "Equal":
        return any(sval == str(v) for v in values)
    if op == "NotEqual":
        return all(sval != str(v) for v in values)
    if op == "SubString":
        return any(v in sval for v in values)
    raise ValueError(f"unsupported matchArgs operator in dry-run matcher: {op}")


def evaluate_tracing_policy(policy, event):
    """Simulate Cilium Tetragon TracingPolicy evaluation on a kernel event.

    Event format:
        {
            "pod_labels": {"app": "audit-core"},
            "call": "security_bprm_check" | "sys_io_uring_setup" | "sys_ptrace" | ...,
            "args": {0: "/tmp/exploit"},
            "binary": "/usr/bin/python3",  # calling binary (optional)
        }
    Returns a list of triggered action names (e.g. ["Sigkill"]).
    """
    spec = policy.get("spec") or {}
    if not _matches_pod_selector(spec.get("podSelector"), event.get("pod_labels") or {}):
        return []

    actions = []
    event_args = event.get("args") or {}
    for kprobe in spec.get("kprobes") or []:
        if kprobe.get("call") != event.get("call"):
            continue
        selectors = kprobe.get("selectors") or []
        if not selectors:
            actions.append("Post")
            continue
        for sel in selectors:
            arg_ok = all(
                (rule.get("index", 0) in event_args) and _matches_arg(rule, event_args[rule.get("index", 0)])
                for rule in (sel.get("matchArgs") or [])
            )
            if not arg_ok:
                continue
            bin_rules = sel.get("matchBinaries") or []
            bin_ok = True
            for rule in bin_rules:
                caller = event.get("binary", "")
                op = rule["operator"]
                vals = rule.get("values") or []
                if (
                    (op == "In" and caller not in vals)
                    or (op == "NotIn" and caller in vals)
                    or (op == "Prefix" and not any(caller.startswith(v) for v in vals))
                    or (op == "NotPrefix" and any(caller.startswith(v) for v in vals))
                ):
                    bin_ok = False
            if not bin_ok:
                continue
            sel_actions = sel.get("matchActions") or [{"action": "Post"}]
            actions.extend(a["action"] for a in sel_actions)
    return actions


def monitor_dryrun_replay(policy, malicious_events, benign_events, *, required_action="Sigkill"):
    """BASANOS-252 p10 monitor_dryrun_replay gate: enforce tp == 100% and fp == 0."""
    tp_hits = sum(1 for ev in malicious_events if required_action in evaluate_tracing_policy(policy, ev))
    fp_hits = sum(1 for ev in benign_events if required_action in evaluate_tracing_policy(policy, ev))
    tp_rate = tp_hits / len(malicious_events) if malicious_events else 0.0
    fp_rate = fp_hits / len(benign_events) if benign_events else 0.0
    return {
        "tp_hits": tp_hits,
        "tp_total": len(malicious_events),
        "tp_rate": tp_rate,
        "fp_hits": fp_hits,
        "fp_total": len(benign_events),
        "fp_rate": fp_rate,
        "passed": (tp_rate == 1.0) and (fp_hits == 0),
    }


class PhylaxTetragonPolicies(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.exec_policy = yaml.safe_load(EXEC_POLICY_PATH.read_text())
        cls.syscall_policy = yaml.safe_load(SYSCALL_POLICY_PATH.read_text())
        cls.schema = json.loads(SCHEMA_PATH.read_text())
        cls.kustomization = yaml.safe_load((TETRAGON_DIR / "kustomization.yaml").read_text())

    def test_policies_wired_into_kustomization_and_argocd_security_wave(self):
        self.assertEqual(self.kustomization["kind"], "Kustomization")
        self.assertIn("techne-worker-exec.yaml", self.kustomization["resources"])
        self.assertIn("io-uring-and-ptrace-deny.yaml", self.kustomization["resources"])

        apps = [doc for doc in yaml.safe_load_all(SECURITY_APPS.read_text()) if doc]
        by_name = {doc["metadata"]["name"]: doc for doc in apps}
        self.assertIn("tetragon", by_name)
        self.assertIn("tetragon-policies", by_name)
        self.assertEqual(by_name["tetragon"]["spec"]["source"]["chart"], "tetragon")
        self.assertTrue(
            by_name["tetragon"]["spec"]["source"]["helm"]["valuesObject"]["tetragon"]["enablePolicyFilter"]
        )
        self.assertEqual(by_name["tetragon-policies"]["spec"]["source"]["path"], "policies/tetragon")

    def test_tracing_policy_schema_conformance(self):
        spec_props = self.schema["properties"]["spec"]["properties"]
        kprobe_props = spec_props["kprobes"]["items"]["properties"]
        valid_arg_types = set(kprobe_props["args"]["items"]["properties"]["type"]["enum"])
        selector_props = kprobe_props["selectors"]["items"]["properties"]
        valid_match_ops = set(selector_props["matchArgs"]["items"]["properties"]["operator"]["enum"])
        valid_actions = set(selector_props["matchActions"]["items"]["properties"]["action"]["enum"])
        valid_expr_ops = set(
            spec_props["podSelector"]["properties"]["matchExpressions"]["items"]["properties"]["operator"]["enum"]
        )

        for policy, expected_name in (
            (self.exec_policy, "techne-worker-exec"),
            (self.syscall_policy, "io-uring-and-ptrace-deny"),
        ):
            self.assertEqual(policy["apiVersion"], "cilium.io/v1alpha1")
            self.assertEqual(policy["kind"], "TracingPolicy")
            self.assertEqual(policy["metadata"]["name"], expected_name)
            self.assertEqual(policy["metadata"]["labels"]["oikos.io/component"], "phylax")

            spec = policy["spec"]
            self.assertTrue(set(spec).issubset(set(spec_props)), set(spec) - set(spec_props))

            exprs = spec["podSelector"]["matchExpressions"]
            self.assertTrue(exprs)
            worker_apps = set()
            for expr in exprs:
                self.assertIn(expr["operator"], valid_expr_ops)
                if expr["key"] == "app" and expr["operator"] == "In":
                    worker_apps.update(expr["values"])
            self.assertTrue({"audit-core", "basanos", "techne-worker"}.issubset(worker_apps))

            for kprobe in spec["kprobes"]:
                self.assertTrue(set(kprobe).issubset(set(kprobe_props)), set(kprobe) - set(kprobe_props))
                for arg in kprobe.get("args", []):
                    self.assertIn(arg["type"], valid_arg_types)
                for sel in kprobe.get("selectors", []):
                    self.assertTrue(set(sel).issubset(set(selector_props)))
                    for ma in sel.get("matchArgs", []):
                        self.assertIn(ma["operator"], valid_match_ops)
                    for act in sel.get("matchActions", []):
                        self.assertIn(act["action"], valid_actions)

    def test_exec_policy_blocks_scratch_paths_and_syscall_policy_blocks_io_uring_and_ptrace(self):
        exec_kprobes = self.exec_policy["spec"]["kprobes"]
        self.assertEqual([k["call"] for k in exec_kprobes], ["security_bprm_check"])
        exec_sel = exec_kprobes[0]["selectors"][0]
        self.assertEqual(exec_sel["matchArgs"][0]["operator"], "Prefix")
        self.assertEqual(set(exec_sel["matchArgs"][0]["values"]), {"/tmp/", "/var/tmp/", "/dev/shm/"})
        self.assertIn("Sigkill", [a["action"] for a in exec_sel["matchActions"]])

        syscall_kprobes = {k["call"]: k for k in self.syscall_policy["spec"]["kprobes"]}
        self.assertIn("sys_io_uring_setup", syscall_kprobes)
        self.assertIn("sys_ptrace", syscall_kprobes)
        for call in ("sys_io_uring_setup", "sys_ptrace"):
            self.assertTrue(syscall_kprobes[call]["syscall"])
            actions = [a["action"] for s in syscall_kprobes[call]["selectors"] for a in s["matchActions"]]
            self.assertIn("Sigkill", actions, call)


class PhylaxDryRunMatcher(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.exec_policy = yaml.safe_load(EXEC_POLICY_PATH.read_text())
        cls.syscall_policy = yaml.safe_load(SYSCALL_POLICY_PATH.read_text())

    def test_dryrun_tmp_exec_sigkill_tp_100_and_benign_fp_0(self):
        """BASANOS-252 / BASANOS-256: unauthorized /tmp, /var/tmp, /dev/shm exec -> Sigkill; allowlisted binaries pass."""
        malicious_events = [
            {"pod_labels": {"app": "audit-core"}, "call": "security_bprm_check", "args": {0: "/tmp/exploit"}},
            {"pod_labels": {"app": "basanos"}, "call": "security_bprm_check", "args": {0: "/tmp/nested/dropper.sh"}},
            {"pod_labels": {"app": "techne-worker"}, "call": "security_bprm_check", "args": {0: "/var/tmp/payload"}},
            {"pod_labels": {"app": "audit-core"}, "call": "security_bprm_check", "args": {0: "/dev/shm/shellcode"}},
        ]
        benign_events = [
            {"pod_labels": {"app": "audit-core"}, "call": "security_bprm_check", "args": {0: "/usr/bin/bwrap"}},
            {"pod_labels": {"app": "audit-core"}, "call": "security_bprm_check", "args": {0: "/usr/local/bin/audit-core-mcp"}},
            {"pod_labels": {"app": "audit-core"}, "call": "security_bprm_check", "args": {0: "/usr/local/bin/forge"}},
            {"pod_labels": {"app": "basanos"}, "call": "security_bprm_check", "args": {0: "/opt/basanos/bin/basanos-mcp"}},
            {"pod_labels": {"app": "techne-worker"}, "call": "security_bprm_check", "args": {0: "/usr/bin/python3"}},
            {"pod_labels": {"app": "techne-worker"}, "call": "security_bprm_check", "args": {0: "/bin/sh"}},
            # Non-worker pod executing from /tmp is out of podSelector scope -> fp == 0
            {"pod_labels": {"app": "logos"}, "call": "security_bprm_check", "args": {0: "/tmp/solver-helper"}},
        ]

        report = monitor_dryrun_replay(self.exec_policy, malicious_events, benign_events)
        self.assertTrue(report["passed"], report)
        self.assertEqual(report["tp_rate"], 1.0)
        self.assertEqual(report["fp_hits"], 0)

    def test_dryrun_io_uring_and_ptrace_sigkill_tp_100_and_benign_fp_0(self):
        malicious_events = [
            {"pod_labels": {"app": "audit-core"}, "call": "sys_io_uring_setup", "args": {0: 64}},
            {"pod_labels": {"app": "basanos"}, "call": "sys_ptrace", "args": {0: 16}},
            {"pod_labels": {"app": "techne-worker"}, "call": "sys_io_uring_setup", "args": {0: 128}},
            {"pod_labels": {"app": "techne-worker"}, "call": "sys_ptrace", "args": {0: 0}},
        ]
        benign_events = [
            {"pod_labels": {"app": "audit-core"}, "call": "sys_read", "args": {0: 3}},
            {"pod_labels": {"app": "basanos"}, "call": "sys_openat", "args": {0: -100}},
            {"pod_labels": {"app": "techne-worker"}, "call": "sys_futex", "args": {0: 0}},
            {"pod_labels": {"app": "modulo-backend"}, "call": "sys_io_uring_setup", "args": {0: 32}},
        ]

        report = monitor_dryrun_replay(self.syscall_policy, malicious_events, benign_events)
        self.assertTrue(report["passed"], report)
        self.assertEqual(report["tp_rate"], 1.0)
        self.assertEqual(report["fp_hits"], 0)

    def test_sabotage_weakened_or_overbroad_policy_fails_dryrun_replay(self):
        """BASANOS-252 mandatory sabotage gate: tp < 100% or fp > 0 must be rejected before monitor-placement."""
        malicious = [
            {"pod_labels": {"app": "audit-core"}, "call": "security_bprm_check", "args": {0: "/tmp/exploit"}},
        ]
        benign = [
            {"pod_labels": {"app": "audit-core"}, "call": "security_bprm_check", "args": {0: "/usr/bin/bwrap"}},
        ]

        # Sabotage 1: downgrade Sigkill to Post-only (audit without kill) -> tp == 0 -> REJECTED.
        post_only = copy.deepcopy(self.exec_policy)
        post_only["spec"]["kprobes"][0]["selectors"][0]["matchActions"] = [{"action": "Post"}]
        res_post = monitor_dryrun_replay(post_only, malicious, benign)
        self.assertFalse(res_post["passed"])
        self.assertEqual(res_post["tp_rate"], 0.0)

        # Sabotage 2: drop /tmp/ from forbidden prefixes -> misses /tmp/exploit -> REJECTED.
        no_tmp = copy.deepcopy(self.exec_policy)
        no_tmp["spec"]["kprobes"][0]["selectors"][0]["matchArgs"][0]["values"] = ["/var/tmp/", "/dev/shm/"]
        res_no_tmp = monitor_dryrun_replay(no_tmp, malicious, benign)
        self.assertFalse(res_no_tmp["passed"])
        self.assertLess(res_no_tmp["tp_rate"], 1.0)

        # Sabotage 3: overbroad '/' prefix kills benign /usr/bin/bwrap -> fp > 0 -> REJECTED.
        overbroad = copy.deepcopy(self.exec_policy)
        overbroad["spec"]["kprobes"][0]["selectors"][0]["matchArgs"][0]["values"] = ["/"]
        res_broad = monitor_dryrun_replay(overbroad, malicious, benign)
        self.assertFalse(res_broad["passed"])
        self.assertGreater(res_broad["fp_hits"], 0)

        # Sabotage 4: drop sys_ptrace kprobe -> misses ptrace attack -> REJECTED.
        no_ptrace = copy.deepcopy(self.syscall_policy)
        no_ptrace["spec"]["kprobes"] = [
            k for k in no_ptrace["spec"]["kprobes"] if k["call"] != "sys_ptrace"
        ]
        syscall_mal = [
            {"pod_labels": {"app": "audit-core"}, "call": "sys_io_uring_setup", "args": {0: 64}},
            {"pod_labels": {"app": "audit-core"}, "call": "sys_ptrace", "args": {0: 16}},
        ]
        res_no_ptrace = monitor_dryrun_replay(no_ptrace, syscall_mal, [])
        self.assertFalse(res_no_ptrace["passed"])
        self.assertEqual(res_no_ptrace["tp_rate"], 0.5)


class AuditCoreBasanosHardening(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        docs = [d for d in yaml.safe_load_all(AUDIT_CORE_MANIFEST.read_text()) if d]
        cls.by_kind = {(d["kind"], d["metadata"]["name"]): d for d in docs}
        cls.kust = yaml.safe_load(AUDIT_CORE_KUSTOMIZATION.read_text())

    def test_audit_core_pod_is_rootless_readonly_and_drops_all_capabilities(self):
        deploy = self.by_kind["Deployment", "audit-core"]
        pod_spec = deploy["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["hostUsers"])
        self.assertFalse(pod_spec["enableServiceLinks"])
        self.assertFalse(pod_spec["automountServiceAccountToken"])

        pod_sc = pod_spec["securityContext"]
        self.assertTrue(pod_sc["runAsNonRoot"])
        self.assertEqual(pod_sc["runAsUser"], 1000)
        self.assertEqual(pod_sc["runAsGroup"], 1000)
        self.assertEqual(pod_sc["fsGroup"], 1000)

        containers = pod_spec["initContainers"] + pod_spec["containers"]
        self.assertGreaterEqual(len(containers), 2)
        for c in containers:
            sc = c["securityContext"]
            self.assertTrue(sc["runAsNonRoot"], c["name"])
            self.assertTrue(sc["readOnlyRootFilesystem"], c["name"])
            self.assertFalse(sc["allowPrivilegeEscalation"], c["name"])
            self.assertEqual(sc["capabilities"]["drop"], ["ALL"], c["name"])
            self.assertEqual(sc["seccompProfile"]["localhostProfile"], "profiles/oikos-bwrap.json", c["name"])

    def test_audit_core_exposes_8600_alongside_8350_and_pins_image_digest(self):
        svc = self.by_kind["Service", "audit-core"]
        svc_ports = {p["name"]: p["port"] for p in svc["spec"]["ports"]}
        self.assertEqual(svc_ports["mcp"], 8350)
        self.assertEqual(svc_ports["basanos-mcp"], 8600)

        deploy = self.by_kind["Deployment", "audit-core"]
        container = deploy["spec"]["template"]["spec"]["containers"][0]
        c_ports = {p["name"]: p["containerPort"] for p in container["ports"]}
        self.assertEqual(c_ports["mcp"], 8350)
        self.assertEqual(c_ports["basanos-mcp"], 8600)

        env = {e["name"]: e["value"] for e in container["env"]}
        self.assertEqual(env["BASANOS_MCP_PORT"], "8600")
        self.assertEqual(env["AUDIT_CORE_SANDBOX"], "require")
        self.assertEqual(env["FOUNDRY_FFI"], "false")

        # Digest pinning in kustomization.yaml (OIKOS-INV-02)
        imgs = {i["name"]: i for i in self.kust["images"]}
        self.assertIn("ghcr.io/krasforge/audit-core", imgs)
        self.assertRegex(imgs["ghcr.io/krasforge/audit-core"]["digest"], r"^sha256:[0-9a-f]{64}$")

    def test_cilium_and_compose_consistent_with_8350_and_8600_and_zero_egress(self):
        audit_pol = yaml.safe_load(AUDIT_CORE_CILIUM.read_text())
        self.assertEqual(audit_pol["spec"]["enableDefaultDeny"], {"ingress": True, "egress": True})
        self.assertEqual(audit_pol["spec"]["egress"], [])
        ingress_ports = {
            (str(p["port"]), p["protocol"])
            for rule in audit_pol["spec"]["ingress"]
            for tp in rule["toPorts"]
            for p in tp["ports"]
        }
        self.assertEqual(ingress_ports, {("8350", "TCP"), ("8600", "TCP")})

        for caller_path in (TECHNE_CILIUM, MODULO_CILIUM):
            pol = yaml.safe_load(caller_path.read_text())
            egress_ports = {
                (str(p["port"]), p["protocol"])
                for rule in pol["spec"]["egress"]
                for ep in rule.get("toEndpoints", [])
                if (ep.get("matchLabels") or {}).get("k8s:io.kubernetes.pod.namespace") == "audit-core"
                for tp in rule["toPorts"]
                for p in tp["ports"]
            }
            self.assertEqual(egress_ports, {("8350", "TCP"), ("8600", "TCP")}, caller_path.name)

        compose = yaml.load(COMPOSE_BASE.read_text(), ComposeLoader)
        svc = compose["services"]["audit-core"]
        self.assertEqual(svc["user"], "1000:1000")
        self.assertTrue(svc["read_only"])
        self.assertEqual(svc["cap_drop"], ["ALL"])
        self.assertEqual(svc["environment"]["BASANOS_MCP_PORT"], "8600")
        self.assertEqual(svc["environment"]["AUDIT_CORE_SANDBOX"], "require")
        self.assertEqual(svc["environment"]["FOUNDRY_FFI"], "false")
        self.assertIn("basanos.audit-core.svc", svc["networks"]["oikos_mesh"]["aliases"])


if __name__ == "__main__":
    unittest.main()
