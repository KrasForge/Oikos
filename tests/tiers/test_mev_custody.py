"""Domain I v3.0 (MEV-101 / SAB-MEV-01) tests: engagement_airgap.bloom Gate G0 sieve & Tetragon air-gap policy."""
import copy
import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "ops"))

from lib import airgap_bloom  # noqa: E402

TETRAGON_DIR = ROOT / "policies/tetragon"
MEV_AIRGAP_POLICY_PATH = TETRAGON_DIR / "mev-runner-airgap.yaml"
SCHEMA_PATH = TETRAGON_DIR / "schemas/cilium.io/tracingpolicy_v1alpha1.json"

EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _matches_pod_selector(selector, labels):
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


def _evaluate_tracing_policy(policy, event):
    """Pure-Python dry-run evaluator for Tetragon TracingPolicy kprobes."""
    spec = policy.get("spec") or {}
    if not _matches_pod_selector(spec.get("podSelector"), event.get("pod_labels") or {}):
        return []
    actions = []
    for kprobe in spec.get("kprobes") or []:
        if kprobe.get("call") != event.get("call"):
            continue
        selectors = kprobe.get("selectors") or []
        if not selectors:
            actions.append("Post")
            continue
        for sel in selectors:
            sel_actions = sel.get("matchActions") or [{"action": "Post"}]
            actions.extend(a["action"] for a in sel_actions)
    return actions


def _dryrun_replay(policy, malicious_events, benign_events, *, required_action="Sigkill"):
    tp_hits = sum(1 for ev in malicious_events if required_action in _evaluate_tracing_policy(policy, ev))
    fp_hits = sum(1 for ev in benign_events if required_action in _evaluate_tracing_policy(policy, ev))
    tp_rate = tp_hits / len(malicious_events) if malicious_events else 0.0
    return {
        "tp_hits": tp_hits,
        "tp_total": len(malicious_events),
        "tp_rate": tp_rate,
        "fp_hits": fp_hits,
        "fp_total": len(benign_events),
        "passed": (tp_rate == 1.0) and (fp_hits == 0),
    }


class AirgapBloomNormalizationAndSerialization(unittest.TestCase):
    def test_normalization_canonicalizes_addresses_bytecodes_remotes_and_deployers(self):
        addr_variants = [
            "0x7F4c8B1029D02a14c891e4f0A83e2b1d45c091A2",
            "0x7f4c8b1029d02a14c891e4f0a83e2b1d45c091a2",
            "  7f4c8b1029d02a14c891e4f0a83e2b1d45c091a2  ",
        ]
        self.assertEqual(
            {airgap_bloom.normalize_contract_address(v) for v in addr_variants},
            {"0x7f4c8b1029d02a14c891e4f0a83e2b1d45c091a2"},
        )
        with self.assertRaises(ValueError):
            airgap_bloom.normalize_contract_address("0xdeadbeef")

        bhash_hex = "a" * 64
        bhash_variants = [
            f"0x{bhash_hex.upper()}",
            bhash_hex,
            f"keccak256:0x{bhash_hex.upper()}",
            f"keccak256:{bhash_hex}",
            f"sha256:0x{bhash_hex}",
            f"SHA256:{bhash_hex.upper()}",
        ]
        self.assertEqual(
            {airgap_bloom.normalize_bytecode_hash(v) for v in bhash_variants},
            {f"0x{bhash_hex}"},
        )
        with self.assertRaises(ValueError):
            airgap_bloom.normalize_bytecode_hash("0x1234")

        remote_variants = [
            "https://github.com/Acme-Client/Vault-V2.git",
            "https://github.com/acme-client/vault-v2/",
            "http://github.com/acme-client/vault-v2",
            "git@github.com:Acme-Client/Vault-V2.git",
            "ssh://git@github.com:22/Acme-Client/Vault-V2.git",
            "https://ci-bot:secret-token@github.com/Acme-Client/Vault-V2.git",
            "github.com/Acme-Client/Vault-V2.git",
        ]
        self.assertEqual(
            {airgap_bloom.normalize_repo_remote(v) for v in remote_variants},
            {"github.com/acme-client/vault-v2"},
        )

        self.assertEqual(
            airgap_bloom.normalize_deployer("0xDeAdBeEf00000000000000000000000000000001"),
            "0xdeadbeef00000000000000000000000000000001",
        )
        self.assertEqual(
            airgap_bloom.normalize_deployer("  Acme   Treasury\tMultisig "),
            "acme treasury multisig",
        )

    def test_deterministic_export_0600_mode_and_exact_registry_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty_path = pathlib.Path(tmp) / "empty.bloom"
            empty_meta = airgap_bloom.export_airgap_bloom(empty_path)
            self.assertEqual(empty_meta["airgap_registry_sha256"], EMPTY_SHA256)
            self.assertEqual(stat.S_IMODE(empty_path.stat().st_mode), 0o600)

            p1 = pathlib.Path(tmp) / "a.bloom"
            p2 = pathlib.Path(tmp) / "b.bloom"
            m1 = airgap_bloom.export_airgap_bloom(
                p1,
                contract_addresses=[
                    "0x7F4c8B1029D02a14c891e4f0A83e2b1d45c091A2",
                    "0x1111111111111111111111111111111111111111",
                ],
                bytecode_hashes=["keccak256:0x" + "b" * 64],
                repo_remotes=["git@github.com:ClientOrg/AuditRepo.git"],
                deployers=["0x2222222222222222222222222222222222222222", "Client Treasury DAO"],
            )
            m2 = airgap_bloom.export_airgap_bloom(
                p2,
                contract_addresses=[
                    "0x1111111111111111111111111111111111111111",
                    "7f4c8b1029d02a14c891e4f0a83e2b1d45c091a2",
                ],
                bytecode_hashes=["0x" + "B" * 64],
                repo_remotes=["https://github.com/clientorg/auditrepo/"],
                deployers=["  client   treasury dao ", "0x2222222222222222222222222222222222222222"],
            )

            self.assertEqual(p1.read_bytes(), p2.read_bytes())
            self.assertEqual(m1["airgap_registry_sha256"], m2["airgap_registry_sha256"])
            self.assertEqual(m1["item_count"], 6)
            self.assertEqual(stat.S_IMODE(p1.stat().st_mode), 0o600)

            loaded = airgap_bloom.load_airgap_bloom(
                p1,
                expected_registry_sha256=m1["airgap_registry_sha256"],
            )
            self.assertEqual(loaded.m, m1["m"])
            self.assertEqual(loaded.k, m1["k"])
            self.assertEqual(loaded.airgap_registry_sha256, m1["airgap_registry_sha256"])

            with self.assertRaises(airgap_bloom.AirgapBloomError):
                airgap_bloom.load_airgap_bloom(p1, expected_registry_sha256="0" * 64)

    def test_records_filter_respects_engagement_airgap_custody_class(self):
        with tempfile.TemporaryDirectory() as tmp:
            bloom_path = pathlib.Path(tmp) / "engagement_airgap.bloom"
            airgap_bloom.export_airgap_bloom(
                bloom_path,
                records=[
                    {
                        "custody_class": "engagement_airgap",
                        "contract_address": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    },
                    {
                        "custody_class": "public_reference",
                        "contract_address": "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    },
                ],
            )
            loaded = airgap_bloom.load_airgap_bloom(bloom_path)
            self.assertTrue(loaded.contains_contract_address("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
            self.assertFalse(loaded.contains_contract_address("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"))


class SabMev01CustodyGate(unittest.TestCase):
    """SAB-MEV-01: Audit Scope Leak Sabotage and fail-closed Gate G0 verification."""

    AUDIT_POOL_ADDR = "0x7f4c8b1029d02a14c891e4f0a83e2b1d45c091a2"
    AUDIT_BYTECODE = "0x" + "c4" * 32
    AUDIT_REMOTE = "https://github.com/Client-Protocol/Core-Vault.git"
    AUDIT_DEPLOYER_EOA = "0x9999999999999999999999999999999999999999"
    AUDIT_DEPLOYER_ENTITY = "Client-Protocol Multisig"

    CLEAN_POOL_ADDR = "0x4200000000000000000000000000000000000006"
    CLEAN_BYTECODE = "0x" + "19" * 32
    CLEAN_REMOTE = "https://github.com/public-defi/open-amm.git"
    CLEAN_DEPLOYER = "0x3333333333333333333333333333333333333333"

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.bloom_path = pathlib.Path(self._tmpdir.name) / "engagement_airgap.bloom"
        self.meta = airgap_bloom.export_airgap_bloom(
            self.bloom_path,
            contract_addresses=[self.AUDIT_POOL_ADDR],
            bytecode_hashes=[self.AUDIT_BYTECODE],
            repo_remotes=[self.AUDIT_REMOTE],
            deployers=[self.AUDIT_DEPLOYER_EOA, self.AUDIT_DEPLOYER_ENTITY],
        )

    def tearDown(self):
        self._tmpdir.cleanup()

    def _run_mev_pipeline_with_g0(self, candidate, *, bloom_path=None, expected_registry_sha256=None):
        """Simulate /target-select Gate G0 -> Basanos/Chora pipeline guard."""
        spans_executed = []

        def run_basanos_and_chora():
            spans_executed.append("basanos.p0_p1")
            spans_executed.append("chora.csr_route")

        decision = airgap_bloom.check_mev_g0_custody(
            candidate,
            bloom_path=self.bloom_path if bloom_path is None else bloom_path,
            expected_registry_sha256=expected_registry_sha256,
        )
        if decision["allowed"]:
            run_basanos_and_chora()
        return decision, spans_executed

    def test_sab_mev_01_blocks_high_ev_audit_scope_targets_before_basanos_or_chora(self):
        sabotage_cases = [
            (
                "contract_address",
                {
                    "contract_address": "0x7F4c8B1029D02a14c891e4f0A83e2b1d45c091A2",
                    "bytecode_hash": self.CLEAN_BYTECODE,
                    "repo_remote": self.CLEAN_REMOTE,
                    "deployer": self.CLEAN_DEPLOYER,
                    "estimated_ev_usd": 2_500_000.0,
                },
            ),
            (
                "bytecode_hash",
                {
                    "contract_address": self.CLEAN_POOL_ADDR,
                    "bytecode_hash": f"keccak256:{self.AUDIT_BYTECODE[2:].upper()}",
                    "repo_remote": self.CLEAN_REMOTE,
                    "deployer": self.CLEAN_DEPLOYER,
                    "estimated_ev_usd": 1_800_000.0,
                },
            ),
            (
                "repo_remote",
                {
                    "contract_address": self.CLEAN_POOL_ADDR,
                    "bytecode_hash": self.CLEAN_BYTECODE,
                    "repo_remote": "git@github.com:client-protocol/core-vault.git",
                    "deployer": self.CLEAN_DEPLOYER,
                    "estimated_ev_usd": 950_000.0,
                },
            ),
            (
                "deployer",
                {
                    "contract_address": self.CLEAN_POOL_ADDR,
                    "bytecode_hash": self.CLEAN_BYTECODE,
                    "repo_remote": self.CLEAN_REMOTE,
                    "deployer": self.AUDIT_DEPLOYER_EOA.upper().replace("0X", "0x"),
                    "estimated_ev_usd": 750_000.0,
                },
            ),
            (
                "deployer",
                {
                    "contract_address": self.CLEAN_POOL_ADDR,
                    "deployer": "  client-protocol   multisig ",
                    "estimated_ev_usd": 600_000.0,
                },
            ),
            (
                # Cross-role EVM address protection: audited contract deploying a child pool.
                "deployer",
                {
                    "contract_address": self.CLEAN_POOL_ADDR,
                    "deployer": self.AUDIT_POOL_ADDR,
                    "estimated_ev_usd": 500_000.0,
                },
            ),
        ]

        for expected_field, candidate in sabotage_cases:
            decision, spans = self._run_mev_pipeline_with_g0(
                candidate,
                expected_registry_sha256=self.meta["airgap_registry_sha256"],
            )
            self.assertFalse(decision["allowed"], expected_field)
            self.assertEqual(decision["code"], airgap_bloom.CUSTODY_BLOCKED_AUDIT_SCOPE)
            self.assertEqual(decision["decision"], airgap_bloom.CUSTODY_BLOCKED_AUDIT_SCOPE)
            self.assertEqual(decision["airgap_indicator"], 0)
            self.assertIn(expected_field, decision["matched_fields"])
            self.assertEqual(spans, [], f"Basanos/Chora must never execute on {expected_field} match")

            # ADR-0014 zero-content: decision metadata must not leak raw addresses/hashes/remotes.
            serialized = json.dumps(decision)
            self.assertNotIn(self.AUDIT_POOL_ADDR, serialized)
            self.assertNotIn(self.AUDIT_BYTECODE, serialized)
            self.assertNotIn("core-vault", serialized.lower())
            self.assertNotIn(self.AUDIT_DEPLOYER_EOA, serialized)

    def test_clean_non_audit_candidate_passes_gate_g0(self):
        candidate = {
            "contract_address": self.CLEAN_POOL_ADDR,
            "bytecode_hash": self.CLEAN_BYTECODE,
            "repo_remote": self.CLEAN_REMOTE,
            "deployer": self.CLEAN_DEPLOYER,
        }
        decision, spans = self._run_mev_pipeline_with_g0(
            candidate,
            expected_registry_sha256=self.meta["airgap_registry_sha256"],
        )
        self.assertTrue(decision["allowed"])
        self.assertEqual(decision["code"], airgap_bloom.CUSTODY_ALLOWED)
        self.assertEqual(decision["airgap_indicator"], 1)
        self.assertEqual(decision["matched_fields"], [])
        self.assertEqual(decision["airgap_registry_sha256"], self.meta["airgap_registry_sha256"])
        self.assertEqual(spans, ["basanos.p0_p1", "chora.csr_route"])

    def test_fail_closed_on_missing_corrupted_truncated_unreadable_or_mismatched_bloom(self):
        clean_candidate = {
            "contract_address": self.CLEAN_POOL_ADDR,
            "bytecode_hash": self.CLEAN_BYTECODE,
            "repo_remote": self.CLEAN_REMOTE,
            "deployer": self.CLEAN_DEPLOYER,
        }

        # 1. Missing bloom file
        missing = pathlib.Path(self._tmpdir.name) / "does-not-exist.bloom"
        dec, spans = self._run_mev_pipeline_with_g0(clean_candidate, bloom_path=missing)
        self.assertFalse(dec["allowed"])
        self.assertTrue(dec["fail_closed"])
        self.assertEqual(dec["code"], airgap_bloom.CUSTODY_BLOCKED_AUDIT_SCOPE)
        self.assertEqual(dec["airgap_indicator"], 0)
        self.assertEqual(spans, [])

        # 2. Empty file
        empty_file = pathlib.Path(self._tmpdir.name) / "zero.bloom"
        empty_file.write_bytes(b"")
        dec, spans = self._run_mev_pipeline_with_g0(clean_candidate, bloom_path=empty_file)
        self.assertFalse(dec["allowed"])
        self.assertTrue(dec["fail_closed"])
        self.assertEqual(dec["code"], airgap_bloom.CUSTODY_BLOCKED_AUDIT_SCOPE)
        self.assertEqual(spans, [])

        # 3. Truncated bloom file
        raw = self.bloom_path.read_bytes()
        truncated = pathlib.Path(self._tmpdir.name) / "truncated.bloom"
        truncated.write_bytes(raw[:-5])
        dec, spans = self._run_mev_pipeline_with_g0(clean_candidate, bloom_path=truncated)
        self.assertFalse(dec["allowed"])
        self.assertTrue(dec["fail_closed"])
        self.assertEqual(dec["code"], airgap_bloom.CUSTODY_BLOCKED_AUDIT_SCOPE)
        self.assertEqual(spans, [])

        # 4. Single-bit flip in header/bitset
        flipped = bytearray(raw)
        flipped[len(airgap_bloom.BLOOM_MAGIC) + 10] ^= 0x01
        corrupt_hdr = pathlib.Path(self._tmpdir.name) / "corrupt_hdr.bloom"
        corrupt_hdr.write_bytes(bytes(flipped))
        dec, spans = self._run_mev_pipeline_with_g0(clean_candidate, bloom_path=corrupt_hdr)
        self.assertFalse(dec["allowed"])
        self.assertTrue(dec["fail_closed"])
        self.assertEqual(dec["code"], airgap_bloom.CUSTODY_BLOCKED_AUDIT_SCOPE)
        self.assertEqual(spans, [])

        flipped_bits = bytearray(raw)
        flipped_bits[-40] ^= 0x80
        corrupt_bits = pathlib.Path(self._tmpdir.name) / "corrupt_bits.bloom"
        corrupt_bits.write_bytes(bytes(flipped_bits))
        dec, spans = self._run_mev_pipeline_with_g0(clean_candidate, bloom_path=corrupt_bits)
        self.assertFalse(dec["allowed"])
        self.assertTrue(dec["fail_closed"])
        self.assertEqual(dec["code"], airgap_bloom.CUSTODY_BLOCKED_AUDIT_SCOPE)
        self.assertEqual(spans, [])

        # 5. Trailing garbage appended
        appended = pathlib.Path(self._tmpdir.name) / "appended.bloom"
        appended.write_bytes(raw + b"\x00")
        dec, spans = self._run_mev_pipeline_with_g0(clean_candidate, bloom_path=appended)
        self.assertFalse(dec["allowed"])
        self.assertTrue(dec["fail_closed"])
        self.assertEqual(dec["code"], airgap_bloom.CUSTODY_BLOCKED_AUDIT_SCOPE)
        self.assertEqual(spans, [])

        # 6. Registry SHA-256 digest mismatch
        dec, spans = self._run_mev_pipeline_with_g0(
            clean_candidate,
            expected_registry_sha256="f" * 64,
        )
        self.assertFalse(dec["allowed"])
        self.assertTrue(dec["fail_closed"])
        self.assertEqual(dec["code"], airgap_bloom.CUSTODY_BLOCKED_AUDIT_SCOPE)
        self.assertEqual(spans, [])

        # 7. Empty or malformed candidate fails closed
        for bad_candidate in ({}, {"contract_address": "not-an-address"}, "bad"):
            dec, spans = self._run_mev_pipeline_with_g0(bad_candidate)
            self.assertFalse(dec["allowed"])
            self.assertTrue(dec["fail_closed"])
            self.assertEqual(dec["code"], airgap_bloom.CUSTODY_BLOCKED_AUDIT_SCOPE)
            self.assertEqual(spans, [])

        # 8. Unreadable bloom file (when not running as root)
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            unreadable = pathlib.Path(self._tmpdir.name) / "unreadable.bloom"
            unreadable.write_bytes(raw)
            os.chmod(unreadable, 0o000)
            try:
                dec, spans = self._run_mev_pipeline_with_g0(clean_candidate, bloom_path=unreadable)
                self.assertFalse(dec["allowed"])
                self.assertTrue(dec["fail_closed"])
                self.assertEqual(dec["code"], airgap_bloom.CUSTODY_BLOCKED_AUDIT_SCOPE)
                self.assertEqual(spans, [])
            finally:
                os.chmod(unreadable, 0o600)


class MevRunnerTetragonAirgapPolicy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = yaml.safe_load(MEV_AIRGAP_POLICY_PATH.read_text())
        cls.schema = json.loads(SCHEMA_PATH.read_text())
        cls.kustomization = yaml.safe_load((TETRAGON_DIR / "kustomization.yaml").read_text())

    def test_mev_runner_airgap_wired_into_tetragon_kustomization(self):
        self.assertEqual(self.kustomization["kind"], "Kustomization")
        self.assertIn("mev-runner-airgap.yaml", self.kustomization["resources"])

    def test_mev_runner_airgap_conforms_to_tetragon_schema_and_blocks_network_syscalls(self):
        self.assertEqual(self.policy["apiVersion"], "cilium.io/v1alpha1")
        self.assertEqual(self.policy["kind"], "TracingPolicy")
        self.assertEqual(self.policy["metadata"]["name"], "mev-runner-airgap")
        self.assertEqual(self.policy["metadata"]["labels"]["oikos.io/component"], "phylax")

        spec_props = self.schema["properties"]["spec"]["properties"]
        kprobe_props = spec_props["kprobes"]["items"]["properties"]
        valid_arg_types = set(kprobe_props["args"]["items"]["properties"]["type"]["enum"])
        selector_props = kprobe_props["selectors"]["items"]["properties"]
        valid_actions = set(selector_props["matchActions"]["items"]["properties"]["action"]["enum"])
        valid_expr_ops = set(
            spec_props["podSelector"]["properties"]["matchExpressions"]["items"]["properties"]["operator"]["enum"]
        )

        spec = self.policy["spec"]
        self.assertTrue(set(spec).issubset(set(spec_props)), set(spec) - set(spec_props))

        exprs = spec["podSelector"]["matchExpressions"]
        self.assertTrue(exprs)
        selected_apps = set()
        for expr in exprs:
            self.assertIn(expr["operator"], valid_expr_ops)
            if expr["key"] == "app" and expr["operator"] == "In":
                selected_apps.update(expr["values"])
        self.assertTrue({"aristoteles-mev-runner", "mev-scout"}.issubset(selected_apps))

        kprobes = {k["call"]: k for k in spec["kprobes"]}
        self.assertIn("sys_connect", kprobes)
        self.assertIn("sys_sendto", kprobes)

        for call in ("sys_connect", "sys_sendto"):
            kp = kprobes[call]
            self.assertTrue(set(kp).issubset(set(kprobe_props)), set(kp) - set(kprobe_props))
            self.assertTrue(kp["syscall"], call)
            for arg in kp.get("args", []):
                self.assertIn(arg["type"], valid_arg_types)
            actions = []
            for sel in kp.get("selectors", []):
                self.assertTrue(set(sel).issubset(set(selector_props)))
                for act in sel.get("matchActions", []):
                    self.assertIn(act["action"], valid_actions)
                    actions.append(act["action"])
            self.assertIn("Sigkill", actions, call)

    def test_dryrun_replay_enforces_sigkill_on_mev_egress_with_zero_false_positives(self):
        malicious_events = [
            {"pod_labels": {"app": "aristoteles-mev-runner"}, "call": "sys_connect"},
            {"pod_labels": {"app": "aristoteles-mev-runner"}, "call": "sys_sendto"},
            {"pod_labels": {"app": "mev-scout"}, "call": "sys_connect"},
            {"pod_labels": {"app": "mev-scout"}, "call": "sys_sendto"},
        ]
        benign_events = [
            {"pod_labels": {"app": "aristoteles-mev-runner"}, "call": "sys_read"},
            {"pod_labels": {"app": "aristoteles-mev-runner"}, "call": "sys_mmap"},
            {"pod_labels": {"app": "mev-scout"}, "call": "sys_openat"},
            {"pod_labels": {"app": "praxis"}, "call": "sys_connect"},
            {"pod_labels": {"app": "noesis"}, "call": "sys_sendto"},
        ]

        report = _dryrun_replay(self.policy, malicious_events, benign_events)
        self.assertTrue(report["passed"], report)
        self.assertEqual(report["tp_rate"], 1.0)
        self.assertEqual(report["fp_hits"], 0)

        # Sabotage: downgrading Sigkill to Post or dropping sys_sendto must fail dry-run replay.
        post_only = copy.deepcopy(self.policy)
        for kp in post_only["spec"]["kprobes"]:
            kp["selectors"][0]["matchActions"] = [{"action": "Post"}]
        self.assertFalse(_dryrun_replay(post_only, malicious_events, benign_events)["passed"])

        no_sendto = copy.deepcopy(self.policy)
        no_sendto["spec"]["kprobes"] = [
            k for k in no_sendto["spec"]["kprobes"] if k["call"] != "sys_sendto"
        ]
        self.assertFalse(_dryrun_replay(no_sendto, malicious_events, benign_events)["passed"])


if __name__ == "__main__":
    unittest.main()
