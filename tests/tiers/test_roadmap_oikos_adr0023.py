"""ADR-0023 Oikos Roadmap pure-Python + pyyaml tier & sabotage tests (`KrasForge/Oikos#161`).

Strictly pure Python stdlib + `pyyaml` ONLY (NO `z3`, `prove`, `duckdb`, or `pyarrow` imports)
so GitHub Actions `test-tiers` and `macos` runners installing `pyyaml==6.0.3` ONLY stay green.

Covers:
- Seam 1: NATS `v2.15.4` compact JetStream (`max_memory_store = 256 MiB` inside `oikos-core.slice`),
  per-pack NKey/JWT isolation, and `Neo4j` disabled-by-default gate on `compact_16gb`.
- `OIKOS-103` (`SAB-OPS-04`): Zero-content OTLP daily Zstd/gzip partition collector, `0600` files,
  `traces.parquet` partition metadata + `scorecard.json`, and `DuckDB 1.5.6` `date_trunc` SQL audit.
- `MORPHE-116` (`SAB-HW-06`): Kata Containers `4.5.0` `genpolicy` generator/verifier for
  `pdk_nda_airgap` and `hostile_binary_detonation` enforcing `net_none` (`EPERM`), read-only rootfs,
  no privilege escalation, and zero cloud egress.
- Seam 2 & Wave 4 (`MODULO-208`): Per-enclave ephemeral encryption provisioning & `/enclave-purge`
  O(1) key overwrite-before-unlink shredder emitting a co-signed zero-plaintext certificate.
"""

from __future__ import annotations

import copy
import errno
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "ops"))

from lib import (
    enclave_shredder,
    host_slices,
    kata_genpolicy,
    nats_compact,
    otlp_parquet_collector,
)

PDK_TETRAGON_POLICY_PATH = ROOT / "policies/tetragon/pdk-nda-airgap.yaml"
_IS_LIBRESSL = "LibreSSL" in subprocess.run(
    ["openssl", "version"], capture_output=True, text=True, check=False
).stdout


class TestSeam1NatsCompactAndNeo4jGate(unittest.TestCase):
    """ADR-0023 Seam 1: NATS v2.15.4 compact JetStream (256 MiB) + per-pack NKey/JWT + Neo4j gate."""

    def test_host_manifest_neo4j_gate_and_nats_cap_across_tiers(self):
        compact = host_slices.build_host_manifest("compact_16gb")
        self.assertFalse(compact["neo4j_enabled"])
        self.assertEqual(compact["graph_projection_backend"], "postgres_rls_chora_choravp1")
        self.assertEqual(compact["nats_server_version"], "2.15.4")
        self.assertEqual(compact["nats_jetstream_max_memory_mib"], 256)
        self.assertEqual(compact["cgroup_slices"]["oikos-core.slice"]["memory_max_mib"], 1536)

        workstation = host_slices.build_host_manifest("workstation_64gb")
        self.assertTrue(workstation["neo4j_enabled"])
        self.assertEqual(workstation["graph_projection_backend"], "neo4j_opt_in")
        self.assertEqual(workstation["nats_jetstream_max_memory_mib"], 256)

        server = host_slices.build_host_manifest("server_128gb")
        self.assertTrue(server["neo4j_enabled"])
        self.assertEqual(server["graph_projection_backend"], "neo4j_opt_in")
        self.assertEqual(server["nats_jetstream_max_memory_mib"], 256)

        # Fail closed: enabling Neo4j or exceeding 256 MiB JetStream on compact_16gb must be rejected
        with self.assertRaises(host_slices.SliceBudgetError):
            host_slices.build_host_manifest("compact_16gb", neo4j_enabled=True)
        with self.assertRaises(host_slices.SliceBudgetError):
            host_slices.build_host_manifest("compact_16gb", nats_jetstream_max_memory_mib=257)

        # Workstation opt-in can raise JetStream within safe oikos-core.slice budget
        ws_512 = host_slices.build_host_manifest("workstation_64gb", nats_jetstream_max_memory_mib=512)
        self.assertEqual(ws_512["nats_jetstream_max_memory_mib"], 512)

    def test_generate_nats_v215_config_compact_isolation_and_fail_closed(self):
        packs = ("modulo", "praxis", "chora", "logos", "morphe")
        cfg = nats_compact.generate_nats_v215_config(tier="compact_16gb", packs=packs)

        self.assertEqual(cfg["nats_server_version"], "2.15.4")
        self.assertEqual(cfg["slice_name"], "oikos-core.slice")
        self.assertEqual(cfg["slice_memory_max_mib"], 1536)
        self.assertEqual(cfg["jetstream"]["max_memory_store_mib"], 256)
        self.assertEqual(cfg["jetstream"]["max_memory_store"], "256M")
        self.assertFalse(cfg["neo4j_gate"]["neo4j_enabled"])
        self.assertEqual(cfg["neo4j_gate"]["graph_projection_backend"], "postgres_rls_chora_choravp1")

        # Per-pack NKey/JWT isolation
        self.assertEqual(list(cfg["accounts"].keys()), list(packs))
        pub_refs = set()
        for pack in packs:
            acct = cfg["accounts"][pack]
            self.assertEqual(acct["auth_mode"], "nkey_jwt")
            self.assertIn(f"oikos.{pack}.>", acct["permissions"]["publish_allow"])
            self.assertIn(f"oikos.{pack}.>", acct["permissions"]["subscribe_allow"])
            self.assertIn(">", acct["permissions"]["publish_deny"])
            self.assertIn("$SYS.>", acct["permissions"]["publish_deny"])
            for sibling in packs:
                if sibling != pack:
                    self.assertIn(f"oikos.{sibling}.>", acct["permissions"]["publish_deny"])
                    self.assertNotIn(f"oikos.{sibling}.>", acct["permissions"]["publish_allow"])
            pub_refs.add(acct["nkey_account_pub_ref"])
        self.assertEqual(len(pub_refs), len(packs))

        # Rendered NATS config & systemd drop-in pin slice and cap
        self.assertIn("max_memory_store: 256M", cfg["nats_server_conf"])
        self.assertIn("nats-server v2.15.4", cfg["nats_server_conf"])
        self.assertIn("Slice=oikos-core.slice", cfg["systemd_unit_dropin"])
        self.assertIn("MemoryMax=1536M", cfg["systemd_unit_dropin"])
        self.assertIn("MemorySwapMax=0", cfg["systemd_unit_dropin"])

        # Fail closed when max_memory_store exceeds 256 MiB on compact_16gb
        with self.assertRaises(nats_compact.NatsConfigError):
            nats_compact.generate_nats_v215_config(
                tier="compact_16gb",
                packs=packs,
                max_memory_store_mib=257,
            )

        # Fail closed if someone tampers with an account to grant wildcard publish '>'
        tampered = copy.deepcopy(cfg)
        tampered["accounts"]["modulo"]["permissions"]["publish_allow"].append(">")
        with self.assertRaises(nats_compact.NatsConfigError):
            nats_compact.validate_nats_v215_config(tampered)

        # Workstation & server tiers work cleanly with Neo4j opt-in enabled
        ws_cfg = nats_compact.generate_nats_v215_config(
            tier="workstation_64gb",
            packs=("modulo", "chora"),
            max_memory_store_mib=512,
        )
        self.assertTrue(ws_cfg["neo4j_gate"]["neo4j_enabled"])
        self.assertEqual(ws_cfg["jetstream"]["max_memory_store_mib"], 512)


class TestOikos103OtlpParquetCollectorAndDuckDbAudit(unittest.TestCase):
    """OIKOS-103 & SAB-OPS-04: Zero-content OTLP daily partition collector & DuckDB 1.5.6 date_trunc audit."""

    def test_daily_zstd_or_gzip_partition_collector_scrubs_rogue_prompts_sab_ops_04(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = pathlib.Path(tmp) / "otlp_store"
            otlp_request = {
                "resourceSpans": [
                    {
                        "resource": {
                            "attributes": [
                                {"key": "service.name", "value": {"stringValue": "morphe"}},
                                {"key": "nda.customer_secret", "value": {"stringValue": "TOP_SECRET_FOUNDRY_X"}},
                            ]
                        },
                        "scopeSpans": [
                            {
                                "scope": {"name": "oikos.test"},
                                "spans": [
                                    {
                                        "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
                                        "spanId": "00f067aa0ba902b7",
                                        "name": "morphe.synth",
                                        "timestamp": "2026-12-25T14:30:00Z",
                                        "attributes": {
                                            "service.name": "morphe",
                                            "aristoteles.custody.class": "pdk_nda_airgap",
                                            "aristoteles.morphe.cell_count": 12400,
                                            # SAB-OPS-04 injected rogue attributes:
                                            "gen_ai.prompt": "ROGUE_RAW_PROMPT_LEAK_12345",
                                            "pdk.net_name": "SECRET_NDA_NET_AES_KEY",
                                            "file.path": "/var/lib/oikos/custody/foundry/secret.sv",
                                        },
                                    },
                                    {
                                        "traceId": "5cf92f3577b34da6a3ce929d0e0e4737",
                                        "spanId": "11f067aa0ba902b8",
                                        "name": "mev.sim",
                                        "timestamp": "2026-12-26T01:15:00Z",
                                        "attributes": {
                                            "service.name": "mev",
                                            "aristoteles.custody.class": "engagement_airgap",
                                            "gen_ai.usage.input_tokens": 512,
                                            # SAB-OPS-04 injected rogue attributes:
                                            "mev.target_address": "0xDEADBEEF_CLIENT_POOL",
                                            "journal.title": "PRIVATE_THERAPY_DIARY",
                                        },
                                    },
                                ],
                            }
                        ],
                    }
                ]
            }

            receipt = otlp_parquet_collector.collect_otlp_batch(
                otlp_request,
                out_dir,
                batch_id="batch-test-01",
            )
            self.assertEqual(receipt["schema"], otlp_parquet_collector.COLLECTOR_RECEIPT_SCHEMA)
            self.assertEqual(receipt["duckdb_version"], "1.5.6")
            self.assertEqual(receipt["total_spans_ingested"], 2)
            # 3 span attrs + 1 resource attr on span 1, 2 span attrs + 1 resource attr on span 2 = 7 violations
            self.assertEqual(receipt["otlp_schema_violation_count"], 7)
            self.assertEqual(sorted(receipt["partitions"].keys()), ["2026-12-25", "2026-12-26"])

            # Verify scorecard.json permissions and counts
            scorecard_path = pathlib.Path(receipt["scorecard_path"])
            self.assertTrue(scorecard_path.is_file())
            self.assertEqual(stat.S_IMODE(scorecard_path.stat().st_mode), 0o600)
            scorecard = json.loads(scorecard_path.read_text(encoding="utf-8"))
            self.assertEqual(scorecard["otlp_schema_violation_count"], 7)
            self.assertEqual(scorecard["total_spans_scrubbed"], 2)

            # Verify both daily partitions have 0600 compressed batch + 0600 traces.parquet metadata + zero leakage
            forbidden_strings = (
                "ROGUE_RAW_PROMPT_LEAK_12345",
                "SECRET_NDA_NET_AES_KEY",
                "TOP_SECRET_FOUNDRY_X",
                "0xDEADBEEF_CLIENT_POOL",
                "PRIVATE_THERAPY_DIARY",
            )
            for part_date, pinfo in receipt["partitions"].items():
                batch_path = pathlib.Path(pinfo["batch_path"])
                meta_path = pathlib.Path(pinfo["metadata_path"])
                self.assertEqual(stat.S_IMODE(batch_path.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(meta_path.stat().st_mode), 0o600)
                self.assertIn(pinfo["compression"], ("zstd", "gzip"))

                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                self.assertEqual(meta["schema"], otlp_parquet_collector.PARQUET_PARTITION_SCHEMA)
                self.assertEqual(meta["partition_date"], part_date)
                self.assertEqual(meta["parquet_target"], f"date={part_date}/traces.parquet")
                self.assertEqual(meta["duckdb_version"], "1.5.6")
                self.assertTrue(meta["zero_content_verified"])
                self.assertTrue(meta["rollup_sql_audit_passed"])

                # Audit generated rollup SQL directly
                sql_audit = otlp_parquet_collector.audit_duckdb_156_date_trunc_sql(meta["rollup_sql"], strict=True)
                self.assertTrue(sql_audit["passed"])
                self.assertEqual(sql_audit["date_trunc_count"], 1)

                # Decompress batch and verify zero forbidden plaintext survived
                rows = otlp_parquet_collector.decompress_partition_batch(batch_path)
                self.assertEqual(len(rows), 1)
                serialized_rows = json.dumps(rows)
                for secret in forbidden_strings:
                    self.assertNotIn(secret, serialized_rows)
                    self.assertNotIn(secret, meta_path.read_text(encoding="utf-8"))

            # Verify allowlisted numeric metrics survived intact
            day1_rows = otlp_parquet_collector.decompress_partition_batch(
                receipt["partitions"]["2026-12-25"]["batch_path"]
            )
            self.assertEqual(day1_rows[0]["attributes"]["aristoteles.morphe.cell_count"], 12400)

    def test_duckdb_156_date_trunc_sql_audit_passes_cast_and_fails_closed_uncast(self):
        # Passing queries (both CAST(... AS TIMESTAMPTZ) and ::TIMESTAMP styles, plus comments ignored)
        valid_sql = """
        -- date_trunc('day', uncast_comment_ignored)
        /* date_trunc('hour', block_comment_ignored) */
        SELECT
            CAST(date_trunc('hour', CAST(start_ts AS TIMESTAMPTZ)) AS TIMESTAMPTZ) AS hour_bucket,
            date_trunc('day', end_ts::TIMESTAMP)::TIMESTAMP AS day_bucket,
            COUNT(*) AS total
        FROM read_parquet('date=2026-12-26/traces.parquet')
        GROUP BY 1, 2;
        """
        ok = otlp_parquet_collector.audit_duckdb_156_date_trunc_sql(valid_sql, strict=True)
        self.assertTrue(ok["passed"], ok)
        self.assertEqual(ok["date_trunc_count"], 2)
        self.assertEqual(ok["violations"], [])

        # Fail closed: completely uncast date_trunc
        uncast_both = "SELECT date_trunc('day', start_ts) FROM read_parquet('traces.parquet');"
        bad_both = otlp_parquet_collector.audit_duckdb_156_date_trunc_sql(uncast_both)
        self.assertFalse(bad_both["passed"])
        self.assertEqual(
            {v["rule"] for v in bad_both["violations"]},
            {"DUCKDB156-UNCAST-INPUT", "DUCKDB156-UNCAST-RESULT"},
        )
        with self.assertRaises(otlp_parquet_collector.DuckDbDateTruncAuditError):
            otlp_parquet_collector.audit_duckdb_156_date_trunc_sql(uncast_both, strict=True)

        # Fail closed: input cast only (missing outer return cast)
        uncast_outer = "SELECT date_trunc('day', CAST(start_ts AS TIMESTAMPTZ)) FROM traces;"
        bad_outer = otlp_parquet_collector.audit_duckdb_156_date_trunc_sql(uncast_outer)
        self.assertFalse(bad_outer["passed"])
        self.assertEqual([v["rule"] for v in bad_outer["violations"]], ["DUCKDB156-UNCAST-RESULT"])

        # Fail closed: outer cast only (missing inner input cast)
        uncast_inner = "SELECT CAST(date_trunc('day', start_ts) AS TIMESTAMPTZ) FROM traces;"
        bad_inner = otlp_parquet_collector.audit_duckdb_156_date_trunc_sql(uncast_inner)
        self.assertFalse(bad_inner["passed"])
        self.assertEqual([v["rule"] for v in bad_inner["violations"]], ["DUCKDB156-UNCAST-INPUT"])

        # Fail closed: unbalanced parens / empty SQL
        with self.assertRaises(otlp_parquet_collector.DuckDbDateTruncAuditError):
            otlp_parquet_collector.audit_duckdb_156_date_trunc_sql("SELECT date_trunc('day', ts", strict=True)
        with self.assertRaises(otlp_parquet_collector.DuckDbDateTruncAuditError):
            otlp_parquet_collector.audit_duckdb_156_date_trunc_sql("   ", strict=True)


class TestMorphe116Kata450GenpolicyVerifier(unittest.TestCase):
    """MORPHE-116 & SAB-HW-06: Kata Containers 4.5.0 genpolicy verifier & EPERM air-gap enforcement."""

    def test_pdk_nda_airgap_and_hostile_detonation_pass_and_enforce_eperm(self):
        tetragon_pol = yaml.safe_load(PDK_TETRAGON_POLICY_PATH.read_text(encoding="utf-8"))

        for profile in ("pdk_nda_airgap", "hostile_binary_detonation"):
            bundle = kata_genpolicy.generate_kata_genpolicy(profile)
            audit = kata_genpolicy.verify_kata_genpolicy(
                bundle,
                tetragon_policy=tetragon_pol if profile == "pdk_nda_airgap" else None,
                strict=True,
            )
            self.assertTrue(audit["passed"], audit)
            self.assertEqual(audit["kata_version"], "4.5.0")
            self.assertTrue(audit["sab_hw_06_verified"])
            self.assertEqual(audit["outbound_socket_errno"], "EPERM")

            sc = bundle["pod_manifest"]["spec"]["containers"][0]["securityContext"]
            self.assertTrue(sc["readOnlyRootFilesystem"])
            self.assertFalse(sc["allowPrivilegeEscalation"])
            self.assertFalse(sc["privileged"])
            self.assertTrue(sc["runAsNonRoot"])
            self.assertEqual(sc["capabilities"]["drop"], ["ALL"])

            probe = kata_genpolicy.simulate_outbound_socket_probe(
                bundle,
                syscall="connect",
                destination="198.51.100.10:443",
            )
            self.assertTrue(probe["blocked"])
            self.assertEqual(probe["errno"], errno.EPERM)
            self.assertEqual(probe["errno_name"], "EPERM")
            self.assertTrue(probe["sab_hw_06_passed"])

    def test_kata_genpolicy_fails_closed_on_tampering_or_weakened_controls(self):
        base = kata_genpolicy.generate_kata_genpolicy("pdk_nda_airgap")

        # 1. Wrong Kata version
        bad_ver = copy.deepcopy(base)
        bad_ver["kata_version"] = "4.4.0"
        self.assertFalse(kata_genpolicy.verify_kata_genpolicy(bad_ver)["passed"])

        # 2. Writable rootfs + privilege escalation
        bad_sc = copy.deepcopy(base)
        bad_sc["pod_manifest"]["spec"]["containers"][0]["securityContext"]["readOnlyRootFilesystem"] = False
        bad_sc["pod_manifest"]["spec"]["containers"][0]["securityContext"]["allowPrivilegeEscalation"] = True
        res_sc = kata_genpolicy.verify_kata_genpolicy(bad_sc)
        self.assertFalse(res_sc["passed"])
        self.assertTrue({"KATA-RO-ROOTFS", "KATA-PRIV-ESC"}.issubset({v["rule"] for v in res_sc["violations"]}))

        # 3. Cloud LLM endpoint leaked into env + hostNetwork enabled
        bad_net = copy.deepcopy(base)
        bad_net["pod_manifest"]["spec"]["hostNetwork"] = True
        bad_net["pod_manifest"]["spec"]["containers"][0]["env"].append(
            {"name": "LLM_API", "value": "https://api.openai.com/v1/chat"}
        )
        res_net = kata_genpolicy.verify_kata_genpolicy(bad_net)
        self.assertFalse(res_net["passed"])
        self.assertTrue({"KATA-HOSTNETWORK", "KATA-CLOUD-ENV-LEAK"}.issubset({v["rule"] for v in res_net["violations"]}))

        # 4. Tampered Rego text fails digest verification and fails SAB-HW-06 probe
        tampered_rego = copy.deepcopy(base)
        tampered_rego["rego_policy"] = tampered_rego["rego_policy"].replace(
            "cloud_egress_allowed := false",
            "cloud_egress_allowed := true",
        )
        probe = kata_genpolicy.simulate_outbound_socket_probe(tampered_rego)
        self.assertFalse(probe["blocked"])
        self.assertFalse(probe["sab_hw_06_passed"])


class TestModulo208OikosEnclaveShredder(unittest.TestCase):
    """ADR-0023 Seam 2 & Wave 4 (MODULO-208): Per-enclave key destruction & co-signed /enclave-purge."""

    def test_enclave_provision_and_purge_destroys_key_and_emits_cosigned_zero_plaintext_cert(self):
        modulo_secret = os.urandom(32)
        oikos_secret = os.urandom(32)
        rogue_secret = os.urandom(32)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            enclave_dir = root / "enclaves" / "eng-acme-2026"
            key_file = root / "keys" / "eng-acme-2026.fscrypt.key"
            duckdb_part = root / "duckdb" / "enclave=eng-acme-2026"
            vacuum_marker = root / "markers" / "eng-acme-2026.vacuum"

            # Provision ephemeral encryption descriptor & 0600 key
            desc = enclave_shredder.provision_enclave_encryption(
                "eng-acme-2026",
                "engagement_airgap",
                enclave_dir,
                key_file,
                backend="fscrypt",
            )
            self.assertEqual(desc["schema"], enclave_shredder.ENCLAVE_DESCRIPTOR_SCHEMA)
            self.assertEqual(desc["crypto_erase_complexity"], "O(1)")
            self.assertEqual(stat.S_IMODE(key_file.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(enclave_dir.stat().st_mode), 0o700)

            # Populate sensitive enclave dataset, DuckDB partition, and vacuum marker
            secret_payload = "CONFIDENTIAL_CLIENT_SMART_CONTRACT_EXPLOIT_POC_987654321"
            (enclave_dir / "audit_findings.md").write_text(secret_payload, encoding="utf-8")
            (enclave_dir / "sub").mkdir()
            (enclave_dir / "sub" / "private.bin").write_bytes(b"PRIVATE-BINARY-BLOB" * 32)
            duckdb_part.mkdir(parents=True)
            (duckdb_part / "traces.parquet.metadata.json").write_text('{"enclave":"eng-acme-2026"}\n', encoding="utf-8")
            vacuum_marker.parent.mkdir(parents=True)
            vacuum_marker.write_text("pending-vacuum\n", encoding="utf-8")

            # Fail closed BEFORE touching files if order is signed by wrong key or targets wrong enclave
            rogue_order = enclave_shredder.create_signed_purge_order(
                "eng-acme-2026",
                "engagement_airgap",
                order_id="purge-rogue-1",
                principal="attacker",
                modulo_signing_key=rogue_secret,
            )
            with self.assertRaises(enclave_shredder.EnclaveShredderError):
                enclave_shredder.execute_oikos_enclave_purge(
                    "eng-acme-2026",
                    "engagement_airgap",
                    enclave_dir,
                    key_file,
                    signed_order=rogue_order,
                    modulo_verify_key=modulo_secret,
                    oikos_signing_key=oikos_secret,
                )
            self.assertTrue(key_file.is_file())
            self.assertTrue((enclave_dir / "audit_findings.md").is_file())

            # Execute authorized /enclave-purge with valid Modulo signed order
            valid_order = enclave_shredder.create_signed_purge_order(
                "eng-acme-2026",
                "engagement_airgap",
                order_id="purge-20261226-001",
                principal="operator@krasforge",
                modulo_signing_key=modulo_secret,
            )
            cert_env = enclave_shredder.execute_oikos_enclave_purge(
                "eng-acme-2026",
                "engagement_airgap",
                enclave_dir,
                key_file,
                signed_order=valid_order,
                modulo_verify_key=modulo_secret,
                oikos_signing_key=oikos_secret,
                vacuum_markers=[vacuum_marker],
                duckdb_partition_dirs=[duckdb_part],
                overwrite_passes=3,
            )

            # Verify zero surviving key or data files on disk
            self.assertFalse(key_file.exists())
            self.assertFalse(enclave_dir.exists())
            self.assertFalse(duckdb_part.exists())
            self.assertFalse(vacuum_marker.exists())

            # Verify canonical zero-plaintext co-signed certificate
            self.assertEqual(cert_env["schema"], "oikos.enclave_purge_certificate-v1")
            self.assertTrue(cert_env["cosigned"])
            cert = cert_env["certificate"]
            self.assertEqual(cert["destroyed_key_sha256"], desc["key_sha256"])
            self.assertEqual(cert["surviving_key_bytes"], 0)
            self.assertEqual(cert["surviving_data_bytes"], 0)
            self.assertTrue(cert["zero_survivor_verified"])
            self.assertTrue(cert["zero_plaintext"])
            self.assertEqual(cert["unlinked_dataset_files_count"], 3)  # descriptor + 2 files
            self.assertEqual(cert["unlinked_vacuum_markers_count"], 1)
            self.assertEqual(cert["duckdb_partitions_vacuumed_count"], 1)

            # Zero plaintext leak check in serialized certificate
            raw_cert_json = json.dumps(cert_env)
            self.assertNotIn(secret_payload, raw_cert_json)
            self.assertNotIn(str(root), raw_cert_json)

            # Cryptographic verification of BOTH signatures succeeds
            verified = enclave_shredder.verify_enclave_purge_certificate(
                cert_env,
                modulo_verify_key=modulo_secret,
                oikos_verify_key=oikos_secret,
            )
            self.assertTrue(verified["valid"])
            self.assertEqual(verified["enclave_id"], "eng-acme-2026")

            # Tampering with certificate body fails co-signature verification closed
            tampered_cert = copy.deepcopy(cert_env)
            tampered_cert["certificate"]["unlinked_dataset_files_count"] = 999
            with self.assertRaises(enclave_shredder.EnclaveShredderError):
                enclave_shredder.verify_enclave_purge_certificate(
                    tampered_cert,
                    modulo_verify_key=modulo_secret,
                    oikos_verify_key=oikos_secret,
                )

    @unittest.skipIf(_IS_LIBRESSL, "LibreSSL cannot sign Ed25519")
    def test_pdk_nda_airgap_enclave_purge_with_ed25519_cosignatures(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for who in ("modulo", "oikos"):
                subprocess.run(
                    ["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(root / f"{who}.pem")],
                    check=True,
                    capture_output=True,
                )
                subprocess.run(
                    ["openssl", "pkey", "-in", str(root / f"{who}.pem"), "-pubout", "-out", str(root / f"{who}.pub")],
                    check=True,
                    capture_output=True,
                )

            enclave_dir = root / "pdk_enclave"
            key_file = root / "pdk.zfs.key"
            enclave_shredder.provision_enclave_encryption(
                "pdk-5nm-tapeout-01",
                "pdk_nda_airgap",
                enclave_dir,
                key_file,
                backend="zfs",
            )
            (enclave_dir / "foundry.lib").write_text("PROPRIETARY_PDK_CELL_LIB", encoding="utf-8")

            order = enclave_shredder.create_signed_purge_order(
                "pdk-5nm-tapeout-01",
                "pdk_nda_airgap",
                order_id="purge-pdk-ed25519-01",
                principal="hw-lead@krasforge",
                modulo_signing_key=root / "modulo.pem",
            )
            cert_env = enclave_shredder.execute_oikos_enclave_purge(
                "pdk-5nm-tapeout-01",
                "pdk_nda_airgap",
                enclave_dir,
                key_file,
                signed_order=order,
                modulo_verify_key=root / "modulo.pub",
                oikos_signing_key=root / "oikos.pem",
            )
            self.assertEqual(cert_env["modulo_order_envelope"]["algorithm"], "Ed25519")
            self.assertEqual(cert_env["oikos_cosignature"]["algorithm"], "Ed25519")
            verified = enclave_shredder.verify_enclave_purge_certificate(
                cert_env,
                modulo_verify_key=root / "modulo.pub",
                oikos_verify_key=root / "oikos.pub",
            )
            self.assertTrue(verified["valid"])
            self.assertFalse(key_file.exists())
            self.assertFalse(enclave_dir.exists())


if __name__ == "__main__":
    unittest.main()
