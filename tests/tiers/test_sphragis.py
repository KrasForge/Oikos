"""Sphragis (OIKOS-205) unit & sabotage tests: offline media audit and trusted_keys.json ring."""
import hashlib
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "ops"))
from lib import profile, signed, sphragis  # noqa: E402


def _make_cert(cert_path, key_path, *, days=365, cn="oikos-break-glass"):
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-subj", f"/CN={cn}", "-days", str(days),
            "-keyout", str(key_path), "-out", str(cert_path),
        ],
        check=True,
        capture_output=True,
    )


def _write_manifest(media_root):
    lines = []
    for file_path in sorted(media_root.rglob("*")):
        if not file_path.is_file() or file_path.name in sphragis.MANIFEST_NAMES:
            continue
        digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
        rel = file_path.relative_to(media_root).as_posix()
        lines.append(f"{digest}  {rel}")
    (media_root / "MANIFEST.sha256").write_text("\n".join(lines) + "\n")


def _build_valid_media(media_root, *, cert_days=365):
    (media_root / "certs").mkdir(parents=True)
    (media_root / "openbao").mkdir(parents=True)
    _make_cert(media_root / "certs/break-glass-owner.crt", media_root / "certs/break-glass-owner.key", days=cert_days)

    if shutil.which("age-keygen"):
        subprocess.run(["age-keygen", "-o", str(media_root / "age.key")], check=True, capture_output=True)
    else:
        pub = "age1" + ("q" * 58)
        sec = "AGE-SECRET-" + "KEY-1" + ("Q" * 58)
        (media_root / "age.key").write_text(f"# public key: {pub}\n{sec}\n")

    (media_root / "openbao/cnpg-encryption.age").write_text("ciphertext-cnpg-key\n")
    (media_root / "openbao/volsync-noesis.age").write_text("ciphertext-volsync-noesis\n")
    (media_root / "openbao/offsite-encryption.age").write_text("ciphertext-offsite-key\n")
    _write_manifest(media_root)


class SphragisVerifyMedia(unittest.TestCase):
    def test_valid_media_passes_strictly_readonly(self):
        with tempfile.TemporaryDirectory() as work:
            media = pathlib.Path(work) / "media"
            _build_valid_media(media, cert_days=365)
            before_files = sorted(p.relative_to(media).as_posix() for p in media.rglob("*"))

            # Lock down media read-only to prove verify-media never writes to media.
            for p in sorted(media.rglob("*"), reverse=True):
                os.chmod(p, stat.S_IRUSR | stat.S_IXUSR if p.is_dir() else stat.S_IRUSR)
            os.chmod(media, stat.S_IRUSR | stat.S_IXUSR)
            try:
                report = sphragis.verify_media(media, min_days=90)
                self.assertTrue(report["verified"], report)
                self.assertTrue(report["checks"]["manifest"]["ok"])
                self.assertTrue(report["checks"]["certificates"]["ok"])
                self.assertTrue(report["checks"]["openbao_backup_keys"]["ok"])
                if shutil.which("age"):
                    self.assertEqual(report["checks"]["age_key"]["status"], "ok")
                    self.assertEqual(report["checks"]["age_key"]["checked"], 1)
                self.assertEqual(sorted(p.relative_to(media).as_posix() for p in media.rglob("*")), before_files)

                # CLI path also succeeds and outputs valid JSON
                proc = subprocess.run(
                    [str(ROOT / "ops/oikosctl"), "sphragis", "verify-media", str(media), "--min-days", "90", "--json"],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                parsed = json.loads(proc.stdout)
                self.assertTrue(parsed["verified"])
            finally:
                os.chmod(media, stat.S_IRWXU)
                for p in sorted(media.rglob("*")):
                    os.chmod(p, stat.S_IRWXU if p.is_dir() else stat.S_IRUSR | stat.S_IWUSR)

    def test_sabotage_corrupted_sha256_fails_closed(self):
        with tempfile.TemporaryDirectory() as work:
            media = pathlib.Path(work) / "media"
            _build_valid_media(media)
            target = media / "openbao/cnpg-encryption.age"
            target.write_text(target.read_text() + "X")  # 1-byte tamper without updating manifest
            report = sphragis.verify_media(media, min_days=90)
            self.assertFalse(report["verified"])
            self.assertFalse(report["checks"]["manifest"]["ok"])
            self.assertTrue(any("sha256 mismatch" in e for e in report["checks"]["manifest"]["errors"]))

    def test_sabotage_near_expiry_certificate_fails_closed(self):
        with tempfile.TemporaryDirectory() as work:
            media = pathlib.Path(work) / "media"
            _build_valid_media(media, cert_days=15)
            report = sphragis.verify_media(media, min_days=90)
            self.assertFalse(report["verified"])
            self.assertFalse(report["checks"]["certificates"]["ok"])
            self.assertTrue(any("expires in" in e for e in report["checks"]["certificates"]["errors"]))
            # Lowering min_days below 15 passes
            self.assertTrue(sphragis.verify_media(media, min_days=5)["verified"])

    def test_sabotage_missing_openbao_backup_keys_fails_closed(self):
        for artifact in ("openbao/cnpg-encryption.age", "openbao/volsync-noesis.age", "openbao/offsite-encryption.age"):
            with tempfile.TemporaryDirectory() as work:
                media = pathlib.Path(work) / "media"
                _build_valid_media(media)
                (media / artifact).unlink()
                _write_manifest(media)
                report = sphragis.verify_media(media, min_days=90)
                self.assertFalse(report["verified"], artifact)
                self.assertFalse(report["checks"]["openbao_backup_keys"]["ok"], artifact)

    @unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"), "requires age and age-keygen")
    def test_sabotage_mismatched_age_key_fails_closed(self):
        with tempfile.TemporaryDirectory() as work:
            media = pathlib.Path(work) / "media"
            _build_valid_media(media)
            # Replace public key header with a different age keypair's public key
            other = pathlib.Path(work) / "other.key"
            subprocess.run(["age-keygen", "-o", str(other)], check=True, capture_output=True)
            other_pub = sphragis.AGE_PUBLIC_RE.search(other.read_text()).group(1)
            broken = sphragis.AGE_PUBLIC_RE.sub(f"# public key: {other_pub}", (media / "age.key").read_text())
            (media / "age.key").write_text(broken)
            _write_manifest(media)
            report = sphragis.verify_media(media, min_days=90)
            self.assertFalse(report["verified"])
            self.assertFalse(report["checks"]["age_key"]["ok"])


@unittest.skipIf("LibreSSL" in subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout, "LibreSSL cannot sign with Ed25519")
class SphragisTrustedKeysRing(unittest.TestCase):
    def setUp(self):
        self.work = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("active", "retired", "revoked", "rogue"):
            subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", self.work / f"{name}.pem"], check=True)
            subprocess.run(["openssl", "pkey", "-in", self.work / f"{name}.pem", "-pubout", "-out", self.work / f"{name}.pub"], check=True)
        self.ring_file = self.work / "trusted_keys.json"
        ring = sphragis.build_trusted_keys([
            {"public_key_pem": (self.work / "active.pub").read_text(), "status": "active"},
            {"public_key_pem": (self.work / "retired.pub").read_text(), "status": "retired", "retired_valid_until": "2026-12-01T00:00:00Z"},
            {"public_key_pem": (self.work / "revoked.pub").read_text(), "status": "revoked"},
        ])
        self.ring_file.write_text(json.dumps(ring, indent=2) + "\n")

    def _signoff(self, key_name, decided_at):
        fields = {
            "receipt_id": "rcpt-42",
            "card_id": "card-42",
            "card_revision": "1",
            "source": "oikos",
            "kind": "agent_proposal",
            "external_id": "oikos.capacity-tune",
            "artifact_sha256": "a" * 64,
            "artifact_checked": "upstream",
            "outcome": "APPROVED",
            "principal": "https://modulo.localhost/sso|owner",
            "rationale": "approved",
            "decided_at": decided_at,
        }
        return signed.sign_signoff(fields, self.work / f"{key_name}.pem")

    def test_active_key_and_prerotation_retired_key_verify(self):
        # Active key signs after rotation date -> valid
        active_env = self._signoff("active", "2026-12-25T12:00:00Z")
        res = signed.approval(active_env, self.ring_file, "oikos.capacity-tune", "a" * 64, now="2026-12-25T12:05:00Z")
        self.assertEqual(res["outcome"], "APPROVED")

        # Pre-rotation receipt signed by retired key BEFORE retired_valid_until still verifies AFTER retirement!
        pre_env = self._signoff("retired", "2026-11-30T23:59:59Z")
        res_pre = signed.approval(pre_env, self.ring_file, "oikos.capacity-tune", "a" * 64, now="2026-12-25T12:05:00Z")
        self.assertEqual(res_pre["outcome"], "APPROVED")

        # Same for ReceiptEnvelope (dr-drill receipt) signed pre-rotation
        pre_receipt = {"schema": "receipt.v1.json", "finished": "2026-11-15T04:00:00Z", "verified": True}
        env_pre_rcpt = signed.sign_receipt_envelope(pre_receipt, self.work / "retired.pem")
        self.assertEqual(json.loads(signed.opened(env_pre_rcpt, self.ring_file, now="2026-12-25T12:05:00Z"))["verified"], True)

    def test_sabotage_post_retirement_signature_fails_closed(self):
        # Retired key signing AFTER retired_valid_until MUST fail closed
        post_env = self._signoff("retired", "2026-12-01T00:00:01Z")
        with self.assertRaisesRegex(profile.Refused, "retired"):
            signed.approval(post_env, self.ring_file, "oikos.capacity-tune", "a" * 64, now="2026-12-25T12:05:00Z")

        # Retired key signing a ReceiptEnvelope after retirement MUST fail closed
        post_receipt = {"schema": "receipt.v1.json", "finished": "2026-12-02T00:00:00Z", "verified": True}
        env_post_rcpt = signed.sign_receipt_envelope(post_receipt, self.work / "retired.pem")
        with self.assertRaisesRegex(profile.Refused, "retired"):
            signed.opened(env_post_rcpt, self.ring_file, now="2026-12-25T12:05:00Z")

        # Unstamped statement signed by retired key after retirement MUST fail closed
        unstamped = signed.sign('{"plain": true}', self.work / "retired.pem")
        with self.assertRaisesRegex(profile.Refused, "retired"):
            signed.opened(unstamped, self.ring_file, now="2026-12-25T12:05:00Z")

    def test_sabotage_revoked_rogue_and_mismatched_ring_fail_closed(self):
        revoked_env = self._signoff("revoked", "2026-10-01T00:00:00Z")
        with self.assertRaisesRegex(profile.Refused, "revoked"):
            signed.approval(revoked_env, self.ring_file, "oikos.capacity-tune", "a" * 64)

        rogue_env = self._signoff("rogue", "2026-12-25T00:00:00Z")
        with self.assertRaisesRegex(profile.Refused, "another key"):
            signed.approval(rogue_env, self.ring_file, "oikos.capacity-tune", "a" * 64)

        # Tampered key_id in trusted_keys.json fails closed
        bad_ring = json.loads(self.ring_file.read_text())
        bad_ring["keys"][0]["key_id"] = "0" * 64
        with self.assertRaisesRegex(profile.Refused, "key_id mismatch"):
            sphragis.load_trusted_keys(bad_ring)


def _gen_ed25519(work, name):
    priv = work / f"{name}.pem"
    pub = work / f"{name}.pub"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(priv)], check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, capture_output=True)
    return priv, pub, sphragis.pem_key_id(pub.read_text())


def _gen_age_public(work, idx):
    if shutil.which("age-keygen"):
        keyfile = work / f"age-{idx}.key"
        subprocess.run(["age-keygen", "-o", str(keyfile)], check=True, capture_output=True)
        return sphragis.AGE_PUBLIC_RE.search(keyfile.read_text()).group(1)
    # Deterministic bech32-like public placeholder without high-entropy secret patterns.
    alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    return "age1" + (alphabet[idx % len(alphabet)] * 58)


def _make_stub_proofs(work, *, passing=True):
    proofs_dir = work / "proofs"
    proofs_dir.mkdir(parents=True, exist_ok=True)
    script = proofs_dir / "prove.py"
    if passing:
        script.write_text(
            "import sys\n"
            "print('proven  dark_mesh')\n"
            "print('proven  edge_opa')\n"
            "sys.exit(0)\n"
        )
    else:
        script.write_text(
            "import sys\n"
            "print('FAILED  dark_mesh')\n"
            "print('        synthetic counterexample')\n"
            "sys.exit(1)\n"
        )
    return work


@unittest.skipIf("LibreSSL" in subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout, "LibreSSL cannot sign with Ed25519")
class RotateTrustWorkflow(unittest.TestCase):
    def test_receipt_keys_append_only_rollover_and_cli(self):
        with tempfile.TemporaryDirectory() as work_dir:
            work = pathlib.Path(work_dir)
            priv1, pub1, kid1 = _gen_ed25519(work, "key1")
            priv2, pub2, kid2 = _gen_ed25519(work, "key2")
            ring_file = work / "trusted_keys.json"
            ring_file.write_text(json.dumps(sphragis.build_trusted_keys([
                {"public_key_pem": pub1.read_text(), "status": "active"},
            ]), indent=2) + "\n")

            # Sign a pre-rotation receipt with key1 before retirement cutoff.
            pre_receipt = {"schema": "receipt.v1.json", "finished": "2026-12-25T11:59:59Z", "verified": True}
            pre_env = signed.sign_receipt_envelope(pre_receipt, priv1)

            # Dry-run validates and emits audit receipt without modifying trusted_keys.json.
            before_text = ring_file.read_text()
            dry_proc = subprocess.run(
                [
                    str(ROOT / "ops/oikosctl"), "rotate-trust",
                    "--scope", "receipt-keys",
                    "--trusted-keys", str(ring_file),
                    "--new-key-id", kid2,
                    "--new-public-key-file", str(pub2),
                    "--retire-key-id", kid1,
                    "--retired-valid-until", "2026-12-25T12:00:00Z",
                    "--dry-run", "--json",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(dry_proc.returncode, 0, dry_proc.stderr)
            dry_receipt = json.loads(dry_proc.stdout)
            self.assertEqual(dry_receipt["schema"], sphragis.ROTATION_REPORT_SCHEMA)
            self.assertTrue(dry_receipt["ok"])
            self.assertTrue(dry_receipt["dry_run"])
            self.assertFalse(dry_receipt["checks"]["receipt_keys"]["written"])
            self.assertEqual(ring_file.read_text(), before_text)

            # Real rollover via CLI writes append-only ring and returns oikos.trust-rotation.v1 receipt.
            proc = subprocess.run(
                [
                    str(ROOT / "ops/oikosctl"), "rotate-trust",
                    "--scope", "receipt-keys",
                    "--trusted-keys", str(ring_file),
                    "--new-key-id", kid2,
                    "--new-public-key-file", str(pub2),
                    "--retire-key-id", kid1,
                    "--retired-valid-until", "2026-12-25T12:00:00Z",
                    "--json",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            receipt = json.loads(proc.stdout)
            self.assertEqual(receipt["schema"], "oikos.trust-rotation.v1")
            self.assertEqual(receipt["scope"], "receipt-keys")
            self.assertTrue(receipt["ok"])
            self.assertTrue(receipt["checks"]["receipt_keys"]["append_only"])
            self.assertTrue(receipt["checks"]["receipt_keys"]["written"])
            self.assertEqual(receipt["checks"]["receipt_keys"]["previous_count"], 1)
            self.assertEqual(receipt["checks"]["receipt_keys"]["new_count"], 2)

            # Historical key1 is NEVER deleted; status transitioned to retired with explicit UTC cutoff.
            ring = sphragis.load_trusted_keys(ring_file)
            self.assertEqual(set(ring), {kid1, kid2})
            self.assertEqual(ring[kid1]["status"], "retired")
            self.assertEqual(ring[kid1]["retired_valid_until"], "2026-12-25T12:00:00Z")
            self.assertEqual(ring[kid2]["status"], "active")

            # Pre-rotation receipt signed by retired key1 still verifies AFTER rotation.
            opened_pre = json.loads(signed.opened(pre_env, ring_file, now="2026-12-26T00:00:00Z"))
            self.assertTrue(opened_pre["verified"])

            # Post-retirement receipt signed by retired key1 MUST fail closed.
            post_receipt = {"schema": "receipt.v1.json", "finished": "2026-12-25T12:00:01Z", "verified": True}
            post_env = signed.sign_receipt_envelope(post_receipt, priv1)
            with self.assertRaisesRegex(profile.Refused, "retired"):
                signed.opened(post_env, ring_file, now="2026-12-26T00:00:00Z")

            # New receipt signed by active key2 verifies cleanly.
            new_receipt = {"schema": "receipt.v1.json", "finished": "2026-12-25T12:05:00Z", "verified": True}
            new_env = signed.sign_receipt_envelope(new_receipt, priv2)
            self.assertTrue(json.loads(signed.opened(new_env, ring_file, now="2026-12-26T00:00:00Z"))["verified"])

    def test_receipt_keys_sabotage_cases_fail_closed(self):
        with tempfile.TemporaryDirectory() as work_dir:
            work = pathlib.Path(work_dir)
            _, pub1, kid1 = _gen_ed25519(work, "k1")
            _, pub2, kid2 = _gen_ed25519(work, "k2")
            _, pub_rev, kid_rev = _gen_ed25519(work, "krev")

            # Generate a non-Ed25519 (EC P-256) public key to test algorithm rejection.
            ec_priv = work / "ec.pem"
            ec_pub = work / "ec.pub"
            subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ec_priv)], check=True, capture_output=True)
            subprocess.run(["openssl", "pkey", "-in", str(ec_priv), "-pubout", "-out", str(ec_pub)], check=True, capture_output=True)
            bad_pem = work / "garbage.pub"
            bad_pem.write_text("-----BEGIN PUBLIC KEY-----\nnot-a-key\n-----END PUBLIC KEY-----\n")

            ring_file = work / "trusted_keys.json"
            ring_file.write_text(json.dumps(sphragis.build_trusted_keys([
                {"public_key_pem": pub1.read_text(), "status": "active"},
                {"public_key_pem": pub_rev.read_text(), "status": "revoked"},
            ]), indent=2) + "\n")
            original = ring_file.read_text()

            # Duplicate key_id refused
            with self.assertRaisesRegex(profile.Refused, "duplicate key_id"):
                sphragis.rotate_trust(scope="receipt-keys", trusted_keys=ring_file, new_public_key_file=pub1)

            # Declared --new-key-id mismatch refused
            with self.assertRaisesRegex(profile.Refused, "mismatch"):
                sphragis.rotate_trust(scope="receipt-keys", trusted_keys=ring_file, new_key_id="0" * 64, new_public_key_file=pub2)

            # Missing cutoff when retiring key refused
            with self.assertRaisesRegex(profile.Refused, "retired-valid-until"):
                sphragis.rotate_trust(scope="receipt-keys", trusted_keys=ring_file, new_public_key_file=pub2, retire_key_id=kid1)

            # Naive (non-UTC) cutoff timestamp refused
            with self.assertRaisesRegex(profile.Refused, "timezone"):
                sphragis.rotate_trust(
                    scope="receipt-keys", trusted_keys=ring_file, new_public_key_file=pub2,
                    retire_key_id=kid1, retired_valid_until="2026-12-25T12:00:00",
                )

            # Non-Ed25519 key refused
            with self.assertRaisesRegex(profile.Refused, "Ed25519"):
                sphragis.rotate_trust(scope="receipt-keys", trusted_keys=ring_file, new_public_key_file=ec_pub)

            # Garbage PEM refused
            with self.assertRaisesRegex(profile.Refused, "invalid Ed25519"):
                sphragis.rotate_trust(scope="receipt-keys", trusted_keys=ring_file, new_public_key_file=bad_pem)

            # Unknown retire_key_id refused
            with self.assertRaisesRegex(profile.Refused, "not found"):
                sphragis.rotate_trust(
                    scope="receipt-keys", trusted_keys=ring_file, new_public_key_file=pub2,
                    retire_key_id="f" * 64, retired_valid_until="2026-12-25T12:00:00Z",
                )

            # Retiring an already revoked key refused
            with self.assertRaisesRegex(profile.Refused, "revoked"):
                sphragis.rotate_trust(
                    scope="receipt-keys", trusted_keys=ring_file, new_public_key_file=pub2,
                    retire_key_id=kid_rev, retired_valid_until="2026-12-25T12:00:00Z",
                )

            # Failing --verify-proofs gate prevents writing trusted_keys.json
            bad_proofs_root = _make_stub_proofs(work / "bad_proofs", passing=False)
            failed_receipt = sphragis.rotate_trust(
                scope="receipt-keys", trusted_keys=ring_file, new_key_id=kid2,
                new_public_key_file=pub2, verify_proofs_flag=True, proofs_root=bad_proofs_root,
            )
            self.assertFalse(failed_receipt["ok"])
            self.assertFalse(failed_receipt["proof_verification"]["ok"])
            self.assertFalse(failed_receipt["checks"]["receipt_keys"]["written"])

            # Failing --media gate also prevents writing trusted_keys.json
            bad_media_dir = work / "broken_media"
            _build_valid_media(bad_media_dir)
            (bad_media_dir / "openbao/cnpg-encryption.age").write_text("tampered\n")
            failed_media_receipt = sphragis.rotate_trust(
                scope="receipt-keys", trusted_keys=ring_file, new_key_id=kid2,
                new_public_key_file=pub2, media=bad_media_dir,
            )
            self.assertFalse(failed_media_receipt["ok"])
            self.assertFalse(failed_media_receipt["media_verification"]["verified"])
            self.assertFalse(failed_media_receipt["checks"]["receipt_keys"]["written"])

            # Ring file must be byte-identical after every failed/sabotaged attempt.
            self.assertEqual(ring_file.read_text(), original)

    def test_ca_dual_bundle_overlap_and_proof_gate(self):
        with tempfile.TemporaryDirectory() as work_dir:
            work = pathlib.Path(work_dir)
            old_crt, old_key = work / "old-ca.crt", work / "old-ca.key"
            new_crt, new_key = work / "new-ca.crt", work / "new-ca.key"
            short_crt, short_key = work / "short-ca.crt", work / "short-ca.key"
            _make_cert(old_crt, old_key, days=30, cn="oikos-internal-ca-old")
            _make_cert(new_crt, new_key, days=365, cn="oikos-internal-ca-new")
            _make_cert(short_crt, short_key, days=20, cn="oikos-internal-ca-short")

            overlap = work / "ca-bundle.pem"
            overlap.write_text(old_crt.read_text() + "\n" + new_crt.read_text())
            good_proofs = _make_stub_proofs(work / "good_proofs", passing=True)

            # Valid dual-CA overlap with passing proofs check succeeds.
            receipt = sphragis.rotate_trust(
                scope="ca", ca_bundle=overlap, old_ca=old_crt, new_ca=new_crt,
                min_days=90, verify_proofs_flag=True, proofs_root=good_proofs,
            )
            self.assertEqual(receipt["schema"], "oikos.trust-rotation.v1")
            self.assertTrue(receipt["ok"], receipt)
            self.assertEqual(receipt["checks"]["ca_bundle"]["unique_certificates"], 2)
            self.assertTrue(receipt["checks"]["ca_bundle"]["old_ca_present"])
            self.assertTrue(receipt["checks"]["ca_bundle"]["new_ca_present"])
            self.assertTrue(receipt["proof_verification"]["ok"])
            self.assertEqual(receipt["proof_verification"]["proven"], 2)

            # CLI smoke check on valid dual-CA overlap bundle.
            proc = subprocess.run(
                [
                    str(ROOT / "ops/oikosctl"), "rotate-trust",
                    "--scope", "ca", "--ca-bundle", str(overlap),
                    "--old-ca", str(old_crt), "--new-ca", str(new_crt), "--json",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(json.loads(proc.stdout)["ok"])

            # Sabotage: single-cert bundle (no zero-downtime overlap) fails closed.
            single = work / "single-ca.pem"
            single.write_text(new_crt.read_text())
            bad_single = sphragis.rotate_trust(scope="ca", ca_bundle=single, min_days=90)
            self.assertFalse(bad_single["ok"])
            self.assertTrue(any("at least 2 distinct" in e for e in bad_single["errors"]))

            # Sabotage: duplicate identical cert masquerading as dual bundle fails closed.
            dup = work / "dup-ca.pem"
            dup.write_text(new_crt.read_text() + "\n" + new_crt.read_text())
            bad_dup = sphragis.rotate_trust(scope="ca", ca_bundle=dup, min_days=90)
            self.assertFalse(bad_dup["ok"])
            self.assertTrue(any("duplicate certificate" in e for e in bad_dup["errors"]))

            # Sabotage: new CA expires sooner than min_days fails closed.
            short_overlap = work / "short-bundle.pem"
            short_overlap.write_text(old_crt.read_text() + "\n" + short_crt.read_text())
            bad_horizon = sphragis.rotate_trust(
                scope="ca", ca_bundle=short_overlap, old_ca=old_crt, new_ca=short_crt, min_days=90,
            )
            self.assertFalse(bad_horizon["ok"])
            self.assertTrue(any("expires in" in e for e in bad_horizon["errors"]))

            # Sabotage: expected old CA absent from bundle fails closed.
            missing_old = sphragis.rotate_trust(
                scope="ca", ca_bundle=short_overlap, old_ca=new_crt, new_ca=short_crt, min_days=5,
            )
            self.assertFalse(missing_old["ok"])
            self.assertTrue(any("missing from overlap bundle" in e for e in missing_old["errors"]))

    def test_age_rollover_readonly_with_verify_media_gate(self):
        with tempfile.TemporaryDirectory() as work_dir:
            work = pathlib.Path(work_dir)
            old_pub = _gen_age_public(work, 1)
            new_pub = _gen_age_public(work, 2)
            sops_file = work / "secrets.sops.json"
            sops_doc = {
                "tokens": {"PRAXIS_OPS": "ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]"},
                "sops": {
                    "age": [{"recipient": new_pub, "enc": "-----BEGIN AGE ENCRYPTED FILE-----\n...\n-----END AGE ENCRYPTED FILE-----\n"}],
                    "version": "3.11.0",
                },
            }
            sops_file.write_text(json.dumps(sops_doc, indent=2) + "\n")

            media = work / "media"
            _build_valid_media(media, cert_days=365)
            before_files = sorted(p.relative_to(media).as_posix() for p in media.rglob("*"))

            # Lock down media strictly read-only to prove rotate-trust --scope age never writes to media.
            for p in sorted(media.rglob("*"), reverse=True):
                os.chmod(p, stat.S_IRUSR | stat.S_IXUSR if p.is_dir() else stat.S_IRUSR)
            os.chmod(media, stat.S_IRUSR | stat.S_IXUSR)
            try:
                proc = subprocess.run(
                    [
                        str(ROOT / "ops/oikosctl"), "rotate-trust",
                        "--scope", "age",
                        "--sops-file", str(sops_file),
                        "--recipient", new_pub,
                        "--retire-recipient", old_pub,
                        "--media", str(media),
                        "--json",
                    ],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                receipt = json.loads(proc.stdout)
                self.assertEqual(receipt["schema"], "oikos.trust-rotation.v1")
                self.assertTrue(receipt["ok"], receipt)
                self.assertTrue(receipt["checks"]["age_recipients"]["read_only"])
                self.assertTrue(receipt["media_verification"]["verified"])
                self.assertEqual(sorted(p.relative_to(media).as_posix() for p in media.rglob("*")), before_files)
            finally:
                os.chmod(media, stat.S_IRWXU)
                for p in sorted(media.rglob("*")):
                    os.chmod(p, stat.S_IRWXU if p.is_dir() else stat.S_IRUSR | stat.S_IWUSR)

            # Sabotage: retired recipient still present in SOPS file fails closed.
            sops_doc["sops"]["age"].append({"recipient": old_pub, "enc": "stub"})
            sops_file.write_text(json.dumps(sops_doc, indent=2) + "\n")
            stale = sphragis.rotate_trust(
                scope="age", sops_file=sops_file, recipients=[new_pub], retire_recipients=[old_pub],
            )
            self.assertFalse(stale["ok"])
            self.assertTrue(any("retired age recipient still present" in e for e in stale["errors"]))

            # Sabotage: passing a secret key string as --recipient is refused immediately.
            fake_secret = "AGE-SECRET-" + "KEY-1" + ("Q" * 58)
            with self.assertRaisesRegex(profile.Refused, "public age key"):
                sphragis.rotate_trust(scope="age", sops_file=sops_file, recipients=[fake_secret])

            # Sabotage: tampered media fails the verify-media gate even if SOPS recipients are clean.
            sops_doc["sops"]["age"] = [{"recipient": new_pub, "enc": "stub"}]
            sops_file.write_text(json.dumps(sops_doc, indent=2) + "\n")
            (media / "openbao/offsite-encryption.age").write_text("tampered-bytes\n")
            bad_media = sphragis.rotate_trust(
                scope="age", sops_file=sops_file, recipients=[new_pub], retire_recipients=[old_pub], media=media,
            )
            self.assertFalse(bad_media["ok"])
            self.assertFalse(bad_media["media_verification"]["verified"])

            # Also supports .sops.yaml creation_rules verification read-only
            sops_yaml = work / ".sops.yaml"
            sops_yaml.write_text(f"creation_rules:\n  - path_regex: '.*\\.sops\\.yaml$'\n    age: >-\n      {new_pub}\n")
            yaml_res = sphragis.rotate_trust(
                scope="age", sops_file=sops_yaml, recipients=[new_pub], retire_recipients=[old_pub],
            )
            self.assertTrue(yaml_res["ok"], yaml_res)
            self.assertEqual(yaml_res["checks"]["age_recipients"]["found_recipients"], [new_pub])


if __name__ == "__main__":
    unittest.main()
