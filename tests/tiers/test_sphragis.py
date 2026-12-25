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


if __name__ == "__main__":
    unittest.main()
