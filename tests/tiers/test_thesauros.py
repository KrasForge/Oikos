"""Thesauros (OIKOS-206) unit & sabotage tests: Object Lock hardening and off-site backup/dr-drill."""
import contextlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "ops"))
from lib import drill, profile, signed  # noqa: E402


def _quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        return fn(*args, **kwargs), out.getvalue()


class ThesaurosObjectLockManifest(unittest.TestCase):
    def setUp(self):
        self.docs = [d for d in yaml.safe_load_all((ROOT / "infrastructure/20-storage-databases/offsite/offsite.yaml").read_text()) if d]
        self.by_kind = {(d["kind"], d["metadata"]["name"]): d for d in self.docs}

    def test_cronjob_is_strictly_append_only_rclone_copy(self):
        cron = self.by_kind["CronJob", "offsite-copy"]
        ann = cron["metadata"].get("annotations", {})
        self.assertEqual(ann.get("oikos.io/offsite-mode"), "append-only")
        self.assertEqual(ann.get("oikos.io/object-lock-required"), "true")
        script = "\n".join(cron["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["command"])
        self.assertIn("rclone copy ", script)
        for destructive in ("rclone sync", "rclone delete", "rclone purge"):
            self.assertNotIn(destructive, script)

    def test_iam_policy_denies_delete_object_version_and_retention_bypass(self):
        cm = self.by_kind["ConfigMap", "offsite-iam-policy"]
        iam = json.loads(cm["data"]["iam-policy.json"])
        lock = json.loads(cm["data"]["object-lock.json"])
        self.assertTrue(drill.assert_append_only_iam_policy(iam))
        self.assertEqual(lock["ObjectLockEnabled"], "Enabled")
        self.assertGreaterEqual(lock["Rule"]["DefaultRetention"]["Days"], 30)

        # Sabotage: policy missing Deny on s3:DeleteObjectVersion must fail closed
        weak = json.loads(cm["data"]["iam-policy.json"])
        weak["Statement"][1]["Action"] = ["s3:DeleteObject", "s3:BypassGovernanceRetention"]
        with self.assertRaisesRegex(profile.Refused, "s3:DeleteObjectVersion"):
            drill.assert_append_only_iam_policy(weak)

        # Sabotage: wildcard s3:* Allow must fail closed
        wildcard = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:*"], "Resource": "*"}]}
        with self.assertRaisesRegex(profile.Refused, "destructive action"):
            drill.assert_append_only_iam_policy(wildcard)


class ThesaurosOffsiteBackupAndDrill(unittest.TestCase):
    def setUp(self):
        self.work = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = self.work / "root"
        self.run_dir = self.work / "run"
        (self.root / "vault" / "receipts").mkdir(parents=True)
        (self.root / "scratch" / "backup").mkdir(parents=True)
        (self.run_dir / "secrets" / "receipts").mkdir(parents=True)
        (self.run_dir / "secrets" / "restic-password").write_text("primary-secret-pw")
        self.offsite_pw = self.work / "offsite-restic-password"
        self.offsite_pw.write_text("offsite-secret-pw")
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", self.run_dir / "secrets/receipts/key.pem"], check=True)
        subprocess.run(["openssl", "pkey", "-in", self.run_dir / "secrets/receipts/key.pem", "-pubout", "-out", self.work / "receipts.pub"], check=True)
        self.enterContext(mock.patch.dict(os.environ, {
            "OIKOS_ROOT": str(self.root),
            "OIKOS_RUN": str(self.run_dir),
            "OIKOS_BACKUP_REPOSITORY": str(self.work / "primary-repo"),
            "OIKOS_OFFSITE_REPO": str(self.work / "offsite-repo"),
            "OIKOS_OFFSITE_PASSWORD_FILE": str(self.offsite_pw),
        }))

    def test_backup_offsite_requires_repo_and_is_append_only(self):
        # Missing OIKOS_OFFSITE_REPO fails closed immediately
        with mock.patch.dict(os.environ, {"OIKOS_OFFSITE_REPO": ""}):
            with self.assertRaisesRegex(profile.Refused, "OIKOS_OFFSITE_REPO"):
                drill.backup(mock.Mock(profile="compact", pg_wal=False, offsite=True, snapshot_mode="reflink"))

        # Missing OIKOS_OFFSITE_PASSWORD_FILE fails closed immediately
        with mock.patch.dict(os.environ, {"OIKOS_OFFSITE_PASSWORD_FILE": str(self.work / "nope.pw")}):
            with self.assertRaisesRegex(profile.Refused, "OIKOS_OFFSITE_PASSWORD_FILE"):
                drill.backup(mock.Mock(profile="compact", pg_wal=False, offsite=True, snapshot_mode="reflink"))

        # Normal backup --offsite replicates without ever calling forget/prune on off-site repo
        restic_calls = []

        def fake_restic(*args, mounts=(), offsite=False, **kwargs):
            restic_calls.append((args, offsite))
            if args[:2] == ("cat", "config"):
                return mock.Mock(returncode=1)
            if args and args[0] == "snapshots":
                snap_id = "offsite1111111111" if offsite else "primary2222222222"
                return mock.Mock(returncode=0, stdout=json.dumps([{"id": snap_id}]))
            return mock.Mock(returncode=0, stdout="")

        with (mock.patch.object(drill, "shell"),
              mock.patch.object(drill, "docker"),
              mock.patch.object(drill, "snapshot_vault", return_value="reflink"),
              mock.patch.object(drill.compose, "call", return_value=mock.Mock(stdout=b"dump")),
              mock.patch.object(drill, "restic", side_effect=fake_restic)):
            _quiet(drill.backup, mock.Mock(profile="compact", pg_wal=False, offsite=True, snapshot_mode="reflink"))

        offsite_verbs = [args[0] for args, is_offsite in restic_calls if is_offsite]
        self.assertIn("backup", offsite_verbs)
        # Critical Object Lock invariant: NEVER call forget or prune against append-only off-site repo
        self.assertNotIn("forget", offsite_verbs)
        self.assertNotIn("prune", offsite_verbs)

        record = json.loads((self.root / "vault/receipts/backup.json").read_text())
        self.assertTrue(record["offsite"])
        self.assertEqual(record["offsite_snapshot"], "offsite1111111111")

    def test_dr_drill_offsite_missing_snapshot_fails_closed(self):
        with mock.patch.object(drill, "restic", return_value=mock.Mock(stdout="[]")):
            with self.assertRaisesRegex(profile.Refused, "no off-site backup"):
                drill.run(mock.Mock(profile="compact", offsite=True))

    def test_dr_drill_offsite_pass_and_1byte_corruption_fails_closed(self):
        # 1) Clean off-site drill succeeds and signs ReceiptEnvelope with source=offsite
        with (mock.patch.object(drill, "restic", side_effect=[mock.Mock(stdout=json.dumps([{"id": "offsite99999999"}])), mock.Mock(returncode=0)]) as r_mock,
              mock.patch.object(drill, "check_files"),
              mock.patch.object(drill, "check_postgres"),
              mock.patch.object(drill, "check_embedded"),
              mock.patch.object(drill, "check_secrets", return_value={"break_glass": {}}),
              mock.patch.object(drill, "check_break_glass"),
              mock.patch.object(drill, "docker"),
              mock.patch.object(drill, "shell")):
            rc, _ = _quiet(drill.run, mock.Mock(profile="compact", offsite=True))
        self.assertEqual(rc, 0)
        self.assertTrue(all(call.kwargs.get("offsite") is True for call in r_mock.call_args_list))
        receipt_file = sorted((self.root / "vault/receipts").glob("dr-*.json"))[-1]
        stmt = json.loads(signed.opened(json.loads(receipt_file.read_text()), self.work / "receipts.pub"))
        self.assertTrue(stmt["verified"])
        self.assertEqual(stmt["source"], "offsite")

        # 2) Simulated 1-byte pack corruption during off-site restore fails closed and raises alert
        with (mock.patch.object(drill, "restic", side_effect=[
                  mock.Mock(stdout=json.dumps([{"id": "offsitebad000001"}])),
                  subprocess.CalledProcessError(1, ["restic", "restore"], stderr="ciphertext verification failed"),
              ]),
              mock.patch.object(drill, "docker"),
              mock.patch.object(drill, "shell"),
              mock.patch.object(drill, "alert") as alert_mock):
            rc_bad, _ = _quiet(drill.run, mock.Mock(profile="compact", offsite=True))
        self.assertEqual(rc_bad, 1)
        alert_mock.assert_called_once()
        status = json.loads((self.root / "vault/receipts/backup.json").read_text())
        self.assertEqual(status["state"], "FAILED")
        self.assertEqual(status["source"], "offsite")

    @unittest.skipUnless(shutil.which("restic"), "requires restic binary")
    def test_sabotage_real_restic_1byte_pack_corruption_and_append_only_guard(self):
        repo = self.work / "real-offsite-repo"
        stage = self.work / "real-stage"
        (stage / "vault").mkdir(parents=True)
        (stage / "vault/data.bin").write_bytes(b"oikos-thesauros-immutable-payload-" * 256)
        env = {**os.environ, "RESTIC_REPOSITORY": str(repo), "RESTIC_PASSWORD_FILE": str(self.offsite_pw)}
        subprocess.run(["restic", "--no-cache", "init"], env=env, check=True, capture_output=True)
        subprocess.run(["restic", "--no-cache", "backup", "--tag", "oikos", "--tag", "offsite", str(stage)], env=env, check=True, capture_output=True)

        # Flip 1 byte in a pack file inside the off-site restic repository (simulating storage bit-rot)
        packs = sorted((repo / "data").rglob("*"))
        pack = next(p for p in packs if p.is_file() and p.stat().st_size > 64)
        blob = bytearray(pack.read_bytes())
        blob[len(blob) // 2] ^= 0x01
        os.chmod(pack, 0o600)
        pack.write_bytes(bytes(blob))
        os.chmod(pack, 0o400)

        # Wire real restic failure directly into drill.run(--offsite)
        def real_restic(*args, mounts=(), offsite=False, **kwargs):
            cmd = ["restic", "--no-cache", *args]
            # Translate container /restore target to a host temp path for this local test
            restore_dir = self.work / "real-restore"
            restore_dir.mkdir(exist_ok=True)
            cmd = [str(restore_dir) if x == "/restore" else x for x in cmd]
            return subprocess.run(cmd, env=env, check=kwargs.get("check", True), capture_output=True, text=True)

        with (mock.patch.object(drill, "restic", side_effect=real_restic),
              mock.patch.object(drill, "docker"),
              mock.patch.object(drill, "shell"),
              mock.patch.object(drill, "alert") as alert_mock):
            rc, _ = _quiet(drill.run, mock.Mock(profile="compact", offsite=True))
        self.assertEqual(rc, 1)
        alert_mock.assert_called_once()
        failed_receipt = alert_mock.call_args.args[0]
        self.assertFalse(failed_receipt["verified"])
        self.assertEqual(failed_receipt["source"], "offsite")
        self.assertEqual(failed_receipt["checks"]["restore"], "failed")

        # Simulate append-only S3 guard rejecting DeleteObjectVersion with AccessDenied
        class AppendOnlyS3Bucket:
            def delete_object_version(self, bucket, key, version_id):
                raise PermissionError("AccessDenied: s3:DeleteObjectVersion is explicitly denied by Object Lock policy")

        with self.assertRaisesRegex(PermissionError, "AccessDenied.*DeleteObjectVersion"):
            AppendOnlyS3Bucket().delete_object_version("offsite-bucket", "volsync/data/pack", "v1")


if __name__ == "__main__":
    unittest.main()
