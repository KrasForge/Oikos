"""The server tiers without containers: budgets, Compose files, slots, approvals, secrets (`make test-tiers`)."""
import base64
import contextlib
import csv
import hashlib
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
from lib import capacity, compose, drill, heavy, praxis_queue, profile, secrets, signed  # noqa: E402

SINGLE = ("nano", "compact", "expanded")


class Loader(yaml.SafeLoader):
    pass


Loader.add_multi_constructor("!", lambda loader, tag, node: loader.construct_sequence(node))


def quiet(function, *arguments):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        return function(*arguments), out.getvalue()


class Budgets(unittest.TestCase):
    def test_every_profile_holds(self):
        self.assertEqual(profile.lint(), [])

    def test_peaks_are_those_of_the_plan(self):
        for name, most in (("nano", 5.7 * 1024), ("compact", 13 * 1024), ("expanded", 53.2 * 1024)):
            self.assertLessEqual(profile.budget(profile.load(name))["peak"], most, name)

    def test_more_than_the_machine_has_is_refused(self):
        for change in ({"AUDIT_CORE_MEM_MB": "6000"}, {"OIKOS_HEAVY_SLOTS": "2"}, {"NOESIS_MEM_MB": "4096"}):
            self.assertIn("at the peak", "".join(profile.budget({**profile.load("compact"), **change})["problems"]), change)

    def test_a_process_has_to_fit_into_its_container(self):
        for change in ({"MODULO_JVM_XMX": "1700m"}, {"METRON_DUCKDB_MEM_LIMIT": "2800MB"}, {"PG_SHARED_BUFFERS": "1GB"}):
            self.assertTrue(profile.budget({**profile.load("compact"), **change})["problems"], change)

    def test_no_limit_and_two_classes_are_refused(self):
        self.assertTrue(profile.budget({**profile.load("compact"), "LOGOS_MEM_MB": "0"})["problems"])
        self.assertTrue(profile.budget({**profile.load("compact"), "OIKOS_LIGHT": "LOGOS"})["problems"])

    def test_the_machine_decides(self):
        def fits(ram, cpus):
            return profile.recommend({"ram_mb": ram, "cpus": cpus})
        self.assertEqual([fits(3900, 2), fits(7900, 2), fits(15700, 4), fits(15700, 16), fits(31800, 16), fits(64000, 16)],
                         [None, "nano", "nano", "compact", "compact", "expanded"])


class ComposeFiles(unittest.TestCase):
    base = yaml.load((ROOT / "compose/docker-compose.base.yml").read_text(), Loader)["services"]

    def test_every_container_is_in_a_slice_with_hard_limits(self):
        for name, service in self.base.items():
            unit = heavy.unit(name)
            self.assertIn(f"{unit}_MEM_MB", service["mem_limit"], name)
            self.assertIn(f"{unit}_MEM_MB", service["memswap_limit"], name)
            self.assertGreater(service["pids_limit"], 0, name)
            self.assertIn("no-new-privileges:true", service["security_opt"], name)
            control = service["cgroup_parent"] == "oikos-control.slice"
            self.assertEqual(service["oom_score_adj"] == -500, control, name)
            self.assertTrue(control or service["oom_score_adj"] > 0, name)

    def test_classes_and_containers_agree(self):
        for name in SINGLE:
            values = profile.load(name)
            for kind in ("OIKOS_RESIDENT", "OIKOS_LIGHT", "OIKOS_HEAVY"):
                for unit in values[kind].split():
                    self.assertIn(unit, [heavy.unit(s) for s in self.base], f"{name} {kind}")
            for unit in values["OIKOS_HEAVY"].split():
                service = self.base[unit.lower().replace("_", "-")]
                self.assertEqual((service["oom_score_adj"], service["restart"]), (500, "no"), unit)

    def test_only_two_networks_have_a_way_out(self):
        networks = yaml.load((ROOT / "compose/docker-compose.base.yml").read_text(), Loader)["networks"]
        self.assertEqual({n for n, v in networks.items() if not v.get("internal")}, {"oikos_edge", "oikos_uplink"})
        for network, members in (("oikos_edge", {"caddy"}), ("oikos_uplink", {"egress-proxy", "model-proxy"}),
                                 ("oikos_egress_fetch", {"egress-proxy", "fetch", "modulo-backend"}), ("oikos_egress_models", {"model-proxy", "techne"})):
            self.assertEqual({n for n, s in self.base.items() if network in s.get("networks", ())}, members, network)
        modulo_env = self.base["modulo-backend"]["environment"]
        self.assertEqual(modulo_env["HTTP_PROXY"], "http://egress-proxy:3128")
        self.assertEqual(modulo_env["HTTPS_PROXY"], "http://egress-proxy:3128")
        self.assertIn(".svc", modulo_env["NO_PROXY"])
        self.assertIn("localhost", modulo_env["NO_PROXY"])
        self.assertEqual({n for n, s in self.base.items() if s.get("ports")}, {"caddy"})
        self.assertEqual({n for n, s in self.base.items() if s.get("network_mode") == "none"}, {"jail", "laplace", "praxis-reload"})

    def test_images_have_digests(self):
        for name, image in compose.images().items():
            if name != "AUDIT_CORE_IMAGE":  # not published yet (#84)
                self.assertRegex(image, r"@sha256:[0-9a-f]{64}$", name)

    def test_seccomp_profile_is_the_one_of_the_nodes(self):
        documents = yaml.safe_load_all((ROOT / "clusters/prod/talos/patches/common.yaml").read_text())
        nodes = [p["value"] for d in documents for p in ((d or {}).get("machine") or {}).get("seccompProfiles", ()) if p["name"] == "oikos-bwrap.json"]
        self.assertEqual(nodes, [json.loads((ROOT / "security/seccomp/oikos-bwrap.json").read_text())])

    @unittest.skipUnless(shutil.which("docker") and not subprocess.run(["docker", "compose", "version"], capture_output=True).returncode, "needs docker compose")
    def test_what_stays_up_on_each_tier(self):
        for name in SINGLE:
            out = subprocess.run([str(ROOT / "ops/oikosctl"), "--profile", name, "compose", "config", "--format", "json", "--no-env-resolution"],
                                 check=True, capture_output=True, text=True, env={**os.environ, "OIKOS_ROOT": "/srv/oikos", "OIKOS_RUN": "/run/oikos"}).stdout
            services, values = json.loads(out)["services"], profile.load(name)
            warm = values["OIKOS_HEAVY"].split() if values["PRAXIS_EPHEMERAL_SOLVERS"] == "false" else []
            expected = set(values["OIKOS_RESIDENT"].split()) | {u for u in warm if u != "AUDIT_CORE"}
            self.assertEqual({heavy.unit(s) for s in services}, expected, name)
            for service, content in services.items():
                self.assertEqual(int(content["mem_limit"]), int(values[f"{heavy.unit(service)}_MEM_MB"]) << 20, f"{name} {service}")
                self.assertEqual(content["mem_limit"], content["memswap_limit"], f"{name} {service}")

    def test_options_reach_compose(self):
        import importlib.machinery
        import importlib.util
        loader = importlib.machinery.SourceFileLoader("oikosctl", str(ROOT / "ops/oikosctl"))
        module = importlib.util.module_from_spec(importlib.util.spec_from_loader("oikosctl", loader))
        with mock.patch.object(sys, "dont_write_bytecode", True):
            loader.exec_module(module)
        for before in ([], ["--profile", "nano"], ["--profile=nano"]):
            with (mock.patch.object(profile, "recommend", return_value="compact"),  # whatever this machine is
                  mock.patch.object(compose.subprocess, "run", return_value=mock.Mock(returncode=0)) as run):
                module.main([*before, "compose", "--profile", "*", "down", "--volumes"])
            self.assertEqual(run.call_args.args[0][-4:], ["--profile", "*", "down", "--volumes"], before)

    def test_host_files(self):
        files = compose.host_files("compact")
        self.assertIn("MemoryMax=", files["etc/systemd/system/oikos-workers.slice.d/profile.conf"])
        self.assertIn("vm.swappiness = 100", files["etc/sysctl.d/80-oikos.conf"])
        self.assertFalse([n for n, text in files.items() if "@OIKOS@" in text])

    def test_caddy_forward_auth_internal_mtls_and_break_glass(self):
        caddyfile = (ROOT / "compose/Caddyfile").read_text()
        self.assertIn("forward_auth @no_bearer authelia:9091", caddyfile)
        self.assertIn("uri /sso/api/authz/forward-auth", caddyfile)
        self.assertIn("header_up Accept application/json", caddyfile)
        self.assertIn("handle /api/health", caddyfile)
        self.assertIn("https://caddy.oikos:8081", caddyfile)
        self.assertNotIn("http://caddy:8081", caddyfile)
        self.assertIn("trust_pool file /etc/oikos/tls/ca.pem", caddyfile)
        self.assertIn("(modulo-break-glass)", caddyfile)
        self.assertIn("header_up X-API-Key {$MODULO_BREAK_GLASS_API_KEY}", caddyfile)
        break_glass_section = caddyfile.split("(modulo-break-glass)", 1)[1].split("https://caddy.oikos:8081", 1)[0]
        self.assertNotIn("authelia-forward-auth", break_glass_section)
        self.assertNotIn("forward_auth", break_glass_section)
        modulo_env = self.base["modulo-backend"]["environment"]
        self.assertEqual(modulo_env["NOESIS_BRIEF_URL"], "https://noesis.noesis.svc:8443")
        self.assertEqual(modulo_env["NOESIS_RESEARCH_URL"], "https://noesis.noesis.svc:8443")
        self.assertEqual(modulo_env["MODULO_SECURITY_OIDC_JWK_SET_URI"], "https://caddy.oikos:8081/sso/jwks.json")
        self.assertEqual(modulo_env["NOESIS_CA_FILE"], "/etc/modulo/tls/ca.pem")
        caddy_svc = self.base["caddy"]
        self.assertIn("oikos_mesh", caddy_svc["networks"])
        self.assertFalse(caddy_svc["depends_on"]["authelia"].get("required", True))
        services_txt = (ROOT / "security/pki/services.txt").read_text()
        self.assertIn("caddy 0 caddy caddy.oikos", services_txt)


class Allowlist(unittest.TestCase):
    def test_names_and_the_port(self):
        config = compose.egress_config("pypi.org\n# a comment\n*.arxiv.org # why\n")
        hosts = config["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]["route_config"]["virtual_hosts"]
        self.assertEqual(hosts[0]["domains"], ["pypi.org:443", "*.arxiv.org:443"])
        self.assertEqual({r["direct_response"]["status"] for r in hosts[1]["routes"]}, {403})

    def test_anything_else_is_refused(self):
        for entry in ("*", "10.0.0.1", "http://a.org", "a.org:80", "*.", "localhost"):
            with self.assertRaises(profile.Refused, msg=entry):
                compose.egress_config(entry)

    def test_the_real_list(self):
        config = compose.egress_config((ROOT / "security/egress_proxy/allowlist.txt").read_text())
        domains = set(config["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]["route_config"]["virtual_hosts"][0]["domains"])
        for host in ("crt.sh:443", "urlscan.io:443", "pypi.org:443"):
            self.assertIn(host, domains)

    def test_a_fetch_and_techne_share_no_name(self):
        lists = []
        for name in ("allowlist", "models"):
            config = compose.egress_config((ROOT / f"security/egress_proxy/{name}.txt").read_text())
            route = config["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]["route_config"]
            lists.append(set(route["virtual_hosts"][0]["domains"]))
        self.assertEqual(lists[1], {"generativelanguage.googleapis.com:443"})
        self.assertFalse(lists[0] & lists[1])


class Slots(unittest.TestCase):
    def setUp(self):
        self.directory = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_one_slot_one_task(self):
        slot, handle = heavy.acquire(self.directory, 1, note="logos")
        self.assertEqual(slot, 0)
        self.assertIsNone(heavy.acquire(self.directory, 1))
        self.assertEqual(heavy.holders(self.directory, 1)[0]["task"], "logos")
        os.close(handle)
        self.assertEqual(heavy.holders(self.directory, 1), [None])
        os.close(heavy.acquire(self.directory, 1)[1])

    def test_three_slots(self):
        got = [heavy.acquire(self.directory, 3) for _ in range(3)]
        self.assertEqual([slot for slot, _ in got], [0, 1, 2])
        self.assertIsNone(heavy.acquire(self.directory, 3))
        os.close(got[1][1])
        slot, handle = heavy.acquire(self.directory, 3)
        self.assertEqual(slot, 1)
        for _, h in (got[0], got[2], (1, handle)):
            os.close(h)

    def test_a_dead_holder_frees_its_slot(self):
        code = "import sys, pathlib, time; sys.path.insert(0, sys.argv[1]); from lib import heavy; heavy.acquire(pathlib.Path(sys.argv[2]), 1); print('held', flush=True); time.sleep(60)"
        with subprocess.Popen([sys.executable, "-c", code, str(ROOT / "ops"), str(self.directory)], stdout=subprocess.PIPE, text=True) as holder:
            self.assertEqual(holder.stdout.readline(), "held\n")
            self.assertIsNone(heavy.acquire(self.directory, 1))
            holder.kill()
            holder.wait()
        slot, handle = heavy.acquire(self.directory, 1, wait=2)
        os.close(handle)

    def test_what_a_tier_does_not_run(self):
        for name, service in (("nano", "logos"), ("nano", "laplace"), ("compact", "noesis")):
            result = subprocess.run([str(ROOT / "ops/oikosctl"), "--profile", name, "heavy", "run", service], capture_output=True, env={**os.environ, "OIKOS_RUN": str(self.directory)})
            self.assertEqual(result.returncode, 69, f"{name} {service}")


@unittest.skipIf("LibreSSL" in subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout, "LibreSSL cannot sign with Ed25519")
class Tuning(unittest.TestCase):
    def setUp(self):
        self.work = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("modulo", "other"):
            subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", self.work / f"{name}.pem"], check=True)
            subprocess.run(["openssl", "pkey", "-in", self.work / f"{name}.pem", "-pubout", "-out", self.work / f"{name}.pub"], check=True)
        (self.work / "tree/profiles").mkdir(parents=True)
        for name in profile.NAMES:
            shutil.copy(profile.path(name), self.work / "tree/profiles")
        self.enterContext(mock.patch.dict(os.environ, OIKOS_ROOT=str(self.work / "root"), OIKOS_PROFILE="compact", OIKOS_APPROVAL_KEY=str(self.work / "modulo.pub")))
        self.enterContext(mock.patch.object(profile, "ROOT", self.work / "tree"))
        self.enterContext(mock.patch.object(capacity, "ROOT", self.work / "tree"))
        self.file = self.work / "tree/profiles/.env.compact"
        self.samples([("noesis", 760, 0), ("praxis", 90, 0)])

    def samples(self, rows):
        out = self.work / "root/scratch/telemetry"
        out.mkdir(parents=True, exist_ok=True)
        with (out / "samples.csv").open("w", newline="") as handle:
            writer = csv.DictWriter(handle, capacity.COLUMNS, restval=0)
            writer.writeheader()
            for service, peak, kills in rows:
                writer.writerow({"at": "2026-12-23T00:00:00Z", "profile": "compact", "service": service, "peak_bytes": peak << 20, "oom_kills": kills})

    def ask(self, **options):
        return capacity.tune(mock.Mock(profile="compact", apply=options.get("apply"), approval=options.get("approval")))

    def decision(self, evidence, key="modulo", **change):
        fields = {**dict.fromkeys(signed.FIELDS, ""), "format": signed.DECISION, "decisionId": "d-1", "requestId": capacity.REQUEST,
                  "evidenceDigest": evidence, "actor": "owner", "outcome": "APPROVE", **change}
        file = self.work / "decision.json"
        file.write_text(json.dumps(signed.sign(json.dumps([fields[f] for f in signed.FIELDS]), self.work / f"{key}.pem")))
        return file

    def proposed(self):
        before = self.file.read_text()
        quiet(self.ask)
        self.assertEqual(self.file.read_text(), before, "a proposal must not change anything")
        diff, = (self.work / "root/scratch/telemetry").glob("tune-*.diff")
        return diff, hashlib.sha256(diff.read_bytes()).hexdigest()

    def signoff(self, evidence, key="modulo", **change):
        fields = {
            "receipt_id": "rcpt-1",
            "card_id": "card-1",
            "card_revision": "1",
            "source": "oikos",
            "kind": "agent_proposal",
            "external_id": capacity.REQUEST,
            "artifact_sha256": evidence,
            "artifact_checked": "upstream",
            "outcome": "APPROVED",
            "principal": "https://modulo.localhost/sso|owner",
            "rationale": "approved capacity tune",
            "decided_at": "2026-12-25T00:00:00.000Z",
            **change,
        }
        file = self.work / "signoff.json"
        file.write_text(json.dumps(signed.sign_signoff(fields, self.work / f"{key}.pem")))
        return file

    def test_approved_change_with_modulo_signoff_v1(self):
        diff, digest = self.proposed()
        self.assertIn("+NOESIS_MEM_MB=960", diff.read_text())
        quiet(lambda: self.ask(apply=str(diff), approval=str(self.signoff(digest))))
        self.assertEqual(profile.load("compact")["NOESIS_MEM_MB"], "960")
        with self.assertRaisesRegex(profile.Refused, "used before"):
            self.ask(apply=str(diff), approval=str(self.signoff(digest)))

    def test_signoff_v1_rejects_invalid_fields(self):
        diff, digest = self.proposed()
        for label, bad in {
            "wrong digest": self.signoff("0" * 64),
            "wrong request": self.signoff(digest, external_id="other"),
            "rejected": self.signoff(digest, outcome="REJECTED"),
            "unchecked artifact": self.signoff(digest, artifact_checked="none"),
            "missing principal": self.signoff(digest, principal=""),
            "wrong key": self.signoff(digest, key="other"),
        }.items():
            with self.assertRaises(profile.Refused, msg=label):
                self.ask(apply=str(diff), approval=str(bad))
        # Legacy decision still refused when allow_legacy=False
        legacy = json.loads(self.decision(digest).read_text())
        with self.assertRaises(profile.Refused):
            signed.approval(legacy, self.work / "modulo.pub", capacity.REQUEST, digest, allow_legacy=False)

    def test_chora_queueing_twin_matches_metron_workers_and_tunes_slots(self):
        metron_workers = json.loads((ROOT / "apps/metron/workers.json").read_text())
        ok_res = praxis_queue.simulate_pool(metron_workers, workers=2)
        bad_res = praxis_queue.simulate_pool(metron_workers, workers=4)
        self.assertTrue(ok_res["approved"])
        self.assertEqual(ok_res["oom_kills"], 0)
        self.assertFalse(bad_res["approved"])
        self.assertGreater(bad_res["oom_kills"], 0)
        self.assertEqual(bad_res["finding"]["where"], "no OOM cascade")

        # When observed heavy worker peak memory makes 3 slots OOM on expanded, twin proposes fewer slots.
        expanded = profile.load("expanded")
        heavy_rows = [{"service": "audit-core", "profile": "expanded", "peak_bytes": 13000 << 20, "oom_kills": 0}]
        changes, reasons = capacity.propose(expanded, heavy_rows)
        self.assertIn("OIKOS_HEAVY_SLOTS", changes)
        self.assertLess(int(changes["OIKOS_HEAVY_SLOTS"]), int(expanded["OIKOS_HEAVY_SLOTS"]))
        self.assertTrue(any("Chora twin" in r for r in reasons))

        # External praxis_queue.py script integration
        script = self.work / "custom_praxis_queue.py"
        script.write_text("import json, sys; d = json.load(open(sys.argv[1])); print(json.dumps({'workers': d['workers'], 'approved': d['workers'] <= 1, 'oom_kills': 0 if d['workers'] <= 1 else 2, 'finding': None if d['workers'] <= 1 else {'where': 'external twin'}}))\n")
        sim = capacity.simulate_concurrency(expanded, [], praxis_queue_path=script)
        self.assertTrue(sim["engine"].startswith("script:"))
        self.assertEqual(sim["recommended_slots"], 1)

    def test_approved_change(self):
        diff, digest = self.proposed()
        self.assertIn("+NOESIS_MEM_MB=960", diff.read_text())
        quiet(lambda: self.ask(apply=str(diff), approval=str(self.decision(digest))))
        self.assertEqual(profile.load("compact")["NOESIS_MEM_MB"], "960")
        with self.assertRaisesRegex(profile.Refused, "used before"):
            self.ask(apply=str(diff), approval=str(self.decision(digest)))

    def test_nothing_changes_without_a_valid_approval(self):
        diff, digest = self.proposed()
        before = self.file.read_text()
        tampered = json.loads(self.decision(digest, outcome="REJECT").read_text())
        tampered["statement"] = tampered["statement"].replace("REJECT", "APPROVE")
        (self.work / "tampered.json").write_text(json.dumps(tampered))
        cases = {"no approval": None, "another change": self.decision("0" * 64)}
        for label, approval in cases.items():
            with self.assertRaises(profile.Refused, msg=label):
                self.ask(apply=str(diff), approval=approval and str(approval))
        for label, make in {"another key": lambda: self.decision(digest, key="other"), "rejected": lambda: self.decision(digest, outcome="REJECT"),
                            "another request": lambda: self.decision(digest, requestId="effect-1"), "tampered": lambda: self.work / "tampered.json"}.items():
            with self.assertRaises(profile.Refused, msg=label):
                self.ask(apply=str(diff), approval=str(make()))
        diff.write_text(diff.read_text().replace("960", "961"))
        with self.assertRaises(profile.Refused, msg="the change was altered"):
            self.ask(apply=str(diff), approval=str(self.decision(digest)))
        self.assertEqual(self.file.read_text(), before)

    def test_more_than_the_budget_is_not_proposed(self):
        self.samples([("audit-core", 3500, 4), ("modulo-backend", 1700, 0), ("postgres", 1270, 0)])
        with self.assertRaisesRegex(profile.Refused, "at the peak"):
            self.ask()

    def test_less_only_after_a_day(self):
        values = profile.load("compact")
        row = {"service": "techne", "profile": "compact", "peak_bytes": 100 << 20, "oom_kills": 0}
        self.assertEqual(capacity.propose(values, [row] * 287)[0], {})
        self.assertEqual(capacity.propose(values, [row] * 288)[0], {"TECHNE_MEM_MB": "144"})


class Secrets(unittest.TestCase):
    def test_templates_of_the_cluster(self):
        self.assertEqual(secrets.render('a = "{{ .x | sha256sum }}" {{ .x }}', {"x": "1"}), f'a = "{hashlib.sha256(b"1").hexdigest()}" 1')
        with self.assertRaises(profile.Refused):
            secrets.render("{{ .x | b64enc }}", {"x": "1"})
        import tomllib
        host = tomllib.loads(secrets.render((ROOT / "apps/praxis/host.toml").read_text(), dict.fromkeys(("modulo", "ops", "monitoring", "registry"), "t")))
        self.assertEqual([w["id"] for w in host["remote"]["workers"]], ["techne-worker-0"])

    def test_the_repository_has_no_plaintext(self):
        self.assertEqual(quiet(secrets.scan, None)[0], 0)

    def test_plaintext_is_found(self):
        with tempfile.TemporaryDirectory() as work, mock.patch.object(secrets, "ROOT", pathlib.Path(work)):
            subprocess.run(["git", "init", "-q", work], check=True)
            pathlib.Path(work, "a.sops.yaml").write_text("password: x\n")
            pathlib.Path(work, ".env.compact").write_text("DB_PASSWORD=x\n")
            subprocess.run(["git", "-C", work, "add", "-A"], check=True)
            code, out = quiet(secrets.scan, None)
        self.assertEqual((code, out.count("FAIL")), (1, 2))

    def test_seal_wants_a_public_key(self):
        for recipients in ([], ["AGE-SECRET-KEY-1ABC"], ["age1-REPLACE"]):
            with self.assertRaises(profile.Refused):
                secrets.seal({}, recipients, pathlib.Path("/nowhere"))

    def test_seal_subcommand_seals_and_reseals(self):
        with tempfile.TemporaryDirectory() as work:
            src = pathlib.Path(work, "plain.json")
            out = pathlib.Path(work, "out.sops.json")
            src.write_text('{"tokens": {"a": "b"}}\n')
            args = mock.Mock(recipient=["age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"], input=str(src), output=str(out))
            with mock.patch.object(secrets, "seal") as do_seal:
                quiet(secrets.seal_cmd, args)
            do_seal.assert_called_once_with({"tokens": {"a": "b"}}, args.recipient, out)

    def test_retired_legacy_and_superseded_compose_removed(self):
        for retired in ("legacy", "compose/compose.yaml", "compose/.env.compact", "compose/.env.expanded", "clusters/pi-compose"):
            self.assertFalse((ROOT / retired).exists(), f"{retired} should be retired")
        import tomllib
        tools = tomllib.loads((ROOT / ".mise.toml").read_text())["tools"]
        for tool in ("docker-compose", "step", "restic", "bats", "sops", "age"):
            self.assertIn(tool, tools)


class ClusterControlPlane(unittest.TestCase):
    def test_control_plane_workloads_are_cluster_critical(self):
        expected = {
            ("apps/modulo/modulo.yaml", "Cluster", "modulo-db"),
            ("apps/modulo/modulo.yaml", "Rollout", "modulo-backend"),
            ("apps/modulo/modulo.yaml", "Deployment", "modulo-frontend"),
            ("apps/praxis/praxis.yaml", "StatefulSet", "praxis"),
            ("infrastructure/30-identity-gateway/authelia.yaml", "Cluster", "authelia-db"),
            ("infrastructure/30-identity-gateway/authelia.yaml", "Deployment", "authelia"),
            ("infrastructure/30-identity-gateway/opa-ext-authz.yaml", "Deployment", "opa-ext-authz"),
            ("infrastructure/20-storage-databases/applications.yaml", "Application", "cloudnative-pg"),
        }
        seen = set()
        for rel in sorted({item[0] for item in expected}):
            for doc in yaml.safe_load_all((ROOT / rel).read_text()):
                if not doc:
                    continue
                key = (rel, doc.get("kind"), doc.get("metadata", {}).get("name"))
                if key not in expected:
                    continue
                seen.add(key)
                if doc["kind"] == "Cluster":
                    priority = doc["spec"].get("priorityClassName")
                elif doc["kind"] == "Application":
                    priority = doc["spec"]["source"]["helm"]["valuesObject"].get("priorityClassName")
                else:
                    priority = doc["spec"]["template"]["spec"].get("priorityClassName")
                self.assertEqual(priority, "system-cluster-critical", key)
        self.assertEqual(seen, expected)


class Envelopes(unittest.TestCase):
    def test_broken_ones(self):
        for envelope in ({}, [], {"statement": "x", "signature": "%", "algorithm": "Ed25519", "formatVersion": 1, "keyId": ""}, {"statement": "x", "signature": base64.b64encode(b"x").decode()}):
            with self.assertRaises(profile.Refused):
                signed.opened(envelope, "/dev/null")


class AdaptiveResidency(unittest.TestCase):
    base = yaml.load((ROOT / "compose/docker-compose.base.yml").read_text(), Loader)["services"]
    nano = yaml.load((ROOT / "compose/docker-compose.nano.yml").read_text(), Loader)["services"]
    expanded = yaml.load((ROOT / "compose/docker-compose.expanded.yml").read_text(), Loader)["services"]

    def _sample_secrets(self):
        return {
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

    def test_compose_wires_metron_mcp_and_profile_env(self):
        mcp = self.base["metron-mcp"]
        self.assertEqual(mcp["command"][:3], ["metron", "serve", "--http"])
        self.assertEqual(mcp["environment"]["METRON_MCP_HTTP_PORT"], "8150")
        self.assertEqual(mcp["environment"]["METRON_TLS_CLIENT_CA_FILE"], "/etc/metron/tls/ca.pem")
        self.assertIn("metron.metron.svc", mcp["networks"]["oikos_mesh"]["aliases"])
        self.assertIn("metron-mcp", self.expanded)
        self.assertIn("MODULO_MAX_WARM_PLUGINS", self.base["modulo-backend"]["environment"])
        self.assertIn("CHORA_GL_BACKEND", self.base["chora"]["environment"])
        self.assertEqual(self.base["praxis"]["environment"]["OIKOS_HEAVY_LOCK_DIR"], "/run/oikos/locks")
        self.assertIn("${OIKOS_RUN}/locks:/run/oikos/locks", self.base["praxis"]["volumes"])
        self.assertIn("../apps/praxis/heavy_lock.py:/etc/praxis/hooks/heavy_lock.py:ro", self.base["praxis"]["volumes"])

    def test_nano_remote_burst_config_and_wol(self):
        import tomllib
        files = secrets.rendered(self._sample_secrets(), "nano")
        self.assertIn("metron/mcp-tokens.json", files)
        self.assertIn("praxis/host-remote-burst.toml", files)
        self.assertIn("techne/remote-worker.toml", files)
        host = tomllib.loads(files["praxis/host-remote-burst.toml"][0])
        self.assertEqual(host["remote"]["leased_executors"], ["heavy-remote"])
        self.assertEqual(host["worker_server"]["port"], 9444)
        self.assertEqual(host["worker_server"]["tls_client_ca"], "/etc/praxis/ca/oikos-internal-ca.pem")
        self.assertIn("remote-burst-0", [w["id"] for w in host["remote"]["workers"]])
        worker = tomllib.loads(files["techne/remote-worker.toml"][0])
        self.assertTrue(worker["lease"])
        self.assertEqual(worker["executors"], ["heavy-remote"])
        self.assertIn(":9444", worker["registry_url"])
        self.assertIn("9444", "".join(self.nano["praxis"]["ports"]))
        packet = heavy.wol_packet("aa:bb:cc:dd:ee:ff")
        self.assertEqual(len(packet), 102)
        self.assertEqual(packet[:6], b"\xff" * 6)
        self.assertEqual(packet[6:12], bytes.fromhex("aabbccddeeff"))
        with self.assertRaises(profile.Refused):
            heavy.wol_packet("not-a-mac")

    def test_praxis_heavy_lock_coordinates_with_oikosctl_heavy(self):
        import asyncio
        from types import SimpleNamespace
        sys.path.insert(0, str(ROOT / "apps/praxis"))
        import heavy_lock  # noqa: E402

        with tempfile.TemporaryDirectory() as work:
            lock_dir = pathlib.Path(work)

            class DummyValidator:
                transport = SimpleNamespace(base_url="https://chora.chora.svc:8200")

                async def validate(self, source, check):
                    # Slot 0 must be held while validator runs; oikosctl heavy cannot acquire it.
                    self.assert_held = heavy.holders(lock_dir, 1)
                    self.busy_during_run = heavy.acquire(lock_dir, 1)
                    return "ok"

            self.assertTrue(heavy_lock.wrap_async_validator(DummyValidator, lock_dir, 1, wait=1.0, heavy_services=("CHORA",)))
            # Idempotent wrapping
            self.assertFalse(heavy_lock.wrap_async_validator(DummyValidator, lock_dir, 1, wait=1.0, heavy_services=("CHORA",)))
            v = DummyValidator()
            self.assertEqual(asyncio.run(v.validate(None, SimpleNamespace(check_id="sweep"))), "ok")
            self.assertEqual(v.assert_held[0]["task"], "praxis:chora")
            self.assertIsNone(v.busy_during_run)
            # Slot released after validator returns
            self.assertEqual(heavy.holders(lock_dir, 1), [None])

            # When oikosctl heavy holds the only slot, Praxis times out waiting cleanly.
            slot, fd = heavy.acquire(lock_dir, 1, note="metron")
            try:
                self.assertEqual(slot, 0)
                with self.assertRaises(TimeoutError):
                    asyncio.run(heavy_lock.async_slot(lock_dir, 1, wait=0.15, note="praxis:logos").__aenter__())
            finally:
                os.close(fd)

            # CLI mode acquires and releases the slot.
            rc = heavy_lock.main(["--dir", str(lock_dir), "--slots", "1", "--task", "cli-test", "--", sys.executable, "-c", "pass"])
            self.assertEqual(rc, 0)
            self.assertEqual(heavy.holders(lock_dir, 1), [None])


class DrillReceiptsAndWal(unittest.TestCase):
    def test_receipt_envelope_and_modulo_delivery_and_fallback(self):
        import http.server
        import threading

        with tempfile.TemporaryDirectory() as work:
            work_path = pathlib.Path(work)
            subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", work_path / "key.pem"], check=True)
            subprocess.run(["openssl", "pkey", "-in", work_path / "key.pem", "-pubout", "-out", work_path / "key.pub"], check=True)
            receipt = {
                "schema": "receipt.v1.json",
                "envelope_type": "ReceiptEnvelope",
                "format": "oikos.dr-receipt.v1",
                "subject": "oikos.dr-drill",
                "profile": "compact",
                "snapshot": "abcdef1234567890",
                "started": "2026-12-25T00:00:00Z",
                "finished": "2026-12-25T00:00:05Z",
                "rto_seconds": 5.0,
                "verified": False,
                "checks": {"restore": "ok", "files": "failed"},
            }
            envelope = signed.sign_receipt_envelope(receipt, work_path / "key.pem")
            self.assertEqual(envelope["schema"], "receipt.v1.json")
            self.assertEqual(envelope["kind"], "ReceiptEnvelope")
            verified_stmt = json.loads(signed.opened(envelope, work_path / "key.pub"))
            self.assertEqual(verified_stmt["snapshot"], "abcdef1234567890")

            # Graceful fallback when OIKOS_MODULO_URL is unset
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("OIKOS_MODULO_URL", None)
                self.assertIsNone(drill.post_receipt_to_modulo(envelope, receipt))
                self.assertIsNone(drill.post_alert_to_modulo(receipt, envelope))

            # Delivery to live local HTTP stub of Modulo
            received = []

            class Handler(http.server.BaseHTTPRequestHandler):
                def _capture(self):
                    length = int(self.headers.get("Content-Length", "0"))
                    body = json.loads(self.rfile.read(length).decode())
                    received.append((self.command, self.path, self.headers.get("X-API-Key"), body))
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"{}")

                def do_POST(self):
                    self._capture()

                def do_PUT(self):
                    self._capture()

                def log_message(self, *_):
                    pass

            server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                base_url = f"http://127.0.0.1:{server.server_port}"
                with mock.patch.dict(os.environ, {"OIKOS_MODULO_URL": base_url, "OIKOS_MODULO_API_KEY": "mod_test"}):
                    self.assertTrue(drill.post_receipt_to_modulo(envelope, receipt))
                    self.assertTrue(drill.post_alert_to_modulo(receipt, envelope))
            finally:
                server.shutdown()
                server.server_close()

            self.assertEqual(len(received), 2)
            self.assertEqual(received[0][:3], ("POST", "/api/dossiers", "mod_test"))
            self.assertEqual(received[0][3]["schema"], "receipt.v1.json")
            self.assertEqual(received[1][:3], ("PUT", "/api/inbox/cards", "mod_test"))
            self.assertEqual(received[1][3]["kind"], "operational_alert")
            self.assertTrue(received[1][3]["payload"]["blocking"])

    def test_backup_zfs_btrfs_and_pg_wal_paths(self):
        with tempfile.TemporaryDirectory() as work:
            root = pathlib.Path(work) / "root"
            stage = root / "scratch" / "backup"
            (root / "vault" / "postgres-wal").mkdir(parents=True)
            stage.mkdir(parents=True)

            # ZFS snapshot path
            with (mock.patch.object(drill.shutil, "which", side_effect=lambda cmd: "/sbin/zfs" if cmd == "zfs" else None),
                  mock.patch.object(drill.subprocess, "run", return_value=mock.Mock(stdout="tank/oikos\n")) as sp_run,
                  mock.patch.object(drill, "shell") as sh):
                used = drill.snapshot_vault("compact", root, stage, snapshot_mode="zfs")
            self.assertEqual(used, "zfs")
            cmds = [c.args[0] for c in sp_run.call_args_list]
            self.assertTrue(any(c[:2] == ["zfs", "snapshot"] for c in cmds))
            self.assertTrue(any(c[:2] == ["zfs", "destroy"] for c in cmds))
            self.assertTrue(sh.called)

            # Btrfs snapshot path
            with (mock.patch.object(drill.shutil, "which", side_effect=lambda cmd: "/sbin/btrfs" if cmd == "btrfs" else None),
                  mock.patch.object(drill.subprocess, "run", return_value=mock.Mock(stdout="")) as sp_run,
                  mock.patch.object(drill, "shell") as sh):
                used = drill.snapshot_vault("compact", root, stage, snapshot_mode="btrfs")
            self.assertEqual(used, "btrfs")
            cmds = [c.args[0] for c in sp_run.call_args_list]
            self.assertTrue(any(c[:3] == ["btrfs", "subvolume", "snapshot"] for c in cmds))
            self.assertTrue(any(c[:3] == ["btrfs", "subvolume", "delete"] for c in cmds))
            self.assertTrue(sh.called)

            # PG WAL archive path
            with (mock.patch.object(drill.compose, "call", return_value=mock.Mock(stdout=b"tarbytes")) as comp_call,
                  mock.patch.object(drill, "docker") as d_run,
                  mock.patch.object(drill, "shell") as sh):
                drill._archive_postgres_wal("compact", root, stage)
            joined = [" ".join(str(x) for x in c.args) for c in comp_call.call_args_list]
            self.assertTrue(any("pg_switch_wal" in j for j in joined))
            self.assertTrue(any("pg_basebackup" in j for j in joined))
            self.assertTrue(d_run.called and sh.called)


class PraxisGraphsAndFourTierMatrix(unittest.TestCase):
    base = yaml.load((ROOT / "compose/docker-compose.base.yml").read_text(), Loader)["services"]
    nano = yaml.load((ROOT / "compose/docker-compose.nano.yml").read_text(), Loader)["services"]

    CANONICAL_GRAPHS = (
        "capture_triage.v2.json",
        "dr_drill.v2.json",
        "fab_release.v2.json",
        "ledger_reconcile.v2.json",
        "review_week.v2.json",
        "rotate_trust.v2.json",
        "sentinel.v2.json",
    )

    WORKFLOW_MATRIX = (
        # Domain I (5)
        ("/audit", ("AUDIT_CORE", "LAPLACE", "CHORA", "LOGOS"), False),
        ("/bounty-scout", ("AUDIT_CORE", "CHORA"), False),
        ("/autopsy", ("LAPLACE", "LOGOS"), False),
        ("/patch-verify", ("AUDIT_CORE", "LAPLACE", "LOGOS", "CHORA"), False),
        ("/hunt", ("AUDIT_CORE", "LAPLACE"), False),
        # Domain II (5)
        ("/implement", ("LOGOS",), False),
        ("/verify-spec", ("LOGOS", "LAPLACE"), False),
        ("/sim-system", ("CHORA",), False),
        ("/stress-test", ("CHORA", "LOGOS", "LAPLACE"), False),
        ("/doc-repo", (), True),
        # Domain III (4)
        ("/research", ("METRON_MCP",), True),
        ("/onboard-pack", ("METRON",), False),
        ("/backfill", ("METRON",), False),
        ("/sentinel", (), True),
        # Domain IV (3)
        ("/co-design", ("MORPHE", "CHORA"), False),
        ("/bom-source", ("MORPHE",), False),
        ("/fab-release", ("MORPHE",), False),
        # Domain V (3)
        ("/dr-drill", ("METRON",), False),
        ("/capacity-tune", ("METRON", "CHORA"), False),
        ("/rotate-trust", ("LOGOS",), False),
        # Domain VI (4)
        ("/park", (), True),
        ("/triage-capture", (), True),
        ("/ledger-reconcile", (), True),
        ("/review-week", (), True),
    )

    def _sample_secrets(self):
        return {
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

    def test_canonical_praxis_v2_graphs_and_compose_mount(self):
        graphs_dir = ROOT / "apps/praxis/graphs"
        self.assertTrue(graphs_dir.is_dir())
        for name in self.CANONICAL_GRAPHS:
            path = graphs_dir / name
            self.assertTrue(path.is_file(), name)
            doc = json.loads(path.read_text())
            self.assertEqual(doc["schema"], "praxis.process-graph", name)
            self.assertEqual(doc["schema_version"], 2, name)
            self.assertTrue(doc["nodes"], name)
            for node in doc["nodes"]:
                self.assertIn("node_id", node, name)
                self.assertIn("spec", node, name)
                self.assertIn("authority", node, name)
        self.assertIn("../apps/praxis/graphs:/etc/praxis/graphs:ro", self.base["praxis"]["volumes"])

    def test_rendered_praxis_declarative_triggers_validate_against_praxis_config(self):
        import tomllib

        praxis_parse_host_config = None
        for candidate in (
            os.environ.get("OIKOS_PRAXIS_SRC", ""),
            str(ROOT.parent / "Praxis/src"),
            "/home/ik/Desktop/Projects/Praxis/src",
        ):
            if candidate and pathlib.Path(candidate, "praxis/host/config.py").is_file():
                if candidate not in sys.path:
                    sys.path.insert(0, candidate)
                from praxis.host.config import parse_host_config as praxis_parse_host_config
                break

        expected = {
            "modulo_capture_triage": "/etc/praxis/graphs/capture_triage.v2.json",
            "modulo_ledger_reconcile": "/etc/praxis/graphs/ledger_reconcile.v2.json",
            "modulo_review_week": "/etc/praxis/graphs/review_week.v2.json",
        }
        graphs_dir = ROOT / "apps/praxis/graphs"
        for tier in profile.NAMES:
            rendered_files = secrets.rendered(self._sample_secrets(), tier)
            # Default host.toml remains compatible with the currently pinned pre-PR#370 Praxis image;
            # host-triggers.toml carries the PRAXIS-201 [[trigger_rules]] (and OIKOS_PRAXIS_TRIGGERS_HOST_TOML=true activates them in host.toml).
            base_host_data = tomllib.loads(rendered_files["praxis/host.toml"][0])
            self.assertNotIn("trigger_rules", base_host_data, tier)
            host_data = tomllib.loads(rendered_files["praxis/host-triggers.toml"][0])
            rules = {r["id"]: r for r in host_data.get("trigger_rules", [])}
            self.assertEqual(set(rules), set(expected), tier)
            for rid, tpl in expected.items():
                self.assertEqual(rules[rid]["kind"], "webhook_mtls", (tier, rid))
                self.assertEqual(rules[rid]["allowed_client"], "modulo", (tier, rid))
                self.assertEqual(rules[rid]["graph_template"], tpl, (tier, rid))
                self.assertEqual(rules[rid]["idempotency_field"], "event_id", (tier, rid))
                self.assertIs(rules[rid]["heavy"], False, (tier, rid))
                self.assertTrue((graphs_dir / pathlib.Path(tpl).name).is_file(), tpl)
            with mock.patch.dict(os.environ, {"OIKOS_PRAXIS_TRIGGERS_HOST_TOML": "true"}):
                opted_in = tomllib.loads(secrets.rendered(self._sample_secrets(), tier)["praxis/host.toml"][0])
                self.assertEqual({r["id"] for r in opted_in.get("trigger_rules", [])}, set(expected), tier)
            if praxis_parse_host_config is not None:
                cfg = praxis_parse_host_config(host_data)
                self.assertEqual({r.id for r in cfg.trigger_rules}, set(expected), tier)
                self.assertTrue(all(r.heavy is False for r in cfg.trigger_rules), tier)
                if tier == "nano":
                    burst_data = tomllib.loads(rendered_files["praxis/host-remote-burst.toml"][0])
                    burst_cfg = praxis_parse_host_config(burst_data)
                    self.assertEqual({r.id for r in burst_cfg.trigger_rules}, set(expected))
                    self.assertIn("heavy-remote", burst_cfg.remote.leased_executors)

    def test_four_tier_24_workflow_matrix_and_light_triggers_unblocked(self):
        import asyncio
        from types import SimpleNamespace
        sys.path.insert(0, str(ROOT / "apps/praxis"))
        import heavy_lock  # noqa: E402

        self.assertEqual(len(self.WORKFLOW_MATRIX), 24)
        expected_slots = {"nano": 1, "compact": 1, "expanded": 3, "cluster": 8}

        for tier in profile.NAMES:
            values = profile.load(tier)
            slots = int(values["OIKOS_HEAVY_SLOTS"])
            if tier == "cluster":
                self.assertGreaterEqual(slots, expected_slots[tier], tier)
            else:
                self.assertEqual(slots, expected_slots[tier], tier)

            local_units = set(values["OIKOS_RESIDENT"].split()) | set(values["OIKOS_LIGHT"].split()) | set(values["OIKOS_HEAVY"].split())
            if tier == "nano":
                self.assertEqual(values["OIKOS_REMOTE_BURST"], "true")
                for svc in ("logos", "chora", "morphe", "laplace"):
                    self.assertIn("remote", self.nano[svc]["profiles"])
                for wf, req_units, nano_light in self.WORKFLOW_MATRIX:
                    if nano_light:
                        self.assertTrue(set(req_units).issubset(local_units), (tier, wf))
            else:
                self.assertEqual(values["OIKOS_REMOTE_BURST"], "false", tier)
                self.assertEqual(values["PRAXIS_EPHEMERAL_SOLVERS"], "true" if tier == "compact" else "false", tier)
                for wf, req_units, _ in self.WORKFLOW_MATRIX:
                    self.assertTrue(set(req_units).issubset(local_units), (tier, wf))

            # Verify slot concurrency capacity and non-blocking heavy=false triggers on every tier.
            with tempfile.TemporaryDirectory() as work:
                lock_dir = pathlib.Path(work)
                held = [heavy.acquire(lock_dir, slots, note=f"{tier}-heavy-{i}") for i in range(slots)]
                try:
                    self.assertEqual([s for s, _ in held], list(range(slots)), tier)
                    self.assertIsNone(heavy.acquire(lock_dir, slots, note="overflow"), tier)

                    class OutboxTriggerValidator:
                        transport = SimpleNamespace(base_url="https://metron.metron.svc:8150")

                        async def validate(self, source, check):
                            return f"ran:{check.check_id}"

                    heavy_lock.wrap_async_validator(
                        OutboxTriggerValidator, lock_dir, slots, wait=0.05, heavy_services=values["OIKOS_HEAVY"].split(),
                    )
                    # Light trigger (heavy=False) runs immediately even while all heavy slots are saturated!
                    for rule in secrets.PRAXIS_TRIGGER_RULES:
                        src = SimpleNamespace(metadata={"praxis_trigger": {"id": rule["id"], "heavy": False}})
                        out = asyncio.run(OutboxTriggerValidator().validate(src, SimpleNamespace(check_id=rule["id"])))
                        self.assertEqual(out, f"ran:{rule['id']}", (tier, rule["id"]))

                    # Heavy check without heavy=False override MUST time out while slots are saturated.
                    with self.assertRaises(TimeoutError):
                        asyncio.run(OutboxTriggerValidator().validate(None, SimpleNamespace(check_id="heavy_metron")))
                finally:
                    for _, fd in held:
                        os.close(fd)
                self.assertEqual(heavy.holders(lock_dir, slots), [None] * slots)


if __name__ == "__main__":
    unittest.main()
