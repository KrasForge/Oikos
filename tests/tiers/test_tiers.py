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
from lib import capacity, compose, heavy, profile, secrets, signed  # noqa: E402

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
                                 ("oikos_egress_fetch", {"egress-proxy", "fetch"}), ("oikos_egress_models", {"model-proxy", "techne"})):
            self.assertEqual({n for n, s in self.base.items() if network in s.get("networks", ())}, members, network)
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
        self.assertIn("forward_auth authelia:9091", caddyfile)
        self.assertIn("uri /sso/api/authz/forward-auth", caddyfile)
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
        compose.egress_config((ROOT / "security/egress_proxy/allowlist.txt").read_text())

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


if __name__ == "__main__":
    unittest.main()
