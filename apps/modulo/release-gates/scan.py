"""Run a passive ZAP scan of TARGET and fail on a new finding of high risk.

MODE=baseline crawls a site; MODE=api reads an OpenAPI description. Neither attacks. The rule for
reviewed findings comes from Modulo's owasp-zap.yml: a high alert is skipped only when every
instance matches a line of false-positives.tsv. Whatever goes wrong with the scan itself fails too.
"""
import json
import os
import pathlib
import re
import subprocess
import sys

REPORT = pathlib.Path("/zap/wrk/report.json")


def reviewed(text):
    lines = (line.split("\t") for line in text.splitlines() if line and not line.startswith("#"))
    return [(rule, re.compile(url)) for rule, url, _why in lines]


def new_high_alerts(report, known):
    for site in report["site"]:
        for alert in site["alerts"]:
            if int(alert["riskcode"]) < 3:
                continue
            uris = [instance["uri"] for instance in alert.get("instances", [])]
            # The report lists only some instances of a frequent alert; unlisted ones are unreviewed.
            complete = uris and int(alert.get("count", len(uris))) <= len(uris)
            if complete and all(any(rule == alert["pluginid"] and url.search(uri) for rule, url in known) for uri in uris):
                print(f"reviewed, not counted: {alert['pluginid']} {alert['name']}")
                continue
            yield f"{alert['pluginid']} {alert['name']}: {' '.join(sorted(set(uris)))}"


def main():
    target = os.environ["TARGET"]
    scan = {"baseline": ["zap-baseline.py", "-m", "2"], "api": ["zap-api-scan.py", "-f", "openapi", "-S"]}[os.environ["MODE"]]
    code = subprocess.run([*scan, "-t", target, "-J", REPORT.name, "-T", "15", "-I"], check=False).returncode
    if code != 0:  # -I turns warnings into 0; 1 is a failed rule, 3 a scan that did not work
        sys.exit(f"ZAP did not complete, exit code {code}")
    report = json.loads(REPORT.read_text())
    if not report["site"]:
        sys.exit("ZAP saw no site, so this scan proves nothing")
    found = list(new_high_alerts(report, reviewed(pathlib.Path(__file__).with_name("false-positives.tsv").read_text())))
    print("\n".join(f"HIGH {line}" for line in found) or "no new finding of high risk")
    sys.exit(bool(found))


if __name__ == "__main__":
    main()
