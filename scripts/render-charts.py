#!/usr/bin/env python3
"""Render every Helm Application with its pinned version and values.

Catches wrong versions, renamed values rejected by a chart's schema, and template errors
before Argo CD sees them. Needs network access to the chart repositories.
"""
import concurrent.futures
import pathlib
import subprocess
import sys
import tempfile

import yaml

root = pathlib.Path(__file__).resolve().parent.parent


def render(doc):
    source = doc["spec"]["source"]
    repo, chart = source["repoURL"], source["chart"]
    with tempfile.NamedTemporaryFile("w", suffix=".yaml") as values:
        yaml.safe_dump(source.get("helm", {}).get("valuesObject", {}), values)
        values.flush()
        target = [chart, "--repo", repo] if repo.startswith("https://") else [f"oci://{repo}/{chart}"]
        command = ["helm", "template", doc["metadata"]["name"], *target, "--version", source["targetRevision"],
                   "--namespace", doc["spec"]["destination"]["namespace"], "--kube-version", "1.34.1", "-f", values.name]
        result = subprocess.run(command, capture_output=True, text=True)
    name = f"{doc['metadata']['name']} {source['targetRevision']}"
    if result.returncode:
        return False, f"FAIL {name}: {result.stderr.strip()[-600:]}"
    return True, f"ok   {name} ({result.stdout.count(chr(10) + 'kind:')} objects)"


paths = sorted(root.glob("infrastructure/*/applications.yaml")) + sorted(root.glob("clusters/prod/argocd-root/*.yaml"))
charts = [doc for path in paths for doc in yaml.safe_load_all(path.read_text())
          if doc and (doc.get("spec", {}).get("source") or {}).get("chart")]
with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
    results = list(pool.map(render, charts))
print("\n".join(line for _, line in results))
sys.exit(not charts or not all(ok for ok, _ in results))
