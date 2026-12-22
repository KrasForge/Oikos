"""The four read-only tools: Argo CD, VictoriaMetrics, VictoriaLogs and the restore proof."""

import json
import time
from pathlib import Path

import httpx2

SERVICE_ACCOUNT = Path("/var/run/secrets/kubernetes.io/serviceaccount")
DR_MAX_AGE_DAYS = 8
MAX_SERIES = 50


async def _get(url, params=None, headers=None, verify=True):
    async with httpx2.AsyncClient(timeout=15, verify=verify) as client:
        response = await client.get(url, params=params, headers=headers)
        response.raise_for_status()
        return response.text


async def argocd_status(settings, name=None):
    token = (SERVICE_ACCOUNT / "token").read_text().strip()  # it rotates, so it is read every time
    url = f"{settings.kubernetes}/apis/argoproj.io/v1alpha1/namespaces/argocd/applications"
    listing = json.loads(await _get(url, headers={"Authorization": f"Bearer {token}"},
                                    verify=httpx2.create_ssl_context(verify=str(SERVICE_ACCOUNT / "ca.crt"))))
    found = []
    for item in listing["items"]:
        status = item.get("status", {})
        if name and item["metadata"]["name"] != name:
            continue
        operation = status.get("operationState", {})
        found.append({
            "name": item["metadata"]["name"],
            "sync": status.get("sync", {}).get("status", "Unknown"),
            "health": status.get("health", {}).get("status", "Unknown"),
            "revision": status.get("sync", {}).get("revision"),
            "last_operation": operation.get("phase"),
            "message": operation.get("message"),
            "conditions": [c.get("message") for c in status.get("conditions", [])],
        })
    return found


async def metrics(settings, query, minutes=0):
    """An instant query, or with minutes a range query of at most 120 points per series."""
    params = {"query": query, "timeout": "10s"}
    if minutes:
        now = int(time.time())
        params |= {"start": now - minutes * 60, "end": now, "step": f"{max(15, minutes * 60 // 120)}s"}
    answer = json.loads(await _get(f"{settings.metrics}/api/v1/query{'_range' if minutes else ''}", params))
    series = answer["data"]["result"]
    return {"series": series[:MAX_SERIES], "series_left_out": max(0, len(series) - MAX_SERIES)}


async def logs(settings, namespace, minutes, lines, contains=None, pod=None):
    query = f'_time:{minutes}m "k8s.namespace.name":={json.dumps(namespace)}'
    if pod:
        query += f' "k8s.pod.name":={json.dumps(pod)}'
    if contains:
        query += f" {json.dumps(contains)}"  # a quoted phrase, so it cannot add operators or pipes
    query += f" | sort by (_time) desc limit {lines}"
    rows = [json.loads(row) for row in (await _get(f"{settings.logs}/select/logsql/query", {"query": query})).splitlines()]
    return [{"time": row.get("_time"), "pod": row.get("k8s.pod.name"), "container": row.get("k8s.container.name"),
             "line": row.get("_msg")} for row in reversed(rows)]


async def dr_freshness(settings):
    """Backups count only once restored; the weekly job pushes one sample per run."""
    async def latest(metric):
        found = (await metrics(settings, f"max(last_over_time({metric}[60d]))"))["series"]
        return float(found[0]["value"][1]) if found else None

    verified, success = await latest("oikos_dr_verified_timestamp_seconds"), await latest("oikos_dr_verify_success")
    age = None if verified is None else (time.time() - verified) / 86400
    return {
        "fresh": age is not None and age <= DR_MAX_AGE_DAYS,
        "last_verified_restore": verified and time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(verified)),
        "age_days": age and round(age, 2),
        "max_age_days": DR_MAX_AGE_DAYS,
        "last_run_succeeded": None if success is None else success == 1,
    }
