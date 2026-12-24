"""Runs the nightly sweep and tells Alloy how it ended, so that an alert can follow. Usage: sweep.py COMMAND...
Ends with the status of the command, whether Alloy took the numbers or not."""
import json
import os
import signal
import subprocess
import sys
import time
import urllib.request


def report(status):
    now = time.time()
    # 0: the rules held, 1: a rule was broken, anything else: the sweep itself failed.
    values = {"laplace_sweep_status": status, "laplace_sweep_finished_timestamp_seconds": int(now)}
    metrics = [{"name": name, "gauge": {"dataPoints": [{"asInt": str(value), "timeUnixNano": str(int(now * 1e9))}]}}
               for name, value in values.items()]
    resource = {"attributes": [{"key": "service.name", "value": {"stringValue": "laplace-sweep"}}]}
    body = json.dumps({"resourceMetrics": [{"resource": resource, "scopeMetrics": [{"scope": {}, "metrics": metrics}]}]})
    request = urllib.request.Request(os.environ["OTEL_EXPORTER_OTLP_ENDPOINT"] + "/v1/metrics", body.encode(),
                                     {"Content-Type": "application/json"})
    for wait in (2, 4, 0):
        try:
            urllib.request.urlopen(request, timeout=5).close()
            return
        except OSError as error:
            print(f"sweep.py: Alloy did not take the metrics: {error}", file=sys.stderr, flush=True)
            time.sleep(wait)


def main():
    sweep = subprocess.Popen(sys.argv[1:])
    # The job's deadline: Kubernetes gives 30 seconds.
    signal.signal(signal.SIGTERM, lambda *_: sweep.terminate())
    status = sweep.wait()
    if status < 0:
        status = 128 - status
    report(status)
    return status


if __name__ == "__main__":
    sys.exit(main())
