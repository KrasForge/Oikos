# shellcheck shell=bash disable=SC2034
planted='{"schema": "laplace.sweep-v1", "jobs": [{"scenario": "ledger", "schedules": 24, "faults": 6, "first_seed": 1, "run": ["musl_ledger serve skip=file", "musl_ledger feed 40"]}]}'
clean='{"schema": "laplace.sweep-v1", "jobs": [{"scenario": "ledger", "schedules": 24, "faults": 6, "first_seed": 1}, {"scenario": "lease", "schedules": 24, "faults": 8, "first_seed": 1}]}'
