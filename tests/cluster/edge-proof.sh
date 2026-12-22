#!/usr/bin/env bash
# Formal proof that the OPA and Cilium policies cannot be bypassed (proofs/README.md), and that
# breaking one of their rules makes it fail. Needs no cluster, only opa and Python.
set -Eeuo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
python3 -m venv "$work/venv"
"$work/venv/bin/pip" install --quiet --disable-pip-version-check --require-hashes --only-binary=:all: -r proofs/requirements.txt
"$work/venv/bin/python" proofs/prove.py --certificate "$work/certificate.json"
echo "certificate:"; jq -c . "$work/certificate.json"
cd proofs && "$work/venv/bin/python" -m unittest -v test_prove
