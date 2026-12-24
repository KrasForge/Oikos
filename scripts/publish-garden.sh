#!/usr/bin/env bash
# Publishes the public garden: scripts/publish-garden.sh site.zip
# The file is GET /api/garden/site.zip of Modulo. Read the preview (GET /api/garden) first: what this
# script takes is public a moment later. It goes through the Kubernetes API with your own access, so
# the garden needs no way to Modulo and Modulo none to the garden.
set -euo pipefail
[[ $# == 1 && -f $1 ]] || { echo "usage: $0 site.zip" >&2; exit 2; }
kubectl -n garden exec -i deployment/garden -c receiver -- sh /etc/garden/receive.sh < "$1"
