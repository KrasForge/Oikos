#!/usr/bin/env bash
# Lets External Secrets of the cluster log in to OpenBao. Run once, and again when the cluster's
# CA changes, where `bao` is logged in as an administrator:
#   configure.sh https://API-SERVER:6443 cluster-ca.crt
# tests/cluster/secrets.sh runs this same script.
set -Eeuo pipefail
api=$1 ca=$2 here=$(dirname "$0")
[[ $(bao auth list -format=json | jq 'has("kubernetes/")') == true ]] || bao auth enable kubernetes
bao write auth/kubernetes/config kubernetes_host="$api" kubernetes_ca_cert="$(cat "$ca")" disable_local_ca_jwt=true
bao policy write external-secrets - < "$here/external-secrets.hcl"
policies=external-secrets
# The storage component generates its keys once and stores them in OpenBao, which needs writing.
keys=$here/../../20-storage-databases/openbao-policy.hcl
if [[ -f $keys ]]; then bao policy write oikos-keys - < "$keys"; policies+=,oikos-keys; fi
bao write auth/kubernetes/role/external-secrets token_policies="$policies" token_ttl=10m \
  bound_service_account_names=external-secrets bound_service_account_namespaces=external-secrets
