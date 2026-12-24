#!/usr/bin/env bash
# shellcheck shell=bash disable=SC2154
# Shared by tests/cluster/tier-*.sh: a throwaway installation of one server tier. Source it after cluster.sh.
export OIKOS_ROOT=$work/root OIKOS_RUN=$work/run OIKOS_COMPOSE_PROJECT=oikos-tier-$$ OIKOS_HTTPS_PORT=${OIKOS_HTTPS_PORT:-18443} \
  OIKOS_BREAK_GLASS_PORT=${OIKOS_BREAK_GLASS_PORT:-18444} SOPS_AGE_KEY_FILE=$work/age.key OIKOS_BACKUP_REPOSITORY=$work/repository
oikosctl() { "$root/ops/oikosctl" "$@"; }
expect() { if [[ $2 == "$3" ]]; then ok "$1"; else bad "$1: wanted \"$2\", got \"$3\""; fi; } # label, wanted, got
tier_image() { sed -n "s/^$1_IMAGE=//p" compose/images.env; }

# shellcheck disable=SC2329 # runs from the trap
cleanup() {
  local ids=()
  oikosctl compose --profile '*' down --volumes --timeout 2 >/dev/null 2>&1 || echo 'note: compose down failed'
  mapfile -t ids < <(docker ps -aq --filter "label=com.docker.compose.project=$OIKOS_COMPOSE_PROJECT")
  ((${#ids[@]} == 0)) || docker rm -f "${ids[@]}" >/dev/null
  docker run --rm -v "$work:/work" "$(tier_image ALPINE)" sh -c 'rm -rf /work/*' || true
  rm -rf "$work"
}

new_tier() { # profile
  export OIKOS_PROFILE=$1
  mkdir -p "$OIKOS_ROOT" "$OIKOS_RUN" "$OIKOS_BACKUP_REPOSITORY"
  age-keygen -o "$SOPS_AGE_KEY_FILE" 2>/dev/null
  trap cleanup EXIT
  trap '((BASH_SUBSHELL)) || oikosctl compose logs --tail 25 2>&1 | cut -c1-300' ERR
  SIGN_IN_PASSWORD=$(openssl rand -hex 12) oikosctl init --user tester --email tester@example.org --name 'Test Person' \
    --offline "$work/offline" --recipient "$(age-keygen -y "$SOPS_AGE_KEY_FILE")" >/dev/null
}
