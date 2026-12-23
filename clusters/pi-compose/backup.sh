#!/usr/bin/env bash
# Nightly backup for the Pi deployment (#386): live pg_dump, then retention
# pruning.
#
# Usage:  ./backup.sh [target-dir]      (default: /mnt/backup/modulo)
# Cron:   15 3 * * *  /home/pi/Oikos/clusters/pi-compose/backup.sh >> /var/log/modulo-backup.log 2>&1
#
# GoBD note: these backups are what make the vault's retention promises real.
# Point the target at an external disk, and test a restore (see README).

set -euo pipefail
cd "$(dirname "$0")"

BACKUP_DIR="${1:-/mnt/backup/modulo}"
KEEP_DAYS="${KEEP_DAYS:-30}"
COMPOSE=(docker compose -f docker-compose.pi.yml)
STAMP="$(date +%Y%m%d-%H%M%S)"

# Load POSTGRES_* etc. for the dump commands.
if [[ -f .env ]]; then
  set -a
  # shellcheck disable=SC1091
  source ./.env
  set +a
fi

mkdir -p "$BACKUP_DIR"

echo "[$STAMP] postgres: live dump"
"${COMPOSE[@]}" exec -T db pg_dump -U "${POSTGRES_USER:-modulo}" "${POSTGRES_DB:-modulodb}" \
  | gzip > "$BACKUP_DIR/postgres-$STAMP.sql.gz"
# Passkeys and lasting sign-ins; needs generated/sign-in/secrets/storage to be of use.
"${COMPOSE[@]}" exec -T db pg_dump -U "${POSTGRES_USER:-modulo}" authelia \
  | gzip > "$BACKUP_DIR/authelia-$STAMP.sql.gz"

echo "[$STAMP] pruning backups older than $KEEP_DAYS days"
find "$BACKUP_DIR" \( -name 'postgres-*.sql.gz' -o -name 'authelia-*.sql.gz' \) -mtime "+$KEEP_DAYS" -delete

echo "[$STAMP] done:"
# shellcheck disable=SC2012 # a human-readable listing of the newest backups
ls -lht "$BACKUP_DIR" | head -6
