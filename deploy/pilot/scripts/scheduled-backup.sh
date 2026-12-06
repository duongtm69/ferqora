#!/usr/bin/env bash
# =============================================================================
# FERQORA Scheduled Pilot Backup Runner (`deploy/pilot/scripts/scheduled-backup.sh`)
#
# Guarantees:
#   - Atomic lock directory prevents overlapping backup runs
#   - Free disk space check before backup
#   - Executes `ferqora backup` (custom pg_dump + .sha256 + mode 0600 + TOC check)
#   - Verifies host SHA-256 checksum after copy
#   - Enforces retention count while NEVER deleting the last known-good backup
#   - Never prints database passwords or secrets
# =============================================================================
set -euo pipefail

ENV_FILE="${1:-deploy/pilot/.env}"
BACKUP_DIR="${2:-/var/backups/ferqora-pilot}"
PROJECT="${3:-ferqora-pilot}"
RETENTION_KEEP="${RETENTION_KEEP:-14}"
MIN_FREE_KIB="${MIN_FREE_KIB:-524288}"
ROOT_DIR="$(cd "$(dirname "$0")/../../.." && pwd)"

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

LOCK_DIR="${BACKUP_DIR}/.ferqora-backup.lock"
if ! mkdir "$LOCK_DIR" 2>/dev/null; then
  echo "FAIL: Another backup is already in progress (lock: $LOCK_DIR)" >&2
  exit 1
fi
trap 'rmdir "$LOCK_DIR" 2>/dev/null || true' EXIT

AVAIL_KB="$(df -Pk "$BACKUP_DIR" | awk 'NR==2 {print $4}')"
if [ "${AVAIL_KB:-0}" -lt "$MIN_FREE_KIB" ]; then
  echo "FAIL: Insufficient disk space in $BACKUP_DIR (${AVAIL_KB} KiB < ${MIN_FREE_KIB} KiB)" >&2
  exit 1
fi

STAMP="$(date -u +%Y%m%d_%H%M%S)"
FILENAME="ferqora_pilot_${STAMP}.dump"
TMP_IN_CTR="/tmp/${FILENAME}"
HOST_DUMP="${BACKUP_DIR}/${FILENAME}"
HOST_SHA="${HOST_DUMP}.sha256"

COMPOSE_ARGS=(
  --env-file "$ENV_FILE"
  -f "$ROOT_DIR/deploy/compose/docker-compose.yml"
  -f "$ROOT_DIR/deploy/pilot/docker-compose.pilot.yml"
  -p "$PROJECT"
)

# 1. Execute verified `ferqora backup` inside ferqora-api container
docker compose "${COMPOSE_ARGS[@]}" exec -T ferqora-api \
  /usr/local/bin/ferqora backup --output "$TMP_IN_CTR" --json >/dev/null

# 2. Extract dump + sha256 sidecar safely from tmpfs (docker cp cannot read tmpfs mounts on read-only containers)
(
  umask 077
  docker compose "${COMPOSE_ARGS[@]}" exec -T ferqora-api cat "$TMP_IN_CTR" > "$HOST_DUMP"
  docker compose "${COMPOSE_ARGS[@]}" exec -T ferqora-api cat "${TMP_IN_CTR}.sha256" > "$HOST_SHA"
)
docker compose "${COMPOSE_ARGS[@]}" exec -T ferqora-api rm -f "$TMP_IN_CTR" "${TMP_IN_CTR}.sha256"

chmod 600 "$HOST_DUMP" "$HOST_SHA"

# 3. Verify checksum on host
EXPECTED="$(awk '{print $1}' "$HOST_SHA")"
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "$HOST_DUMP" | awk '{print $1}')"
else
  ACTUAL="$(shasum -a 256 "$HOST_DUMP" | awk '{print $1}')"
fi
if [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "FAIL: Host backup checksum mismatch for $HOST_DUMP" >&2
  rm -f "$HOST_DUMP" "$HOST_SHA"
  exit 1
fi

# 4. Retention pruning — NEVER delete the newest/only known-good backup
if [ "$RETENTION_KEEP" -lt 1 ]; then
  RETENTION_KEEP=1
fi
mapfile_backups=()
while IFS= read -r f; do
  [ -n "$f" ] && mapfile_backups+=("$f")
done < <(ls -1t "${BACKUP_DIR}"/ferqora_pilot_*.dump 2>/dev/null || true)

COUNT="${#mapfile_backups[@]}"
PRUNED=0
if [ "$COUNT" -gt "$RETENTION_KEEP" ]; then
  idx=0
  for f in "${mapfile_backups[@]}"; do
    idx=$((idx + 1))
    if [ "$idx" -gt "$RETENTION_KEEP" ] && [ "$f" != "$HOST_DUMP" ]; then
      rm -f "$f" "${f}.sha256"
      PRUNED=$((PRUNED + 1))
    fi
  done
fi

BYTES="$(wc -c < "$HOST_DUMP" | tr -d ' ')"
echo "SCHEDULED_BACKUP_OK: file=${FILENAME}, bytes=${BYTES}, sha256=${ACTUAL}, retained=$((COUNT - PRUNED)), pruned=${PRUNED}"
