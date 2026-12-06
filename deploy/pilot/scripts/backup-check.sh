#!/usr/bin/env bash
# FERQORA Backup Age, Permissions & Checksum Health Check (`deploy/pilot/scripts/backup-check.sh`)
set -euo pipefail

BACKUP_DIR="${1:-/var/backups/ferqora-pilot}"
MAX_AGE_HOURS="${2:-26}"

if [ ! -d "$BACKUP_DIR" ]; then
  echo "FAIL: Backup directory '$BACKUP_DIR' does not exist" >&2
  exit 1
fi

LATEST="$(ls -1t "${BACKUP_DIR}"/ferqora_pilot_*.dump 2>/dev/null | head -n 1 || true)"
if [ -z "$LATEST" ] || [ ! -f "$LATEST" ]; then
  echo "FAIL: No backup .dump files found in '$BACKUP_DIR'" >&2
  exit 1
fi

SHA_FILE="${LATEST}.sha256"
if [ ! -f "$SHA_FILE" ]; then
  echo "FAIL: Missing .sha256 sidecar for '$LATEST'" >&2
  exit 1
fi

if stat -f "%Lp" "$LATEST" >/dev/null 2>&1; then
  PERM="$(stat -f "%Lp" "$LATEST")"
  MTIME="$(stat -f "%m" "$LATEST")"
else
  PERM="$(stat -c "%a" "$LATEST")"
  MTIME="$(stat -c "%Y" "$LATEST")"
fi

if [ "$PERM" != "600" ]; then
  echo "FAIL: Backup '$LATEST' has mode $PERM; expected 600" >&2
  exit 1
fi

EXPECTED="$(awk '{print $1}' "$SHA_FILE")"
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "$LATEST" | awk '{print $1}')"
else
  ACTUAL="$(shasum -a 256 "$LATEST" | awk '{print $1}')"
fi
if [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "FAIL: Backup checksum mismatch for '$LATEST'" >&2
  exit 1
fi

NOW="$(date -u +%s)"
AGE_HOURS="$(( (NOW - MTIME) / 3600 ))"
if [ "$AGE_HOURS" -gt "$MAX_AGE_HOURS" ]; then
  echo "FAIL: Latest backup '$LATEST' is ${AGE_HOURS}h old (threshold: ${MAX_AGE_HOURS}h)" >&2
  exit 1
fi

echo "BACKUP_CHECK_PASSED: latest=$(basename "$LATEST"), mode=600, checksum=OK, age_hours=${AGE_HOURS}"
