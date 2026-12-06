#!/usr/bin/env bash
# FERQORA Private Pilot Preflight Validator (`deploy/pilot/scripts/preflight.sh`)
set -euo pipefail

ENV_FILE="${1:-deploy/pilot/.env}"
ROOT_DIR="$(cd "$(dirname "$0")/../../.." && pwd)"

command -v docker >/dev/null 2>&1 || { echo "FAIL: docker is required" >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "FAIL: docker compose v2 is required" >&2; exit 1; }

if [ ! -f "$ENV_FILE" ]; then
  echo "FAIL: Pilot env file not found at '$ENV_FILE' (copy deploy/pilot/pilot.env.example and chmod 600)" >&2
  exit 1
fi

# Verify mode 0600 on env file (macOS & Linux compatible)
if stat -f "%Lp" "$ENV_FILE" >/dev/null 2>&1; then
  PERM="$(stat -f "%Lp" "$ENV_FILE")"
else
  PERM="$(stat -c "%a" "$ENV_FILE")"
fi
if [ "$PERM" != "600" ]; then
  echo "FAIL: '$ENV_FILE' has mode $PERM; expected 600 (run chmod 600 '$ENV_FILE')" >&2
  exit 1
fi

# Reject placeholders, dev credentials, wildcard CORS, or live Stripe keys in active lines
ACTIVE_LINES="$(grep -Ev '^[[:space:]]*(#|$)' "$ENV_FILE" || true)"
if printf '%s\n' "$ACTIVE_LINES" | grep -Eq 'REPLACE_WITH_|dev_only|default_sandbox|override_me'; then
  echo "FAIL: '$ENV_FILE' still contains placeholder or dev credentials" >&2
  exit 1
fi
if printf '%s\n' "$ACTIVE_LINES" | grep -Eq '^FERQORA_CORS_ALLOWED_ORIGINS=\*$'; then
  echo "FAIL: Wildcard CORS '*' is forbidden in pilot configuration" >&2
  exit 1
fi
if printf '%s\n' "$ACTIVE_LINES" | grep -Eq 'sk_live_|pk_live_51'; then
  echo "FAIL: Live Stripe credentials are forbidden before EXT-STRIPE-LIVE-01 sign-off" >&2
  exit 1
fi

# Verify mandatory least-privilege runtime DB credentials are present and distinct from migration owner
PG_USER="$(printf '%s\n' "$ACTIVE_LINES" | grep -E '^POSTGRES_USER=' | tail -n1 | cut -d= -f2- || true)"
PG_PASS="$(printf '%s\n' "$ACTIVE_LINES" | grep -E '^POSTGRES_PASSWORD=' | tail -n1 | cut -d= -f2- || true)"
RT_USER="$(printf '%s\n' "$ACTIVE_LINES" | grep -E '^POSTGRES_RUNTIME_USER=' | tail -n1 | cut -d= -f2- || true)"
RT_PASS="$(printf '%s\n' "$ACTIVE_LINES" | grep -E '^POSTGRES_RUNTIME_PASSWORD=' | tail -n1 | cut -d= -f2- || true)"
if [ -z "$RT_USER" ] || [ -z "$RT_PASS" ]; then
  echo "FAIL: POSTGRES_RUNTIME_USER and POSTGRES_RUNTIME_PASSWORD are required in pilot configuration (zero superuser fallback)" >&2
  exit 1
fi
if [ "$RT_USER" = "${PG_USER:-ferqora}" ]; then
  echo "FAIL: POSTGRES_RUNTIME_USER must differ from privileged migration user POSTGRES_USER" >&2
  exit 1
fi
if [ -n "$PG_PASS" ] && [ "$RT_PASS" = "$PG_PASS" ]; then
  echo "FAIL: POSTGRES_RUNTIME_PASSWORD must be distinct from POSTGRES_PASSWORD" >&2
  exit 1
fi

# Check available disk space (>= 2 GiB free)
AVAIL_KB="$(df -Pk "$ROOT_DIR" | awk 'NR==2 {print $4}')"
if [ "${AVAIL_KB:-0}" -lt 2097152 ]; then
  echo "WARN: Low disk space (< 2 GiB available: ${AVAIL_KB} KiB)" >&2
fi

# Validate merged Compose config
docker compose --env-file "$ENV_FILE" \
  -f "$ROOT_DIR/deploy/compose/docker-compose.yml" \
  -f "$ROOT_DIR/deploy/pilot/docker-compose.pilot.yml" \
  config --quiet

echo "PILOT_PREFLIGHT_PASSED: env_mode=600, compose_config=OK, disk_free_kib=${AVAIL_KB}"
