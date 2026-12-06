#!/usr/bin/env bash
# FERQORA Private Pilot Deployment Verification (`deploy/pilot/scripts/verify-deployment.sh`)
set -euo pipefail

ENV_FILE="${1:-deploy/pilot/.env}"
PROJECT="${2:-ferqora-pilot}"
ROOT_DIR="$(cd "$(dirname "$0")/../../.." && pwd)"

BIND="$(grep -E '^FERQORA_HTTP_BIND=' "$ENV_FILE" | cut -d= -f2- || echo '127.0.0.1')"
PORT="$(grep -E '^FERQORA_HTTP_PORT=' "$ENV_FILE" | cut -d= -f2- || echo '18080')"
[ -z "$BIND" ] && BIND="127.0.0.1"
[ "$BIND" = "0.0.0.0" ] && BIND="127.0.0.1"
BASE="http://${BIND}:${PORT}"

# 1. Verify /healthz and /readyz
curl -fsS "${BASE}/healthz" | grep -q '"status":"ok"'
curl -fsS "${BASE}/readyz" | grep -q '"status":"ready"'

# 2. Verify hardened security headers & noindex tag on private pilot proxy
HDRS="$(curl -fsSI "${BASE}/")"
echo "$HDRS" | grep -iq 'x-content-type-options: nosniff'
echo "$HDRS" | grep -iq 'x-frame-options: DENY'
echo "$HDRS" | grep -iq 'x-robots-tag: noindex'

# 3. Verify /storefront-config.json contains zero backend secrets
CFG_JSON="$(curl -fsS "${BASE}/storefront-config.json")"
if echo "$CFG_JSON" | grep -Eiq 'DATABASE_URL|MASTER_KEY|SESSION_SECRET|whsec_|POSTGRES_PASSWORD|POSTGRES_RUNTIME_PASSWORD'; then
  echo "FAIL: /storefront-config.json leaked sensitive keys" >&2
  exit 1
fi

# 4. Verify PostgreSQL has zero host port bindings
PG_CID="$(docker compose --env-file "$ENV_FILE" -f "$ROOT_DIR/deploy/compose/docker-compose.yml" -f "$ROOT_DIR/deploy/pilot/docker-compose.pilot.yml" -p "$PROJECT" ps -q postgres)"
PG_PORTS="$(docker inspect --format '{{json .NetworkSettings.Ports}}' "$PG_CID")"
if echo "$PG_PORTS" | grep -q '"HostPort"'; then
  echo "FAIL: PostgreSQL container has exposed host ports: $PG_PORTS" >&2
  exit 1
fi

# 5. Run ferqora doctor inside ferqora-api
docker compose --env-file "$ENV_FILE" \
  -f "$ROOT_DIR/deploy/compose/docker-compose.yml" \
  -f "$ROOT_DIR/deploy/pilot/docker-compose.pilot.yml" \
  -p "$PROJECT" \
  exec -T ferqora-api /usr/local/bin/ferqora doctor --api-url http://127.0.0.1:8080/readyz

echo "PILOT_DEPLOYMENT_VERIFIED: endpoint=${BASE}, postgres_private=true, doctor=PASS"
