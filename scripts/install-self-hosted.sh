#!/usr/bin/env sh
# =============================================================================
# FERQORA Self-Hosted Community Edition Installer
# Supports both interactive and `--non-interactive` modes.
# Generates high-entropy secrets (chmod 600 .env), validates Docker Compose,
# builds production images, starts the stack, and verifies readiness.
# NEVER prints secret values to stdout.
# =============================================================================
set -eu

NON_INTERACTIVE=0
ENV_FILE=".env"
COMPOSE_FILE="deploy/compose/docker-compose.yml"
PUBLIC_DOMAIN="localhost"
HTTP_PORT="8080"
STORE_NAME="FERQORA Store"
CURRENCY="USD"
SKIP_START=0

for arg in "$@"; do
  case "$arg" in
    --non-interactive) NON_INTERACTIVE=1 ;;
    --skip-start) SKIP_START=1 ;;
    --env-file=*) ENV_FILE="${arg#*=}" ;;
    --domain=*) PUBLIC_DOMAIN="${arg#*=}" ;;
    --port=*) HTTP_PORT="${arg#*=}" ;;
    --store-name=*) STORE_NAME="${arg#*=}" ;;
    --currency=*) CURRENCY="${arg#*=}" ;;
    -h|--help)
      cat <<'USAGE'
Usage: ./scripts/install-self-hosted.sh [OPTIONS]
  --non-interactive     Run without interactive prompts (requires clean target or existing .env)
  --env-file=PATH       Target environment file (default: .env)
  --domain=HOST         Public store hostname (default: localhost)
  --port=PORT           Public reverse proxy port (default: 8080)
  --store-name=NAME     Public storefront display name (default: FERQORA Store)
  --currency=CODE       3-letter ISO-4217 currency code (default: USD)
  --skip-start          Generate & validate config only without building/starting containers
USAGE
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ERROR: Required command '$1' is not installed." >&2
    exit 1
  fi
}

require_cmd docker
require_cmd openssl

gen_secret() {
  openssl rand -hex "$1"
}

if [ "$NON_INTERACTIVE" -eq 0 ] && [ ! -f "$ENV_FILE" ]; then
  printf "Public store domain [%s]: " "$PUBLIC_DOMAIN"
  read -r input_domain || true
  [ -n "${input_domain:-}" ] && PUBLIC_DOMAIN="$input_domain"

  printf "Public HTTP port [%s]: " "$HTTP_PORT"
  read -r input_port || true
  [ -n "${input_port:-}" ] && HTTP_PORT="$input_port"

  printf "Store display name [%s]: " "$STORE_NAME"
  read -r input_name || true
  [ -n "${input_name:-}" ] && STORE_NAME="$input_name"

  printf "Default currency (USD/EUR/GBP/VND/JPY) [%s]: " "$CURRENCY"
  read -r input_curr || true
  [ -n "${input_curr:-}" ] && CURRENCY="$input_curr"
fi

get_env_val() {
  # Reads the last non-comment assignment for $1 from $ENV_FILE without printing it
  grep -E "^${1}=" "$ENV_FILE" 2>/dev/null | tail -n1 | cut -d= -f2- || true
}

if [ -f "$ENV_FILE" ]; then
  echo "Using existing environment file: $ENV_FILE (preserving existing secrets)"
  chmod 600 "$ENV_FILE"

  EXISTING_PG_USER="$(get_env_val POSTGRES_USER)"
  [ -z "$EXISTING_PG_USER" ] && EXISTING_PG_USER="ferqora"
  EXISTING_PG_PASS="$(get_env_val POSTGRES_PASSWORD)"
  EXISTING_RT_USER="$(get_env_val POSTGRES_RUNTIME_USER)"
  EXISTING_RT_PASS="$(get_env_val POSTGRES_RUNTIME_PASSWORD)"

  if [ -n "$EXISTING_RT_USER" ] && [ -n "$EXISTING_RT_PASS" ]; then
    if [ "$EXISTING_RT_USER" = "$EXISTING_PG_USER" ]; then
      echo "ERROR: $ENV_FILE sets POSTGRES_RUNTIME_USER equal to privileged POSTGRES_USER ('$EXISTING_PG_USER')." >&2
      echo "Recovery: Set a distinct non-superuser POSTGRES_RUNTIME_USER (e.g., ferqora_app) and separate POSTGRES_RUNTIME_PASSWORD in $ENV_FILE, then re-run installer." >&2
      exit 1
    fi
    if [ -n "$EXISTING_PG_PASS" ] && [ "$EXISTING_RT_PASS" = "$EXISTING_PG_PASS" ]; then
      echo "ERROR: $ENV_FILE reuses POSTGRES_PASSWORD for POSTGRES_RUNTIME_PASSWORD." >&2
      echo "Recovery: Generate a distinct POSTGRES_RUNTIME_PASSWORD (openssl rand -hex 24) in $ENV_FILE, then re-run installer." >&2
      exit 1
    fi
    echo "Existing least-privilege runtime DB credentials verified (not rotated)."
  elif [ -z "$EXISTING_RT_USER" ] && [ -z "$EXISTING_RT_PASS" ]; then
    UPGRADE_RT_USER="ferqora_app"
    if [ "$EXISTING_PG_USER" = "ferqora_app" ]; then
      UPGRADE_RT_USER="ferqora_runtime_app"
    fi
    UPGRADE_RT_PASS="$(gen_secret 24)"
    umask 077
    TMP_ENV="${ENV_FILE}.tmp.$$"
    # Strip any blank/empty placeholder lines for the two runtime keys while preserving all other lines verbatim
    grep -Ev '^(POSTGRES_RUNTIME_USER|POSTGRES_RUNTIME_PASSWORD)=[[:space:]]*$' "$ENV_FILE" > "$TMP_ENV" || true
    printf 'POSTGRES_RUNTIME_USER=%s\nPOSTGRES_RUNTIME_PASSWORD=%s\n' "$UPGRADE_RT_USER" "$UPGRADE_RT_PASS" >> "$TMP_ENV"
    chmod 600 "$TMP_ENV"
    mv "$TMP_ENV" "$ENV_FILE"
    echo "Upgraded legacy $ENV_FILE with dedicated least-privilege POSTGRES_RUNTIME_USER=${UPGRADE_RT_USER} (existing secrets preserved, mode 600)."
  elif [ -n "$EXISTING_RT_USER" ] && [ -z "$EXISTING_RT_PASS" ]; then
    if [ "$EXISTING_RT_USER" = "$EXISTING_PG_USER" ]; then
      echo "ERROR: $ENV_FILE has POSTGRES_RUNTIME_USER equal to POSTGRES_USER and blank POSTGRES_RUNTIME_PASSWORD." >&2
      echo "Recovery: Set a distinct POSTGRES_RUNTIME_USER (e.g., ferqora_app) and POSTGRES_RUNTIME_PASSWORD in $ENV_FILE." >&2
      exit 1
    fi
    UPGRADE_RT_PASS="$(gen_secret 24)"
    umask 077
    TMP_ENV="${ENV_FILE}.tmp.$$"
    grep -Ev '^POSTGRES_RUNTIME_PASSWORD=[[:space:]]*$' "$ENV_FILE" > "$TMP_ENV" || true
    printf 'POSTGRES_RUNTIME_PASSWORD=%s\n' "$UPGRADE_RT_PASS" >> "$TMP_ENV"
    chmod 600 "$TMP_ENV"
    mv "$TMP_ENV" "$ENV_FILE"
    echo "Populated missing POSTGRES_RUNTIME_PASSWORD for POSTGRES_RUNTIME_USER=${EXISTING_RT_USER} in $ENV_FILE (existing secrets preserved, mode 600)."
  else
    echo "ERROR: $ENV_FILE defines POSTGRES_RUNTIME_PASSWORD without POSTGRES_RUNTIME_USER (partial runtime credentials)." >&2
    echo "Recovery: Explicitly set POSTGRES_RUNTIME_USER (e.g., ferqora_app, distinct from POSTGRES_USER) in $ENV_FILE, then re-run installer." >&2
    exit 1
  fi
else
  PG_PASS="$(gen_secret 24)"
  PG_RUNTIME_PASS="$(gen_secret 24)"
  MASTER_KEY="$(gen_secret 32)"
  SESSION_SECRET="$(gen_secret 32)"
  STRIPE_WH="whsec_$(gen_secret 24)"

  if [ "$PUBLIC_DOMAIN" = "localhost" ] || [ "$PUBLIC_DOMAIN" = "127.0.0.1" ]; then
    CORS_ORIGIN="http://${PUBLIC_DOMAIN}:${HTTP_PORT}"
  else
    CORS_ORIGIN="https://${PUBLIC_DOMAIN}"
  fi

  umask 077
  cat > "$ENV_FILE" <<EOF
FERQORA_ENV=production
FERQORA_HTTP_BIND=0.0.0.0
FERQORA_HTTP_PORT=${HTTP_PORT}
POSTGRES_USER=ferqora
POSTGRES_DB=ferqora
POSTGRES_PASSWORD=${PG_PASS}
POSTGRES_RUNTIME_USER=ferqora_app
POSTGRES_RUNTIME_PASSWORD=${PG_RUNTIME_PASS}
FERQORA_MASTER_KEY=${MASTER_KEY}
FERQORA_SESSION_SECRET=${SESSION_SECRET}
FERQORA_STRIPE_WEBHOOK_SECRET=${STRIPE_WH}
FERQORA_DB_MAX_CONNECTIONS=20
FERQORA_REQUEST_TIMEOUT_MS=15000
FERQORA_MAX_BODY_BYTES=1048576
FERQORA_TRUST_PROXY_HEADERS=true
FERQORA_CORS_ALLOWED_ORIGINS=${CORS_ORIGIN}
FERQORA_WORKER_BATCH_SIZE=25
FERQORA_WORKER_POLL_INTERVAL_MS=1000
FERQORA_PUBLIC_API_BASE_URL=/api/v1
FERQORA_PUBLIC_PUBLISHABLE_KEY=
FERQORA_PUBLIC_STORE_NAME=${STORE_NAME}
FERQORA_PUBLIC_CURRENCY=${CURRENCY}
FERQORA_PUBLIC_LOCALE=en-US
FERQORA_PUBLIC_DOMAIN=${PUBLIC_DOMAIN}
FERQORA_PUBLIC_SUPPORT_EMAIL=support@${PUBLIC_DOMAIN}
EOF
  chmod 600 "$ENV_FILE"
  echo "Generated hardened environment file at $ENV_FILE (mode 600; secrets redacted)."
fi

docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" config --quiet
echo "Docker Compose configuration validated."

if [ "$SKIP_START" -eq 1 ]; then
  echo "Skipping container startup (--skip-start)."
  exit 0
fi

docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" up -d --build
echo "Waiting for FERQORA readiness..."
docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" exec -T ferqora-api /usr/local/bin/ferqora doctor --api-url http://127.0.0.1:8080/readyz

cat <<'NEXT'

FERQORA stack is healthy! Next steps:
1. Bootstrap your initial Owner Admin + Storefront Publishable Key (password via env, never CLI flag):
   FERQORA_BOOTSTRAP_ADMIN_PASSWORD='<strong-password>' \
     docker compose -f deploy/compose/docker-compose.yml exec -T -e FERQORA_BOOTSTRAP_ADMIN_PASSWORD ferqora-api \
     ferqora bootstrap-admin --store-slug my-store --store-name "My Store" --email owner@example.com --full-name "Store Owner" --create-publishable-key
2. Copy the printed `storefront_publishable_key` into FERQORA_PUBLIC_PUBLISHABLE_KEY in .env, then run:
   docker compose -f deploy/compose/docker-compose.yml up -d storefront
3. Enroll your TOTP MFA authenticator using `totp_secret_base32` and sign in at /admin/.
NEXT
