#!/bin/sh
# =============================================================================
# FERQORA Runtime Storefront Config Generator (Strict Public Allowlist)
# Generates /tmp/storefront-runtime/storefront-config.json atomically.
# NEVER reads or emits database, JWT, session, webhook, TOTP, or master secrets.
# =============================================================================
set -eu

OUT_FILE="${1:-/tmp/storefront-runtime/storefront-config.json}"
OUT_DIR="$(dirname "$OUT_FILE")"
mkdir -p "$OUT_DIR"

API_BASE="${FERQORA_PUBLIC_API_BASE_URL:-/api/v1}"
PUBLISHABLE_KEY="${FERQORA_PUBLIC_PUBLISHABLE_KEY:-}"
STORE_NAME="${FERQORA_PUBLIC_STORE_NAME:-FERQORA Store}"
DEFAULT_CURRENCY="${FERQORA_PUBLIC_CURRENCY:-USD}"
DEFAULT_LOCALE="${FERQORA_PUBLIC_LOCALE:-en-US}"
PUBLIC_DOMAIN="${FERQORA_PUBLIC_DOMAIN:-}"
SUPPORT_EMAIL="${FERQORA_PUBLIC_SUPPORT_EMAIL:-}"

validate_no_unsafe_chars() {
  label="$1"
  val="$2"
  case "$val" in
    *"<"*|*">"*|*"\""*|*"\\"*|*"\`"*)
      echo "ERROR: $label contains forbidden characters" >&2
      exit 1
      ;;
  esac
  # Reject newlines / CR / control characters
  cleaned="$(printf '%s' "$val" | tr -d '\000-\037\177')"
  if [ "$cleaned" != "$val" ]; then
    echo "ERROR: $label contains control characters" >&2
    exit 1
  fi
}

validate_no_unsafe_chars "FERQORA_PUBLIC_API_BASE_URL" "$API_BASE"
validate_no_unsafe_chars "FERQORA_PUBLIC_PUBLISHABLE_KEY" "$PUBLISHABLE_KEY"
validate_no_unsafe_chars "FERQORA_PUBLIC_STORE_NAME" "$STORE_NAME"
validate_no_unsafe_chars "FERQORA_PUBLIC_CURRENCY" "$DEFAULT_CURRENCY"
validate_no_unsafe_chars "FERQORA_PUBLIC_LOCALE" "$DEFAULT_LOCALE"
validate_no_unsafe_chars "FERQORA_PUBLIC_DOMAIN" "$PUBLIC_DOMAIN"
validate_no_unsafe_chars "FERQORA_PUBLIC_SUPPORT_EMAIL" "$SUPPORT_EMAIL"

case "$API_BASE" in
  /*|https://*|http://*) ;;
  *)
    echo "ERROR: FERQORA_PUBLIC_API_BASE_URL must start with '/', 'https://', or 'http://'" >&2
    exit 1
    ;;
esac

case "$DEFAULT_CURRENCY" in
  [A-Z][A-Z][A-Z]) ;;
  *)
    echo "ERROR: FERQORA_PUBLIC_CURRENCY must be a 3-letter uppercase ISO-4217 code" >&2
    exit 1
    ;;
esac

if [ -n "$PUBLISHABLE_KEY" ]; then
  case "$PUBLISHABLE_KEY" in
    pk_*) ;;
    *)
      echo "ERROR: FERQORA_PUBLIC_PUBLISHABLE_KEY must be a public publishable key starting with 'pk_'" >&2
      exit 1
      ;;
  esac
fi

TMP_FILE="$(mktemp "${OUT_DIR}/.storefront-config.XXXXXX")"
cat > "$TMP_FILE" <<EOF
{
  "apiBaseUrl": "${API_BASE}",
  "publishableKey": "${PUBLISHABLE_KEY}",
  "defaultCurrency": "${DEFAULT_CURRENCY}",
  "defaultLocale": "${DEFAULT_LOCALE}",
  "storeName": "${STORE_NAME}",
  "publicDomain": "${PUBLIC_DOMAIN}",
  "supportEmail": "${SUPPORT_EMAIL}"
}
EOF

chmod 0644 "$TMP_FILE"
mv -f "$TMP_FILE" "$OUT_FILE"
