#!/usr/bin/env bash
# =============================================================================
# FERQORA Static Alpine RSA Public Key Extractor (P5-14-R7 CI-1 Remediation)
#
# Extracts `/etc/apk/keys/*.rsa.pub` from SHA-256-pinned base images across
# BOTH `linux/amd64` and `linux/arm64` WITHOUT starting any container or
# executing any ARM64 binary on an AMD64 runner:
#   - Uses `docker create --platform <plat> <ref>` (never `docker run`).
#   - Uses `docker cp <cid>:/etc/apk/keys/. <stage_dir>/`.
#   - Guarantees container & temp-dir cleanup via `trap cleanup EXIT`.
#   - Validates every extracted key is a regular PEM RSA public key via OpenSSL,
#     enforces byte-exact identity across overlapping key filenames, and requires
#     both official Alpine signing keys (`6165ee59` x86_64 & `616ae350` aarch64).
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
LOCKFILE="${ROOT_DIR}/deploy/compose/base-images.lock.json"
OUT_DIR=""
NO_PULL="false"
PLATFORMS_CSV="linux/amd64,linux/arm64"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --out-dir)
      OUT_DIR="${2:-}"
      shift 2
      ;;
    --lockfile)
      LOCKFILE="${2:-}"
      shift 2
      ;;
    --platforms)
      PLATFORMS_CSV="${2:-}"
      shift 2
      ;;
    --no-pull)
      NO_PULL="true"
      shift 1
      ;;
    *)
      echo "FAIL: unknown argument '$1'" >&2
      exit 1
      ;;
  esac
done

if [ -z "${OUT_DIR}" ]; then
  echo "FAIL: --out-dir is required" >&2
  exit 1
fi
if [ -L "${OUT_DIR}" ]; then
  echo "FAIL: --out-dir must not be a symlink: ${OUT_DIR}" >&2
  exit 1
fi
if [ -L "${LOCKFILE}" ] || [ ! -f "${LOCKFILE}" ]; then
  echo "FAIL: lockfile missing or symlink: ${LOCKFILE}" >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"

CREATED_CIDS=()
STAGE_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/ferqora-apk-keys-stage.XXXXXX")"

cleanup() {
  local cid
  for cid in "${CREATED_CIDS[@]:-}"; do
    if [ -n "${cid}" ]; then
      docker rm -f "${cid}" >/dev/null 2>&1 || true
    fi
  done
  rm -rf "${STAGE_ROOT}" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

resolve_locked_refs() {
  python3 - "${LOCKFILE}" "${PLATFORMS_CSV}" <<'PY'
import json
import re
import sys

lock_path, platforms_csv = sys.argv[1:]
SUPPORTED_PLATFORMS = ("linux/amd64", "linux/arm64")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
IMAGE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._/:@-]*$")

req_platforms = [p.strip() for p in platforms_csv.split(",") if p.strip()]
if not req_platforms:
    raise SystemExit("FAIL: empty platform list")
if len(set(req_platforms)) != len(req_platforms):
    raise SystemExit(f"FAIL: duplicate platform in requested list: {req_platforms}")
for plat in req_platforms:
    if plat not in SUPPORTED_PLATFORMS:
        raise SystemExit(f"FAIL: unsupported platform '{plat}'; supported={list(SUPPORTED_PLATFORMS)}")

try:
    with open(lock_path, encoding="utf-8") as handle:
        lock = json.load(handle)
except Exception as exc:
    raise SystemExit(f"FAIL: unreadable lockfile JSON: {exc}")

if not isinstance(lock, dict):
    raise SystemExit("FAIL: lockfile root must be a JSON object")

lock_req_plats = lock.get("required_platforms")
if not isinstance(lock_req_plats, list) or not lock_req_plats:
    raise SystemExit("FAIL: lockfile missing required_platforms list")
for lp in lock_req_plats:
    if lp not in SUPPORTED_PLATFORMS:
        raise SystemExit(f"FAIL: unsupported platform in lockfile required_platforms: {lp}")

base_images = lock.get("base_images")
if not isinstance(base_images, dict):
    raise SystemExit("FAIL: lockfile missing base_images mapping")

seen_child_digests: set[str] = set()
output_rows: list[str] = []

for image_key, tag_prefix in (("alpine:3.20", "alpine-320"), ("nginx:alpine", "nginx-alpine")):
    entry = base_images.get(image_key)
    if not isinstance(entry, dict):
        raise SystemExit(f"FAIL: missing base_images entry: {image_key}")
    image = entry.get("image")
    if not isinstance(image, str) or image != image_key or not IMAGE_NAME_RE.fullmatch(image):
        raise SystemExit(f"FAIL: invalid or mismatched canonical image name for {image_key}: {image!r}")
    index_digest = entry.get("index_digest")
    if not isinstance(index_digest, str) or not DIGEST_RE.fullmatch(index_digest):
        raise SystemExit(f"FAIL: invalid index digest in lockfile: {image_key}")
    platforms_map = entry.get("platforms")
    if not isinstance(platforms_map, dict):
        raise SystemExit(f"FAIL: missing platforms entry in lockfile: {image_key}")

    per_image_digests: set[str] = set()
    for plat in req_platforms:
        platform_entry = platforms_map.get(plat)
        if not isinstance(platform_entry, dict):
            raise SystemExit(f"FAIL: missing platform entry in lockfile: {image_key} {plat}")
        platform_os, platform_arch = plat.split("/", 1)
        if platform_entry.get("os") != platform_os:
            raise SystemExit(
                f"FAIL: lockfile platform OS mismatch for {image_key} {plat}: "
                f"got {platform_entry.get('os')!r}, expected {platform_os!r}"
            )
        if platform_entry.get("architecture") != platform_arch:
            raise SystemExit(
                f"FAIL: lockfile platform architecture mismatch for {image_key} {plat}: "
                f"got {platform_entry.get('architecture')!r}, expected {platform_arch!r}"
            )
        platform_digest = platform_entry.get("digest")
        if not isinstance(platform_digest, str) or not DIGEST_RE.fullmatch(platform_digest):
            raise SystemExit(f"FAIL: invalid or missing platform digest in lockfile: {image_key} {plat}")
        if platform_digest == index_digest:
            raise SystemExit(f"FAIL: expected a platform child digest, got index digest: {image_key} {plat}")
        if platform_digest in per_image_digests or platform_digest in seen_child_digests:
            raise SystemExit(f"FAIL: duplicate platform child digest in lockfile: {image_key} {plat} ({platform_digest})")
        per_image_digests.add(platform_digest)
        seen_child_digests.add(platform_digest)
        output_rows.append(f"{image}@{platform_digest}\t{plat}\t{tag_prefix}-{platform_arch}")

for row in output_rows:
    print(row)
PY
}

# Always pull the platform-specific child manifest, never the shared multi-platform
# index digest. Docker/Moby can reject sequential pulls of one index digest for
# different platforms with "cannot overwrite digest" when the local image store
# tries to associate the same digest with two platform-specific image records.
EXTRACTION_SPECS=()
while IFS= read -r spec_line; do
  [ -n "${spec_line}" ] && EXTRACTION_SPECS+=("${spec_line}")
done < <(resolve_locked_refs)
if [ "${#EXTRACTION_SPECS[@]}" -lt 2 ]; then
  echo "FAIL: failed to resolve locked platform-specific child references" >&2
  exit 1
fi

extract_one() {
  local ref="$1"
  local plat="$2"
  local tag="$3"
  local stage="${STAGE_ROOT}/${tag}"
  mkdir -p "${stage}"

  if [ "${NO_PULL}" != "true" ]; then
    docker pull --quiet --platform "${plat}" "${ref}" >/dev/null
  fi

  local cid
  cid="$(docker create --platform "${plat}" "${ref}")"
  if [ -z "${cid}" ]; then
    echo "FAIL: docker create returned empty container id for ${ref} (${plat})" >&2
    exit 1
  fi
  CREATED_CIDS+=("${cid}")

  docker cp "${cid}:/etc/apk/keys/." "${stage}/"
  docker rm -f "${cid}" >/dev/null 2>&1 || true

  local found=0
  local f base dst
  for f in "${stage}"/*.rsa.pub; do
    [ -e "${f}" ] || continue
    if [ -L "${f}" ] || [ ! -f "${f}" ]; then
      echo "FAIL: unsafe or non-regular key file extracted: ${f}" >&2
      exit 1
    fi
    if ! openssl pkey -pubin -in "${f}" -noout >/dev/null 2>&1; then
      echo "FAIL: extracted key is not a valid PEM public key: ${f}" >&2
      exit 1
    fi
    base="$(basename "${f}")"
    dst="${OUT_DIR}/${base}"
    if [ -L "${dst}" ]; then
      echo "FAIL: destination key path is a symlink: ${dst}" >&2
      exit 1
    fi
    if [ -f "${dst}" ]; then
      if ! cmp -s "${f}" "${dst}"; then
        echo "FAIL: conflicting key bytes for ${base} across base images/platforms" >&2
        exit 1
      fi
    else
      cp "${f}" "${dst}"
      chmod 0644 "${dst}"
    fi
    found=$((found + 1))
  done
  if [ "${found}" -lt 1 ]; then
    echo "FAIL: no *.rsa.pub keys extracted from ${ref} (${plat})" >&2
    exit 1
  fi
}

for spec_line in "${EXTRACTION_SPECS[@]}"; do
  IFS=$'\t' read -r ref plat tag <<< "${spec_line}"
  extract_one "${ref}" "${plat}" "${tag}"
done

# Assert mandatory official Alpine signing keys for BOTH x86_64 and aarch64
REQUIRED_KEYS=(
  "alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub"
  "alpine-devel@lists.alpinelinux.org-616ae350.rsa.pub"
)
for req in "${REQUIRED_KEYS[@]}"; do
  if [ ! -f "${OUT_DIR}/${req}" ]; then
    echo "FAIL: required official Alpine RSA key missing after extraction: ${req}" >&2
    exit 1
  fi
done

KEY_COUNT="$(find "${OUT_DIR}" -maxdepth 1 -type f -name '*.rsa.pub' | wc -l | tr -d ' ')"
KEY_DIGESTS_SHA256="$(
  python3 - "${OUT_DIR}" <<'PY'
import hashlib, sys
from pathlib import Path
d = Path(sys.argv[1])
lines = []
for p in sorted(d.glob("*.rsa.pub")):
    lines.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}")
print(hashlib.sha256(("\n".join(lines) + "\n").encode("utf-8")).hexdigest())
PY
)"
echo "ALPINE_KEYS_EXTRACTED_STATIC: count=${KEY_COUNT}, method=docker_create_cp_no_exec, bundle_sha256=${KEY_DIGESTS_SHA256}"
