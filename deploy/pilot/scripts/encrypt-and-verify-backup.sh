#!/usr/bin/env bash
# =============================================================================
# FERQORA Authenticated Off-Host Backup Envelope Tool (A3 Local DR Readiness)
# Path: deploy/pilot/scripts/encrypt-and-verify-backup.sh
#
# Envelope Schema & Compatibility Policy:
#   - Current schema_version: `ferqora.backup.envelope.v2`
#   - Legacy `ferqora.backup.envelope.v1` manifests did NOT cover manifest
#     metadata under the HMAC and are REJECTED fail-closed (`UNSUPPORTED_LEGACY_MANIFEST_V1`).
#     Operators must re-seal legacy artifacts under v2; v1 is never silently
#     accepted as authenticated.
#
# Security Guarantees:
#   - Strictly offline: zero network calls, zero cloud credentials, zero secrets
#     passed on process CLI argv.
#   - Rejects key files that are symlinks, not mode 0600, or < 32 bytes.
#   - Derives separate domain-separated encryption and MAC subkeys via SHA-256:
#       enc_key = SHA256("ferqora-backup-enc-v2\0" || master_key)
#       mac_key = SHA256("ferqora-backup-mac-v2\0" || master_key)
#   - Encrypt-then-MAC over BOTH deterministic canonical manifest metadata AND
#     raw ciphertext bytes with explicit uint64 big-endian length prefixes:
#       HMAC-SHA256(
#         mac_key,
#         "ferqora-backup-etm-manifest-v2\0"
#         || uint64_be(len(canon_manifest_json)) || canon_manifest_json
#         || uint64_be(ciphertext_bytes) || raw_ciphertext_bytes
#       )
#   - Rejects missing, duplicated JSON keys, oversized (>16 KiB), malformed,
#     unknown, or inconsistent manifest metadata fail-closed BEFORE decryption.
#   - Both `verify` and `unseal` execute the identical pre-decryption and
#     post-decryption verification pipeline (ciphertext SHA-256 & byte length,
#     authenticated manifest & sidecar HMAC agreement, plaintext SHA-256 &
#     plaintext byte length). `unseal` never publishes output on any failure.
#   - Portable across macOS and Linux (bash + openssl + python3 stdlib).
# =============================================================================
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage:
  encrypt-and-verify-backup.sh seal   <dump_file> <key_file> <out_dir>
  encrypt-and-verify-backup.sh verify <enc_file>  <key_file>
  encrypt-and-verify-backup.sh unseal <enc_file>  <key_file> <out_dump_file>
EOF
  exit 2
}

[ "$#" -ge 3 ] || usage
CMD="$1"
shift

check_key_file() {
  local key_file="$1"
  if [ ! -f "$key_file" ] || [ -L "$key_file" ]; then
    echo "FAIL [INVALID_KEY_FILE]: Key file must be a regular non-symlink file: $key_file" >&2
    exit 1
  fi
  local perm
  if stat -f "%Lp" "$key_file" >/dev/null 2>&1; then
    perm="$(stat -f "%Lp" "$key_file")"
  else
    perm="$(stat -c "%a" "$key_file")"
  fi
  if [ "$perm" != "600" ]; then
    echo "FAIL [INSECURE_KEY_PERMISSIONS]: Key file '$key_file' has mode $perm; expected 600" >&2
    exit 1
  fi
  local sz
  sz="$(wc -c < "$key_file" | tr -d ' ')"
  if [ "${sz:-0}" -lt 32 ]; then
    echo "FAIL [WEAK_KEY_LENGTH]: Key file '$key_file' is ${sz} bytes; minimum 32 bytes required" >&2
    exit 1
  fi
}

WORK_DIR="$(mktemp -d)"
chmod 700 "$WORK_DIR"
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

derive_subkeys() {
  local key_file="$1"
  local enc_key_out="$2"
  local mac_key_out="$3"
  python3 - "$key_file" "$enc_key_out" "$mac_key_out" <<'PY'
import hashlib, os, sys
key_path, enc_out, mac_out = sys.argv[1], sys.argv[2], sys.argv[3]
raw = open(key_path, "rb").read()
if len(raw) < 32:
    print("FAIL [WEAK_KEY_LENGTH]: Minimum 32-byte key required", file=sys.stderr)
    sys.exit(1)
enc_key = hashlib.sha256(b"ferqora-backup-enc-v2\x00" + raw).hexdigest()
mac_key = hashlib.sha256(b"ferqora-backup-mac-v2\x00" + raw).digest()
for p, data in ((enc_out, enc_key.encode("ascii")), (mac_out, mac_key)):
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
PY
}

seal_manifest_and_mac() {
  local dump_file="$1"
  local enc_file="$2"
  local mac_key_file="$3"
  local mac_out="$4"
  local man_out="$5"
  python3 - "$dump_file" "$enc_file" "$mac_key_file" "$mac_out" "$man_out" <<'PY'
import datetime, hashlib, hmac, json, os, struct, sys
from pathlib import Path

dump_p, enc_p, mac_key_p, mac_out_p, man_out_p = map(Path, sys.argv[1:6])

def sha256_of(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

plain_bytes = dump_p.stat().st_size
plain_sha = sha256_of(dump_p)
cipher_bytes = enc_p.stat().st_size
cipher_sha = sha256_of(enc_p)

auth_metadata = {
    "schema_version": "ferqora.backup.envelope.v2",
    "cipher": "aes-256-cbc-pbkdf2-sha256-600000",
    "mac_algorithm": "hmac-sha256-encrypt-then-mac-manifest-v2",
    "source_filename": dump_p.name,
    "encrypted_filename": enc_p.name,
    "plaintext_bytes": plain_bytes,
    "plaintext_sha256": plain_sha,
    "ciphertext_bytes": cipher_bytes,
    "ciphertext_sha256": cipher_sha,
    "sealed_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}

canon_manifest_bytes = json.dumps(
    auth_metadata,
    sort_keys=True,
    separators=(",", ":"),
    ensure_ascii=True,
).encode("utf-8")

mac_key = mac_key_p.read_bytes()
h = hmac.new(mac_key, b"ferqora-backup-etm-manifest-v2\x00", hashlib.sha256)
h.update(struct.pack(">Q", len(canon_manifest_bytes)))
h.update(canon_manifest_bytes)
h.update(struct.pack(">Q", cipher_bytes))
with enc_p.open("rb") as f:
    for chunk in iter(lambda: f.read(65536), b""):
        h.update(chunk)
mac_hex = h.hexdigest()

manifest = dict(auth_metadata)
manifest["hmac_sha256"] = mac_hex

fd_mac = os.open(str(mac_out_p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd_mac, "w", encoding="utf-8") as f:
    f.write(mac_hex + "\n")

fd_man = os.open(str(man_out_p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd_man, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2, sort_keys=True, ensure_ascii=True)
    f.write("\n")

print(
    f"BACKUP_SEALED_OK: schema=ferqora.backup.envelope.v2, file={enc_p.name}, "
    f"plaintext_sha256={plain_sha}, ciphertext_sha256={cipher_sha}"
)
PY
}

verify_envelope_before_decrypt() {
  local enc_file="$1"
  local mac_key_file="$2"
  local mac_file="$3"
  local manifest_file="$4"
  python3 - "$enc_file" "$mac_key_file" "$mac_file" "$manifest_file" <<'PY'
import datetime, hashlib, hmac, json, re, struct, sys
from pathlib import Path

EXPECTED_SCHEMA = "ferqora.backup.envelope.v2"
LEGACY_V1_SCHEMA = "ferqora.backup.envelope.v1"
EXPECTED_CIPHER = "aes-256-cbc-pbkdf2-sha256-600000"
EXPECTED_MAC_ALG = "hmac-sha256-encrypt-then-mac-manifest-v2"
MAX_MANIFEST_BYTES = 16384
MAX_HMAC_FILE_BYTES = 256
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
UTC_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

AUTHENTICATED_FIELDS = (
    "schema_version",
    "cipher",
    "mac_algorithm",
    "source_filename",
    "encrypted_filename",
    "plaintext_bytes",
    "plaintext_sha256",
    "ciphertext_bytes",
    "ciphertext_sha256",
    "sealed_at_utc",
)
ALLOWED_KEYS = set(AUTHENTICATED_FIELDS) | {"hmac_sha256"}

def fail(code: str, msg: str) -> None:
    print(f"FAIL [{code}]: {msg}", file=sys.stderr)
    sys.exit(1)

def reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            fail("DUPLICATE_MANIFEST_KEY", f"Duplicate JSON key in manifest: '{k}'")
        out[k] = v
    return out

def is_strict_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)

def is_safe_basename(val: object) -> bool:
    if not isinstance(val, str) or not (1 <= len(val) <= 255):
        return False
    if val in (".", "..") or "/" in val or "\\" in val or "\x00" in val:
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in val):
        return False
    return True

enc_path, mac_key_path, mac_path, man_path = map(Path, sys.argv[1:5])

for req, code in (
    (enc_path, "MISSING_CIPHERTEXT"),
    (mac_path, "MISSING_HMAC"),
    (man_path, "MISSING_MANIFEST"),
):
    if not req.is_file() or req.is_symlink():
        fail(code, f"Required envelope file missing or symlink: {req}")

if man_path.stat().st_size > MAX_MANIFEST_BYTES:
    fail("OVERSIZED_MANIFEST", f"Manifest exceeds {MAX_MANIFEST_BYTES} byte safety ceiling")
if mac_path.stat().st_size > MAX_HMAC_FILE_BYTES:
    fail("MALFORMED_HMAC", f"HMAC sidecar exceeds {MAX_HMAC_FILE_BYTES} byte safety ceiling")

try:
    raw_man = man_path.read_text(encoding="utf-8")
    manifest = json.loads(raw_man, object_pairs_hook=reject_duplicate_keys)
except SystemExit:
    raise
except Exception as exc:
    fail("MALFORMED_MANIFEST", f"Manifest is not valid UTF-8 JSON: {exc}")

if not isinstance(manifest, dict):
    fail("MALFORMED_MANIFEST", "Manifest root must be a JSON object")

schema_ver = manifest.get("schema_version")
if schema_ver == LEGACY_V1_SCHEMA:
    fail(
        "UNSUPPORTED_LEGACY_MANIFEST_V1",
        "Legacy v1 backup manifest does not authenticate metadata and is rejected fail-closed; re-seal under v2",
    )
if schema_ver != EXPECTED_SCHEMA:
    fail("INVALID_SCHEMA_VERSION", f"Unsupported schema_version '{schema_ver}'; expected '{EXPECTED_SCHEMA}'")

present_keys = set(manifest.keys())
missing_keys = sorted(ALLOWED_KEYS - present_keys)
if missing_keys:
    fail("MISSING_MANIFEST_FIELD", f"Manifest missing required fields: {missing_keys}")
extra_keys = sorted(present_keys - ALLOWED_KEYS)
if extra_keys:
    fail("UNEXPECTED_MANIFEST_FIELD", f"Manifest contains unexpected fields: {extra_keys}")

if manifest["cipher"] != EXPECTED_CIPHER:
    fail("INVALID_CIPHER", f"Unsupported cipher '{manifest['cipher']}'; expected '{EXPECTED_CIPHER}'")
if manifest["mac_algorithm"] != EXPECTED_MAC_ALG:
    fail("INVALID_MAC_ALGORITHM", f"Unsupported mac_algorithm '{manifest['mac_algorithm']}'; expected '{EXPECTED_MAC_ALG}'")

if not is_safe_basename(manifest["source_filename"]):
    fail("INVALID_SOURCE_FILENAME", "Manifest source_filename must be a safe non-empty single-segment filename")
if not is_safe_basename(manifest["encrypted_filename"]) or manifest["encrypted_filename"] != enc_path.name:
    fail("ENCRYPTED_FILENAME_MISMATCH", f"Manifest encrypted_filename '{manifest['encrypted_filename']}' != '{enc_path.name}'")

if not is_strict_int(manifest["plaintext_bytes"]) or manifest["plaintext_bytes"] < 0:
    fail("INVALID_PLAINTEXT_SIZE", "Manifest plaintext_bytes must be a non-negative integer")
if not isinstance(manifest["plaintext_sha256"], str) or not HEX64_RE.match(manifest["plaintext_sha256"]):
    fail("INVALID_PLAINTEXT_SHA256", "Manifest plaintext_sha256 must be 64 lowercase hex characters")

if not is_strict_int(manifest["ciphertext_bytes"]) or manifest["ciphertext_bytes"] <= 0:
    fail("INVALID_CIPHERTEXT_SIZE", "Manifest ciphertext_bytes must be a positive integer")
if not isinstance(manifest["ciphertext_sha256"], str) or not HEX64_RE.match(manifest["ciphertext_sha256"]):
    fail("INVALID_CIPHERTEXT_SHA256", "Manifest ciphertext_sha256 must be 64 lowercase hex characters")

ts_val = manifest["sealed_at_utc"]
if not isinstance(ts_val, str) or not UTC_TS_RE.match(ts_val):
    fail("INVALID_TIMESTAMP", "Manifest sealed_at_utc must match YYYY-MM-DDTHH:MM:SSZ")
try:
    datetime.datetime.strptime(ts_val, "%Y-%m-%dT%H:%M:%SZ")
except ValueError as exc:
    fail("INVALID_TIMESTAMP", f"Manifest sealed_at_utc is not a valid UTC timestamp: {exc}")

manifest_mac = manifest["hmac_sha256"]
if not isinstance(manifest_mac, str) or not HEX64_RE.match(manifest_mac):
    fail("MALFORMED_HMAC", "Manifest hmac_sha256 must be 64 lowercase hex characters")

sidecar_mac = mac_path.read_text(encoding="utf-8").strip()
if not HEX64_RE.match(sidecar_mac):
    fail("MALFORMED_HMAC", "Sidecar .hmac must contain 64 lowercase hex characters")
if not hmac.compare_digest(sidecar_mac, manifest_mac):
    fail("MANIFEST_HMAC_MISMATCH", "Sidecar .hmac and manifest hmac_sha256 disagree")

# Validate ciphertext length & SHA-256 and compute canonical authenticated HMAC BEFORE decryption
actual_cipher_bytes = enc_path.stat().st_size
if actual_cipher_bytes != manifest["ciphertext_bytes"]:
    fail(
        "MANIFEST_CIPHERTEXT_SIZE_MISMATCH",
        f"Actual ciphertext size {actual_cipher_bytes} != manifest ciphertext_bytes {manifest['ciphertext_bytes']}",
    )

auth_metadata = {k: manifest[k] for k in AUTHENTICATED_FIELDS}
canon_manifest_bytes = json.dumps(
    auth_metadata,
    sort_keys=True,
    separators=(",", ":"),
    ensure_ascii=True,
).encode("utf-8")

mac_key = mac_key_path.read_bytes()
h = hmac.new(mac_key, b"ferqora-backup-etm-manifest-v2\x00", hashlib.sha256)
h.update(struct.pack(">Q", len(canon_manifest_bytes)))
h.update(canon_manifest_bytes)
h.update(struct.pack(">Q", actual_cipher_bytes))

c_sha = hashlib.sha256()
with enc_path.open("rb") as f:
    for chunk in iter(lambda: f.read(65536), b""):
        h.update(chunk)
        c_sha.update(chunk)

actual_mac = h.hexdigest()
actual_c_sha = c_sha.hexdigest()

if not hmac.compare_digest(actual_mac, sidecar_mac):
    fail("HMAC_MISMATCH", "Authenticated manifest/ciphertext HMAC verification failed (refusing decryption)")
if not hmac.compare_digest(actual_mac, manifest_mac):
    fail("MANIFEST_HMAC_MISMATCH", "Computed HMAC disagrees with manifest hmac_sha256")
if not hmac.compare_digest(actual_c_sha, manifest["ciphertext_sha256"]):
    fail("MANIFEST_CIPHERTEXT_MISMATCH", "Actual ciphertext SHA-256 disagrees with manifest ciphertext_sha256")
PY
}

verify_decrypted_payload() {
  local dec_file="$1"
  local manifest_file="$2"
  local meta_out="$3"
  python3 - "$dec_file" "$manifest_file" "$meta_out" <<'PY'
import hashlib, hmac, json, os, sys
from pathlib import Path

dec_p, man_p, meta_p = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
manifest = json.loads(man_p.read_text(encoding="utf-8"))

actual_size = dec_p.stat().st_size
expected_size = manifest["plaintext_bytes"]
if actual_size != expected_size:
    print(
        f"FAIL [PLAINTEXT_SIZE_MISMATCH]: Decrypted size {actual_size} != manifest plaintext_bytes {expected_size}",
        file=sys.stderr,
    )
    sys.exit(1)

h = hashlib.sha256()
with dec_p.open("rb") as f:
    for chunk in iter(lambda: f.read(65536), b""):
        h.update(chunk)
actual_plain = h.hexdigest()
expected_plain = manifest["plaintext_sha256"]
if not hmac.compare_digest(actual_plain, expected_plain):
    print("FAIL [PLAINTEXT_SHA256_MISMATCH]: Decrypted payload SHA-256 disagrees with manifest", file=sys.stderr)
    sys.exit(1)

fd = os.open(str(meta_p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    f.write(f"{actual_plain} {actual_size}\n")
PY
}

decrypt_authenticated_envelope() {
  local enc_file="$1"
  local key_file="$2"
  local dec_out="$3"
  local meta_out="$4"

  check_key_file "$key_file" || exit 1

  local enc_key_tmp="${WORK_DIR}/enc.key"
  local mac_key_tmp="${WORK_DIR}/mac.key"
  derive_subkeys "$key_file" "$enc_key_tmp" "$mac_key_tmp" || exit 1

  local mac_file="${enc_file}.hmac"
  local man_file="${enc_file}.manifest.json"
  verify_envelope_before_decrypt "$enc_file" "$mac_key_tmp" "$mac_file" "$man_file" || exit 1

  (
    umask 077
    openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 \
      -in "$enc_file" -out "$dec_out" -pass "file:${enc_key_tmp}"
  ) || exit 1

  verify_decrypted_payload "$dec_out" "$man_file" "$meta_out" || exit 1
}

case "$CMD" in
  seal)
    [ "$#" -eq 3 ] || usage
    DUMP_FILE="$1"
    KEY_FILE="$2"
    OUT_DIR="$3"
    if [ ! -f "$DUMP_FILE" ] || [ -L "$DUMP_FILE" ]; then
      echo "FAIL [INVALID_DUMP_FILE]: Dump file must exist and not be a symlink: $DUMP_FILE" >&2
      exit 1
    fi
    check_key_file "$KEY_FILE" || exit 1
    mkdir -p "$OUT_DIR"
    chmod 700 "$OUT_DIR"

    ENC_KEY_TMP="${WORK_DIR}/enc.key"
    MAC_KEY_TMP="${WORK_DIR}/mac.key"
    derive_subkeys "$KEY_FILE" "$ENC_KEY_TMP" "$MAC_KEY_TMP" || exit 1

    BASE="$(basename "$DUMP_FILE")"
    OUT_ENC="${OUT_DIR}/${BASE}.enc"
    OUT_MAC="${OUT_ENC}.hmac"
    OUT_MAN="${OUT_ENC}.manifest.json"

    (
      umask 077
      openssl enc -aes-256-cbc -salt -pbkdf2 -iter 600000 -md sha256 \
        -in "$DUMP_FILE" -out "$OUT_ENC" -pass "file:${ENC_KEY_TMP}"
    ) || exit 1
    chmod 600 "$OUT_ENC"
    seal_manifest_and_mac "$DUMP_FILE" "$OUT_ENC" "$MAC_KEY_TMP" "$OUT_MAC" "$OUT_MAN" || exit 1
    ;;

  verify)
    [ "$#" -eq 2 ] || usage
    ENC_FILE="$1"
    KEY_FILE="$2"
    DEC_TMP="${WORK_DIR}/verified.dump"
    META_TMP="${WORK_DIR}/verified.meta"
    decrypt_authenticated_envelope "$ENC_FILE" "$KEY_FILE" "$DEC_TMP" "$META_TMP" || exit 1
    read -r PLAIN_SHA PLAIN_BYTES < "$META_TMP"
    echo "BACKUP_ENVELOPE_VERIFIED: schema=ferqora.backup.envelope.v2, file=$(basename "$ENC_FILE"), plaintext_sha256=${PLAIN_SHA}, bytes=${PLAIN_BYTES}"
    ;;

  unseal)
    [ "$#" -eq 3 ] || usage
    ENC_FILE="$1"
    KEY_FILE="$2"
    OUT_DUMP="$3"
    DEC_TMP="${WORK_DIR}/unsealed.dump"
    META_TMP="${WORK_DIR}/unsealed.meta"
    decrypt_authenticated_envelope "$ENC_FILE" "$KEY_FILE" "$DEC_TMP" "$META_TMP" || exit 1
    read -r PLAIN_SHA PLAIN_BYTES < "$META_TMP"

    mkdir -p "$(dirname "$OUT_DUMP")"
    OUT_STAGE="${OUT_DUMP}.tmp.$$"
    (
      umask 077
      cp "$DEC_TMP" "$OUT_STAGE"
      chmod 600 "$OUT_STAGE"
      mv -f "$OUT_STAGE" "$OUT_DUMP"
    ) || exit 1
    echo "BACKUP_UNSEALED_OK: schema=ferqora.backup.envelope.v2, out=${OUT_DUMP}, plaintext_sha256=${PLAIN_SHA}, bytes=${PLAIN_BYTES}, mode=600"
    ;;

  *)
    usage
    ;;
esac
