#!/usr/bin/env python3
"""
FERQORA Fail-Closed Release Artifact, Archive Safety, SBOM, SLSA v1.0 Provenance,
Sigstore Cosign & RFC 6962 Rekor Transparency-Log Verifier (`scripts/verify_release_bundle.py`).

P5-11B Independent Security Hardening:
  - Pure-Python ASN.1 DER X.509 parser (immune to OpenSSL text-dump spoofing / CRL URI injection):
    enforces BasicConstraints CA:FALSE, Code Signing EKU (1.3.6.1.5.5.7.3.3), exact SAN URI
    (tag 0x86 only), Fulcio OIDC issuer & repository OIDs, and DER validity window at integratedTime.
  - Hardened RFC 6962 Merkle inclusion proof verifier: rejects booleans, 64-bit overflows,
    excessive proof heights (>64), oversized leaves (>1 MiB), malformed roots, and sibling tampering.
  - Strict Rekor hashedrekord binding: requires kind=="hashedrekord", hash.algorithm=="sha256",
    exact non-empty artifact SHA-256, and exact signature parity with messageSignature.signature.
  - Safe streaming tar.gz inspection: blocks path traversal, absolute paths, prefix escapes,
    symlinks, hardlinks, device/FIFO entries, duplicate paths, forbidden secret files, and bombs.
  - Strict anti-substitution & fail-closed field requirements: rejects symlinks or unexpected
    stray files in dist-dir, requires mandatory manifest/SBOM/provenance fields (no optional skips),
    verifies license-inventory.json commit & zero-copyleft, and rejects synthetic bundles in real mode.
"""
import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
CHECKSUM_LINE_RE = re.compile(r"^([0-9a-f]{64})  ([^\s/\\]+)$")
LOCAL_UNATTESTED_BUILDER = "https://ferqora.app/builders/local-unattested"
DEFAULT_OIDC_ISSUER = "https://token.actions.githubusercontent.com"

# Hard safety limits (DoS & integer overflow guards)
MAX_BUNDLE_BYTES = 2 * 1024 * 1024       # 2 MiB max .sigstore.json
MAX_LEAF_BYTES = 1 * 1024 * 1024         # 1 MiB max Rekor canonicalizedBody
MAX_MERKLE_TREE_SIZE = (1 << 63) - 1     # 64-bit signed int ceiling
MAX_MERKLE_PROOF_HASHES = 64
MAX_ARCHIVE_MEMBERS = 10_000
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 256 * 1024 * 1024  # 256 MiB ceiling
MAX_ARCHIVE_MEMBER_BYTES = 64 * 1024 * 1024         # 64 MiB single-file ceiling
MAX_ARCHIVE_EXPANSION_RATIO = 200                   # Bomb ratio guard when uncompressed > 10 MiB

# X.509 & Fulcio OIDs
OID_SAN = "2.5.29.17"
OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_EKU = "2.5.29.37"
OID_EKU_CODE_SIGNING = "1.3.6.1.5.5.7.3.3"
OID_FULCIO_ISSUER_V1 = "1.3.6.1.4.1.57264.1.1"
OID_FULCIO_ISSUER_V2 = "1.3.6.1.4.1.57264.1.8"
OID_GH_REPOSITORY = "1.3.6.1.4.1.57264.1.5"
OID_GH_REF = "1.3.6.1.4.1.57264.1.6"
OID_FULCIO_RUNNER_ENV = "1.3.6.1.4.1.57264.1.11"
OID_FULCIO_SOURCE_REPO_URI = "1.3.6.1.4.1.57264.1.12"
OID_FULCIO_SOURCE_REPO_VISIBILITY = "1.3.6.1.4.1.57264.1.15"
OID_FULCIO_BUILD_CONFIG_URI = "1.3.6.1.4.1.57264.1.18"

FORBIDDEN_ARCHIVE_NAMES = {".env", ".DS_Store"}
FORBIDDEN_ARCHIVE_EXTS = {".dump", ".pem", ".key", ".p12", ".pfx"}


def fail(code: str, msg: str) -> None:
    print(f"VERIFICATION_FAILED [{code}]: {msg}", file=sys.stderr)
    sys.exit(1)


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# =============================================================================
# Pure-Python ASN.1 DER Parser for Strict X.509 Certificate Inspection
# =============================================================================
def _der_read_tlv(buf: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(buf):
        raise ValueError("Unexpected end of DER input")
    tag = buf[offset]
    offset += 1
    if offset >= len(buf):
        raise ValueError("Truncated DER length")
    first_len = buf[offset]
    offset += 1
    if first_len == 0x80:
        raise ValueError("Indefinite DER length forbidden")
    if first_len < 0x80:
        length = first_len
    else:
        num_octets = first_len & 0x7F
        if num_octets > 4 or offset + num_octets > len(buf):
            raise ValueError("Invalid DER multi-byte length")
        length = int.from_bytes(buf[offset : offset + num_octets], "big")
        offset += num_octets
    if offset + length > len(buf):
        raise ValueError("DER value exceeds buffer bounds")
    return tag, buf[offset : offset + length], offset + length


def _der_children(buf: bytes) -> list[tuple[int, bytes]]:
    out = []
    pos = 0
    while pos < len(buf):
        tag, val, pos = _der_read_tlv(buf, pos)
        out.append((tag, val))
    return out


def _der_decode_oid(val: bytes) -> str:
    if not val:
        raise ValueError("Empty OID")
    first = val[0]
    arcs = [first // 40, first % 40]
    acc = 0
    for b in val[1:]:
        acc = (acc << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(acc)
            acc = 0
    if val[-1] & 0x80:
        raise ValueError("Truncated OID arc")
    return ".".join(str(a) for a in arcs)


def _der_decode_time(tag: int, val: bytes) -> int:
    s = val.decode("ascii")
    if tag == 0x17:  # UTCTime: YYMMDDHHMMSSZ
        if not s.endswith("Z") or len(s) != 13:
            raise ValueError(f"Unsupported UTCTime: {s}")
        yy = int(s[0:2])
        year = 2000 + yy if yy < 50 else 1900 + yy
        dt = datetime.datetime(
            year, int(s[2:4]), int(s[4:6]), int(s[6:8]), int(s[8:10]), int(s[10:12]),
            tzinfo=datetime.timezone.utc,
        )
        return int(dt.timestamp())
    if tag == 0x18:  # GeneralizedTime: YYYYMMDDHHMMSSZ
        if not s.endswith("Z") or len(s) != 15:
            raise ValueError(f"Unsupported GeneralizedTime: {s}")
        dt = datetime.datetime(
            int(s[0:4]), int(s[4:6]), int(s[6:8]), int(s[8:10]), int(s[10:12]), int(s[12:14]),
            tzinfo=datetime.timezone.utc,
        )
        return int(dt.timestamp())
    raise ValueError(f"Unexpected X.509 time tag: 0x{tag:02x}")


def _decode_fulcio_ext_string(raw_octets: bytes) -> str:
    """Decodes either DER-wrapped UTF8String/IA5String (Fulcio v2 / OpenSSL) or raw UTF-8 (Fulcio v1)."""
    if len(raw_octets) >= 2 and raw_octets[0] in (0x0C, 0x16):
        try:
            tag, val, end = _der_read_tlv(raw_octets, 0)
            if end == len(raw_octets) and tag in (0x0C, 0x16):
                return val.decode("utf-8")
        except Exception:
            pass
    return raw_octets.decode("utf-8")


def parse_x509_der(cert_der: bytes, bundle_name: str) -> dict[str, Any]:
    """Strictly parses X.509 v3 certificate validity, BasicConstraints, EKU, SAN URIs, and Fulcio OIDs from DER."""
    try:
        top_tag, top_val, top_end = _der_read_tlv(cert_der, 0)
        if top_tag != 0x30 or top_end != len(cert_der):
            raise ValueError("Certificate is not a single DER SEQUENCE")
        cert_parts = _der_children(top_val)
        if len(cert_parts) < 3 or cert_parts[0][0] != 0x30:
            raise ValueError("Missing tbsCertificate SEQUENCE")
        tbs_fields = _der_children(cert_parts[0][1])

        idx = 0
        if tbs_fields[0][0] == 0xA0:  # optional [0] version
            idx += 1
        # serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
        if len(tbs_fields) <= idx + 5:
            raise ValueError("Truncated tbsCertificate")
        validity_tag, validity_val = tbs_fields[idx + 3]
        if validity_tag != 0x30:
            raise ValueError("Invalid validity SEQUENCE")
        val_times = _der_children(validity_val)
        if len(val_times) != 2:
            raise ValueError("Validity must contain notBefore and notAfter")
        not_before_ts = _der_decode_time(val_times[0][0], val_times[0][1])
        not_after_ts = _der_decode_time(val_times[1][0], val_times[1][1])
        if not_after_ts < not_before_ts:
            raise ValueError("Certificate notAfter < notBefore")

        # Locate [3] extensions
        extensions_map: dict[str, bytes] = {}
        for ftag, fval in tbs_fields[idx + 6 :]:
            if ftag == 0xA3:
                ext_seq_tag, ext_seq_val, ext_seq_end = _der_read_tlv(fval, 0)
                if ext_seq_tag != 0x30 or ext_seq_end != len(fval):
                    raise ValueError("Malformed extensions SEQUENCE")
                for etag, eval_bytes in _der_children(ext_seq_val):
                    if etag != 0x30:
                        raise ValueError("Malformed Extension entry")
                    efields = _der_children(eval_bytes)
                    if len(efields) < 2 or efields[0][0] != 0x06:
                        raise ValueError("Malformed Extension OID")
                    oid = _der_decode_oid(efields[0][1])
                    if oid in extensions_map:
                        raise ValueError(f"Duplicate X.509 extension OID: {oid}")
                    # Last field is extnValue OCTET STRING (0x04)
                    if efields[-1][0] != 0x04:
                        raise ValueError(f"Extension {oid} missing OCTET STRING")
                    extensions_map[oid] = efields[-1][1]

        # 1. BasicConstraints: MUST NOT be CA:TRUE
        is_ca = False
        if OID_BASIC_CONSTRAINTS in extensions_map:
            bc_tag, bc_val, bc_end = _der_read_tlv(extensions_map[OID_BASIC_CONSTRAINTS], 0)
            if bc_tag != 0x30 or bc_end != len(extensions_map[OID_BASIC_CONSTRAINTS]):
                raise ValueError("Malformed BasicConstraints")
            bc_fields = _der_children(bc_val)
            if bc_fields and bc_fields[0][0] == 0x01 and bc_fields[0][1] != b"\x00":
                is_ca = True

        # 2. ExtendedKeyUsage: must include id-kp-codeSigning (1.3.6.1.5.5.7.3.3)
        eku_oids: list[str] = []
        if OID_EKU in extensions_map:
            eku_tag, eku_val, eku_end = _der_read_tlv(extensions_map[OID_EKU], 0)
            if eku_tag != 0x30 or eku_end != len(extensions_map[OID_EKU]):
                raise ValueError("Malformed ExtendedKeyUsage")
            for ktag, kval in _der_children(eku_val):
                if ktag == 0x06:
                    eku_oids.append(_der_decode_oid(kval))

        # 3. SAN URIs: strictly from OID 2.5.29.17 GeneralName [6] (0x86) ONLY
        san_uris: list[str] = []
        if OID_SAN in extensions_map:
            san_tag, san_val, san_end = _der_read_tlv(extensions_map[OID_SAN], 0)
            if san_tag != 0x30 or san_end != len(extensions_map[OID_SAN]):
                raise ValueError("Malformed SubjectAlternativeName")
            for g_tag, g_val in _der_children(san_val):
                if g_tag == 0x86:  # uniformResourceIdentifier (IA5String)
                    san_uris.append(g_val.decode("ascii"))

        def get_fulcio(oid: str) -> str | None:
            if oid not in extensions_map:
                return None
            return _decode_fulcio_ext_string(extensions_map[oid]).strip()

        issuer_v1 = get_fulcio(OID_FULCIO_ISSUER_V1)
        issuer_v2 = get_fulcio(OID_FULCIO_ISSUER_V2)
        if issuer_v1 and issuer_v2 and issuer_v1 != issuer_v2:
            raise ValueError(f"Conflicting Fulcio issuer v1 ({issuer_v1}) vs v2 ({issuer_v2})")

        return {
            "not_before": not_before_ts,
            "not_after": not_after_ts,
            "is_ca": is_ca,
            "eku_oids": eku_oids,
            "san_uris": san_uris,
            "oidc_issuer": issuer_v2 or issuer_v1,
            "gh_repository": get_fulcio(OID_GH_REPOSITORY),
            "gh_ref": get_fulcio(OID_GH_REF),
            "runner_environment": get_fulcio(OID_FULCIO_RUNNER_ENV),
            "source_repo_uri": get_fulcio(OID_FULCIO_SOURCE_REPO_URI),
            "source_repo_visibility": get_fulcio(OID_FULCIO_SOURCE_REPO_VISIBILITY),
            "build_config_uri": get_fulcio(OID_FULCIO_BUILD_CONFIG_URI),
        }
    except Exception as exc:
        fail("EXPIRED_OR_INVALID_CERTIFICATE", f"{bundle_name}: DER X.509 parse failed: {exc}")
        raise


# =============================================================================
# RFC 6962 Merkle Tree Inclusion Proof Verification
# =============================================================================
def verify_rfc6962_inclusion_proof(
    leaf_bytes: bytes,
    log_index: int,
    tree_size: int,
    hashes_b64: list[str],
    expected_root_hex: str,
) -> None:
    """Strict RFC 6962 Section 2.1.1 Merkle Tree inclusion proof verification."""
    if isinstance(log_index, bool) or isinstance(tree_size, bool):
        fail("INVALID_REKOR_INCLUSION_PROOF", "logIndex and treeSize must not be booleans")
    if not isinstance(log_index, int) or not isinstance(tree_size, int):
        fail("INVALID_REKOR_INCLUSION_PROOF", "logIndex and treeSize must be integers")
    if log_index < 0 or tree_size <= 0 or log_index >= tree_size:
        fail("INVALID_REKOR_INCLUSION_PROOF", f"Invalid Merkle bounds: index={log_index}, treeSize={tree_size}")
    if tree_size > MAX_MERKLE_TREE_SIZE:
        fail("INVALID_REKOR_INCLUSION_PROOF", f"treeSize {tree_size} exceeds 64-bit safe ceiling")
    if not isinstance(leaf_bytes, (bytes, bytearray)) or len(leaf_bytes) > MAX_LEAF_BYTES:
        fail("INVALID_REKOR_INCLUSION_PROOF", "Leaf data invalid or exceeds 1 MiB ceiling")
    if not isinstance(expected_root_hex, str) or not HEX64_RE.match(expected_root_hex.lower()):
        fail("INVALID_REKOR_INCLUSION_PROOF", "expected_root_hex must be a 64-char hex SHA-256")
    if not isinstance(hashes_b64, list) or len(hashes_b64) > MAX_MERKLE_PROOF_HASHES:
        fail("INVALID_REKOR_INCLUSION_PROOF", "inclusionProof.hashes must be a list of <= 64 entries")

    # Compute RFC 6962 leaf hash: SHA256(0x00 || leaf_bytes)
    cur = hashlib.sha256(b"\x00" + bytes(leaf_bytes)).digest()
    fn = log_index
    sn = tree_size - 1

    if sn == 0:
        if hashes_b64:
            fail("INVALID_REKOR_INCLUSION_PROOF", "Single-leaf Merkle tree must have 0 proof hashes")
    else:
        for h_b64 in hashes_b64:
            if not isinstance(h_b64, str):
                fail("INVALID_REKOR_INCLUSION_PROOF", "Merkle proof hash entry must be a base64 string")
            try:
                sib = base64.b64decode(h_b64, validate=True)
            except Exception as exc:
                fail("INVALID_REKOR_INCLUSION_PROOF", f"Malformed base64 proof hash: {exc}")
            if len(sib) != 32:
                fail("INVALID_REKOR_INCLUSION_PROOF", f"Merkle proof hash must be 32 bytes, got {len(sib)}")
            if sn == 0:
                fail("INVALID_REKOR_INCLUSION_PROOF", "Excess Merkle proof hashes supplied")
            if (fn & 1) == 1 or fn == sn:
                cur = hashlib.sha256(b"\x01" + sib + cur).digest()
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                cur = hashlib.sha256(b"\x01" + cur + sib).digest()
            fn >>= 1
            sn >>= 1
        if sn != 0 or fn != 0:
            fail("INVALID_REKOR_INCLUSION_PROOF", "Incomplete Merkle inclusion proof (did not reach tree root)")

    if cur.hex().lower() != expected_root_hex.lower():
        fail(
            "INVALID_REKOR_INCLUSION_PROOF",
            f"Computed Merkle root {cur.hex()} != claimed rootHash {expected_root_hex}",
        )


def parse_checkpoint_envelope(checkpoint_text: str) -> tuple[str, str, int, str, str]:
    """
    Parses a signed note checkpoint:
      <origin>\n<treeSize>\n<base64(rootHash)>\n\n— <signer> <base64(sig)>\n
    Returns (origin, note_body, tree_size, root_hash_hex, sig_b64).
    """
    if "\n\n" not in checkpoint_text:
        fail("INVALID_REKOR_INCLUSION_PROOF", "Checkpoint missing signed-note body/signature separator")
    body_part, sig_part = checkpoint_text.split("\n\n", 1)
    body_lines = body_part.splitlines()
    if len(body_lines) < 3:
        fail("INVALID_REKOR_INCLUSION_PROOF", "Checkpoint body has fewer than 3 lines")
    origin = body_lines[0].strip()
    if not origin:
        fail("INVALID_REKOR_INCLUSION_PROOF", "Checkpoint missing origin header")
    try:
        cp_tree_size = int(body_lines[1].strip())
        cp_root_bytes = base64.b64decode(body_lines[2].strip(), validate=True)
    except Exception as exc:
        fail("INVALID_REKOR_INCLUSION_PROOF", f"Malformed checkpoint treeSize/rootHash: {exc}")
    if len(cp_root_bytes) != 32 or cp_tree_size <= 0 or cp_tree_size > MAX_MERKLE_TREE_SIZE:
        fail("INVALID_REKOR_INCLUSION_PROOF", "Checkpoint rootHash must be 32 bytes and treeSize valid")
    sig_lines = [ln.strip() for ln in sig_part.splitlines() if ln.strip()]
    if not sig_lines:
        fail("INVALID_REKOR_INCLUSION_PROOF", "Checkpoint contains no signature lines")
    sig_tokens = sig_lines[0].split()
    if len(sig_tokens) < 3:
        fail("INVALID_REKOR_INCLUSION_PROOF", "Malformed checkpoint signature line")
    return origin, body_part + "\n", cp_tree_size, cp_root_bytes.hex(), sig_tokens[-1]


# =============================================================================
# Safe Archive Inspection (No Extraction; Blocks Traversal, Links & Bombs)
# =============================================================================
def verify_community_archive_safety(archive_path: Path, expected_version: str) -> None:
    expected_prefix = f"ferqora-{expected_version}/"
    compressed_size = max(archive_path.stat().st_size, 1)
    seen_paths: set[str] = set()
    total_uncompressed = 0
    member_count = 0

    try:
        with tarfile.open(archive_path, mode="r:gz") as tf:
            for m in tf.getmembers():
                member_count += 1
                if member_count > MAX_ARCHIVE_MEMBERS:
                    fail("UNSAFE_ARCHIVE_BOMB", f"Archive exceeds max member count ({MAX_ARCHIVE_MEMBERS})")

                name = m.name
                if not name or "\x00" in name or "\\" in name:
                    fail("UNSAFE_ARCHIVE_PATH", f"Unsafe archive member name: {name!r}")
                if name.startswith("/") or name.startswith("./") or name.startswith("../"):
                    fail("UNSAFE_ARCHIVE_PATH", f"Absolute or relative-escape archive path forbidden: {name}")
                parts = name.split("/")
                if any(part in ("", ".", "..") for part in parts):
                    fail("UNSAFE_ARCHIVE_PATH", f"Path traversal or empty segment in archive path: {name}")
                if not name.startswith(expected_prefix):
                    fail("UNSAFE_ARCHIVE_PATH", f"Archive member '{name}' escapes expected prefix '{expected_prefix}'")
                if name in seen_paths:
                    fail("UNSAFE_ARCHIVE_DUPLICATE_PATH", f"Duplicate member path in archive: {name}")
                seen_paths.add(name)

                if m.issym() or m.islnk():
                    fail("UNSAFE_ARCHIVE_LINK", f"Symlink/hardlink forbidden in release archive: {name}")
                if m.isdev() or m.isfifo():
                    fail("UNSAFE_ARCHIVE_SPECIAL_FILE", f"Device/FIFO entry forbidden in release archive: {name}")
                if not (m.isfile() or m.isdir()):
                    fail("UNSAFE_ARCHIVE_SPECIAL_FILE", f"Unsupported tar entry type for: {name}")

                base = parts[-1]
                if base in FORBIDDEN_ARCHIVE_NAMES or (base.startswith(".env.") and base != ".env.example"):
                    fail("UNSAFE_ARCHIVE_FORBIDDEN_FILE", f"Forbidden sensitive file in archive: {name}")
                if Path(base).suffix.lower() in FORBIDDEN_ARCHIVE_EXTS:
                    fail("UNSAFE_ARCHIVE_FORBIDDEN_FILE", f"Forbidden key/dump extension in archive: {name}")

                if m.size < 0 or m.size > MAX_ARCHIVE_MEMBER_BYTES:
                    fail("UNSAFE_ARCHIVE_BOMB", f"Archive member '{name}' size {m.size} out of bounds")
                total_uncompressed += m.size
                if total_uncompressed > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                    fail("UNSAFE_ARCHIVE_BOMB", f"Archive uncompressed size exceeds {MAX_ARCHIVE_UNCOMPRESSED_BYTES} bytes")
                if total_uncompressed > 10 * 1024 * 1024 and (total_uncompressed / compressed_size) > MAX_ARCHIVE_EXPANSION_RATIO:
                    fail("UNSAFE_ARCHIVE_BOMB", "Archive expansion ratio exceeds bomb threshold")
    except SystemExit:
        raise
    except Exception as exc:
        fail("CORRUPT_RELEASE_ARCHIVE", f"Failed inspecting archive {archive_path.name}: {exc}")

    if member_count == 0:
        fail("EMPTY_RELEASE_ARCHIVE", f"Release archive {archive_path.name} contains 0 members")


def extract_cert_der_and_pem(bundle: dict[str, Any], bundle_name: str) -> tuple[bytes, bytes]:
    vm = bundle.get("verificationMaterial")
    if not isinstance(vm, dict):
        fail("MALFORMED_SIGSTORE_BUNDLE", f"{bundle_name}: missing verificationMaterial")
    raw_b64 = None
    cert_obj = vm.get("certificate")
    if isinstance(cert_obj, dict) and cert_obj.get("rawBytes"):
        raw_b64 = cert_obj["rawBytes"]
    elif isinstance(vm.get("x509CertificateChain"), dict):
        certs = vm["x509CertificateChain"].get("certificates") or []
        if certs and isinstance(certs[0], dict) and certs[0].get("rawBytes"):
            raw_b64 = certs[0]["rawBytes"]
    if not raw_b64:
        fail("MISSING_CERTIFICATE", f"{bundle_name}: verificationMaterial missing X.509 certificate")
    try:
        raw_bytes = base64.b64decode(raw_b64, validate=True)
    except Exception as exc:
        fail("MALFORMED_CERTIFICATE", f"{bundle_name}: invalid certificate base64: {exc}")

    if b"-----BEGIN CERTIFICATE-----" in raw_bytes:
        pem = raw_bytes
        m = re.search(rb"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----", pem)
        if not m:
            fail("MALFORMED_CERTIFICATE", f"{bundle_name}: malformed PEM certificate")
        der = base64.b64decode(re.sub(rb"\s+", b"", m.group(1)), validate=True)
        return der, pem

    der = raw_bytes
    b64_str = base64.b64encode(der).decode("ascii")
    b64_lines = "\n".join(b64_str[i : i + 64] for i in range(0, len(b64_str), 64))
    pem = f"-----BEGIN CERTIFICATE-----\n{b64_lines}\n-----END CERTIFICATE-----\n".encode("ascii")
    return der, pem


def verify_sigstore_bundle_prechecks(
    bundle_path: Path,
    target_path: Path,
    target_sha256: str,
    cert_identity: str,
    oidc_issuer: str,
    expected_repository: str | None,
    expected_workflow: str | None,
    synthetic_trust_root: dict[str, Any] | None,
    expected_runner_environment: str | None = None,
    expected_repository_visibility: str | None = None,
) -> dict[str, Any]:
    bname = bundle_path.name
    if bundle_path.stat().st_size > MAX_BUNDLE_BYTES:
        fail("MALFORMED_SIGSTORE_BUNDLE", f"{bname}: bundle exceeds {MAX_BUNDLE_BYTES} byte limit")
    try:
        bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    except Exception as exc:
        fail("MALFORMED_SIGSTORE_BUNDLE", f"{bname}: invalid JSON: {exc}")

    if not isinstance(bundle, dict):
        fail("MALFORMED_SIGSTORE_BUNDLE", f"{bname}: top-level bundle must be an object")

    is_synthetic_bundle = bool(bundle.get("syntheticTestOnly", False))
    if is_synthetic_bundle and synthetic_trust_root is None:
        fail(
            "SYNTHETIC_BUNDLE_REJECTED_IN_REAL_MODE",
            f"{bname}: synthetic test bundle MUST NEVER pass real Sigstore verification",
        )
    if synthetic_trust_root is not None and not is_synthetic_bundle:
        fail(
            "MALFORMED_SIGSTORE_BUNDLE",
            f"{bname}: synthetic test mode requires explicit syntheticTestOnly=true marker",
        )

    media_type = str(bundle.get("mediaType", ""))
    if not media_type.startswith("application/vnd.dev.sigstore.bundle"):
        fail("MALFORMED_SIGSTORE_BUNDLE", f"{bname}: invalid mediaType '{media_type}'")

    # 1. Validate messageSignature + exact artifact SHA-256 digest binding
    msg_sig = bundle.get("messageSignature")
    if not isinstance(msg_sig, dict):
        fail("MALFORMED_SIGSTORE_BUNDLE", f"{bname}: missing messageSignature")
    md = msg_sig.get("messageDigest")
    if not isinstance(md, dict) or md.get("algorithm") != "SHA2_256" or not md.get("digest"):
        fail("MALFORMED_SIGSTORE_BUNDLE", f"{bname}: missing SHA2_256 messageDigest")
    sig_b64 = msg_sig.get("signature", "")
    if not isinstance(sig_b64, str) or not sig_b64:
        fail("INVALID_SIGNATURE", f"{bname}: empty signature")
    try:
        claimed_digest_hex = base64.b64decode(md["digest"], validate=True).hex()
        sig_bytes = base64.b64decode(sig_b64, validate=True)
    except Exception as exc:
        fail("MALFORMED_SIGSTORE_BUNDLE", f"{bname}: invalid digest/signature base64: {exc}")
    if not sig_bytes:
        fail("INVALID_SIGNATURE", f"{bname}: empty signature bytes")
    if claimed_digest_hex.lower() != target_sha256.lower():
        fail(
            "BUNDLE_ARTIFACT_DIGEST_MISMATCH",
            f"{bname}: bundle digest {claimed_digest_hex} != target {target_path.name} digest {target_sha256}",
        )

    # 2. Validate Rekor transparency-log entry & RFC 6962 Merkle inclusion proof
    vm = bundle.get("verificationMaterial") or {}
    tlog_entries = vm.get("tlogEntries")
    if not isinstance(tlog_entries, list) or len(tlog_entries) == 0:
        fail("MISSING_REKOR_EVIDENCE", f"{bname}: verificationMaterial.tlogEntries is missing or empty")

    entry = tlog_entries[0]
    if not isinstance(entry, dict):
        fail("INVALID_REKOR_EVIDENCE", f"{bname}: malformed Rekor tlogEntry")

    for req_key in ("logIndex", "integratedTime", "canonicalizedBody", "inclusionProof"):
        if req_key not in entry or entry[req_key] is None:
            fail("MISSING_REKOR_INCLUSION_PROOF", f"{bname}: Rekor tlogEntry missing '{req_key}'")

    if isinstance(entry["integratedTime"], bool) or isinstance(entry["logIndex"], bool):
        fail("INVALID_REKOR_EVIDENCE", f"{bname}: boolean integratedTime/logIndex forbidden")
    try:
        integrated_time = int(entry["integratedTime"])
        log_index = int(entry["logIndex"])
        canon_bytes = base64.b64decode(entry["canonicalizedBody"], validate=True)
    except Exception as exc:
        fail("INVALID_REKOR_EVIDENCE", f"{bname}: malformed integratedTime/logIndex/canonicalizedBody: {exc}")

    if integrated_time <= 0 or integrated_time > MAX_MERKLE_TREE_SIZE:
        fail("INVALID_REKOR_EVIDENCE", f"{bname}: invalid integratedTime {integrated_time}")
    if len(canon_bytes) > MAX_LEAF_BYTES:
        fail("INVALID_REKOR_EVIDENCE", f"{bname}: canonicalizedBody exceeds 1 MiB ceiling")

    # Strict hashedrekord binding (fail-closed if kind, algorithm, hash, or signature is missing/mismatched)
    try:
        rekord_body = json.loads(canon_bytes.decode("utf-8"))
    except Exception as exc:
        fail("INVALID_REKOR_EVIDENCE", f"{bname}: canonicalizedBody is not valid JSON: {exc}")
    if not isinstance(rekord_body, dict) or rekord_body.get("kind") != "hashedrekord":
        fail("INVALID_REKOR_EVIDENCE", f"{bname}: Rekor entry kind must be 'hashedrekord'")
    rekord_spec = rekord_body.get("spec")
    if not isinstance(rekord_spec, dict):
        fail("INVALID_REKOR_EVIDENCE", f"{bname}: Rekor hashedrekord missing spec")
    rekord_hash_obj = (rekord_spec.get("data") or {}).get("hash") or {}
    if rekord_hash_obj.get("algorithm") != "sha256":
        fail("INVALID_REKOR_EVIDENCE", f"{bname}: Rekor hashedrekord hash algorithm must be 'sha256'")
    rekord_hash = rekord_hash_obj.get("value")
    if not isinstance(rekord_hash, str) or rekord_hash.lower() != target_sha256.lower():
        fail(
            "REKOR_ENTRY_DIGEST_MISMATCH",
            f"{bname}: Rekor hashedrekord digest '{rekord_hash}' != target {target_sha256}",
        )
    rekord_sig = (rekord_spec.get("signature") or {}).get("content")
    if not isinstance(rekord_sig, str) or rekord_sig != sig_b64:
        fail(
            "REKOR_ENTRY_SIGNATURE_MISMATCH",
            f"{bname}: Rekor hashedrekord signature does not match bundle messageSignature",
        )

    inc_proof = entry["inclusionProof"]
    if not isinstance(inc_proof, dict):
        fail("INVALID_REKOR_INCLUSION_PROOF", f"{bname}: inclusionProof must be an object")
    for pkey in ("logIndex", "rootHash", "treeSize", "hashes", "checkpoint"):
        if pkey not in inc_proof or inc_proof[pkey] is None:
            fail("MISSING_REKOR_INCLUSION_PROOF", f"{bname}: inclusionProof missing '{pkey}'")
    if isinstance(inc_proof["logIndex"], bool) or isinstance(inc_proof["treeSize"], bool):
        fail("INVALID_REKOR_INCLUSION_PROOF", f"{bname}: boolean logIndex/treeSize forbidden")
    try:
        proof_log_index = int(inc_proof["logIndex"])
        proof_tree_size = int(inc_proof["treeSize"])
        raw_root = inc_proof["rootHash"]
        if isinstance(raw_root, str) and HEX64_RE.match(raw_root.lower()):
            root_hash_hex = raw_root.lower()
        else:
            root_bytes = base64.b64decode(raw_root, validate=True)
            if len(root_bytes) != 32:
                raise ValueError("rootHash must be 32 bytes")
            root_hash_hex = root_bytes.hex()
    except Exception as exc:
        fail("INVALID_REKOR_INCLUSION_PROOF", f"{bname}: invalid inclusionProof numeric/rootHash fields: {exc}")

    if proof_log_index != log_index:
        fail("INVALID_REKOR_INCLUSION_PROOF", f"{bname}: inclusionProof.logIndex != tlogEntry.logIndex")

    cp_obj = inc_proof["checkpoint"]
    cp_envelope = cp_obj.get("envelope") if isinstance(cp_obj, dict) else cp_obj
    if not isinstance(cp_envelope, str) or not cp_envelope.strip():
        fail("INVALID_REKOR_INCLUSION_PROOF", f"{bname}: missing Rekor checkpoint envelope")
    cp_origin, cp_body, cp_tree_size, cp_root_hex, cp_sig_b64 = parse_checkpoint_envelope(cp_envelope)
    if synthetic_trust_root is None and ("synthetic" in cp_origin.lower() or ".local" in cp_origin.lower()):
        fail(
            "SYNTHETIC_BUNDLE_REJECTED_IN_REAL_MODE",
            f"{bname}: synthetic Rekor checkpoint origin '{cp_origin}' forbidden in real mode",
        )
    if cp_tree_size != proof_tree_size or cp_root_hex.lower() != root_hash_hex.lower():
        fail(
            "INVALID_REKOR_INCLUSION_PROOF",
            f"{bname}: Rekor checkpoint treeSize/rootHash disagrees with inclusionProof",
        )

    # Mathematical RFC 6962 Merkle Tree inclusion proof check
    verify_rfc6962_inclusion_proof(
        leaf_bytes=canon_bytes,
        log_index=proof_log_index,
        tree_size=proof_tree_size,
        hashes_b64=inc_proof["hashes"],
        expected_root_hex=root_hash_hex,
    )

    # 3. Strict DER X.509 signing certificate inspection
    cert_der, cert_pem = extract_cert_der_and_pem(bundle, bname)
    cert_info = parse_x509_der(cert_der, bname)

    if cert_info["is_ca"]:
        fail("EXPIRED_OR_INVALID_CERTIFICATE", f"{bname}: leaf signing certificate MUST NOT have CA:TRUE")
    if OID_EKU_CODE_SIGNING not in cert_info["eku_oids"]:
        fail("EXPIRED_OR_INVALID_CERTIFICATE", f"{bname}: leaf signing certificate missing Code Signing EKU")

    if not (cert_info["not_before"] <= integrated_time <= cert_info["not_after"]):
        fail(
            "EXPIRED_OR_INVALID_CERTIFICATE",
            f"{bname}: certificate validity [{cert_info['not_before']}, {cert_info['not_after']}] "
            f"does not cover Rekor integratedTime {integrated_time}",
        )

    if cert_identity not in cert_info["san_uris"]:
        fail(
            "CERT_IDENTITY_MISMATCH",
            f"{bname}: expected certificate SAN URI '{cert_identity}', got {cert_info['san_uris']}",
        )

    if cert_info["oidc_issuer"] != oidc_issuer:
        fail(
            "CERT_ISSUER_MISMATCH",
            f"{bname}: expected OIDC issuer '{oidc_issuer}', got '{cert_info['oidc_issuer']}'",
        )

    if expected_repository:
        expected_repo_prefix = f"https://github.com/{expected_repository}/"
        if not cert_identity.startswith(expected_repo_prefix):
            fail(
                "CERT_REPOSITORY_MISMATCH",
                f"{bname}: certificate identity '{cert_identity}' does not belong to repository '{expected_repository}'",
            )
        repo_oid_val = cert_info["gh_repository"]
        source_uri_val = cert_info["source_repo_uri"]
        if not repo_oid_val and not source_uri_val:
            fail(
                "CERT_REPOSITORY_MISMATCH",
                f"{bname}: certificate missing Fulcio repository OID (1.3.6.1.4.1.57264.1.5 / .12)",
            )
        if repo_oid_val and repo_oid_val != expected_repository:
            fail(
                "CERT_REPOSITORY_MISMATCH",
                f"{bname}: certificate repository OID '{repo_oid_val}' != '{expected_repository}'",
            )
        if source_uri_val and source_uri_val != f"https://github.com/{expected_repository}":
            fail(
                "CERT_REPOSITORY_MISMATCH",
                f"{bname}: certificate sourceRepoURI '{source_uri_val}' != 'https://github.com/{expected_repository}'",
            )

    if expected_workflow:
        wf_fragment = f"/{expected_workflow.lstrip('/')}@"
        if wf_fragment not in cert_identity:
            fail(
                "CERT_WORKFLOW_MISMATCH",
                f"{bname}: certificate identity '{cert_identity}' does not reference workflow '{expected_workflow}'",
            )

    if expected_runner_environment:
        runner_env_val = cert_info["runner_environment"]
        if not runner_env_val:
            fail(
                "CERT_RUNNER_ENVIRONMENT_MISMATCH",
                f"{bname}: certificate missing Fulcio Runner Environment OID ({OID_FULCIO_RUNNER_ENV})",
            )
        if runner_env_val != expected_runner_environment:
            fail(
                "CERT_RUNNER_ENVIRONMENT_MISMATCH",
                f"{bname}: certificate runnerEnvironment '{runner_env_val}' != expected '{expected_runner_environment}'",
            )

    if expected_repository_visibility:
        vis_val = cert_info["source_repo_visibility"]
        if not vis_val:
            fail(
                "CERT_VISIBILITY_MISMATCH",
                f"{bname}: certificate missing Fulcio Source Repository Visibility OID ({OID_FULCIO_SOURCE_REPO_VISIBILITY})",
            )
        if vis_val != expected_repository_visibility:
            fail(
                "CERT_VISIBILITY_MISMATCH",
                f"{bname}: certificate sourceRepositoryVisibility '{vis_val}' != expected '{expected_repository_visibility}'",
            )

    # 4. Synthetic cryptographic verification (ONLY when --synthetic-trust-root is explicitly supplied)
    if synthetic_trust_root is not None:
        openssl_bin = shutil.which("openssl")
        if not openssl_bin:
            fail("OPENSSL_NOT_INSTALLED", "openssl is required for synthetic cryptographic verification")
        with tempfile.TemporaryDirectory(prefix="ferqora_synth_verify_") as td:
            tdp = Path(td)
            ca_pem = tdp / "ca.pem"
            leaf_pem = tdp / "leaf.pem"
            leaf_pub = tdp / "leaf.pub"
            rekor_pub = tdp / "rekor.pub"
            sig_file = tdp / "artifact.sig"
            cp_body_file = tdp / "checkpoint.body"
            cp_sig_file = tdp / "checkpoint.sig"

            ca_pem.write_text(synthetic_trust_root["fulcioCaPem"], encoding="utf-8")
            rekor_pub.write_text(synthetic_trust_root["rekorPublicKeyPem"], encoding="utf-8")
            leaf_pem.write_bytes(cert_pem)
            sig_file.write_bytes(sig_bytes)
            cp_body_file.write_text(cp_body, encoding="utf-8")
            try:
                cp_sig_file.write_bytes(base64.b64decode(cp_sig_b64, validate=True))
            except Exception as exc:
                fail("INVALID_REKOR_SIGNATURE", f"{bname}: invalid checkpoint signature base64: {exc}")

            v_cert = subprocess.run(
                [openssl_bin, "verify", "-CAfile", str(ca_pem), "-attime", str(integrated_time), str(leaf_pem)],
                capture_output=True,
                text=True,
            )
            if v_cert.returncode != 0:
                fail(
                    "EXPIRED_OR_INVALID_CERTIFICATE",
                    f"{bname}: X.509 chain/validity check failed: {(v_cert.stderr or v_cert.stdout).strip()}",
                )

            pub_res = subprocess.run(
                [openssl_bin, "x509", "-in", str(leaf_pem), "-pubkey", "-noout"],
                capture_output=True,
                text=True,
                check=True,
            )
            leaf_pub.write_text(pub_res.stdout, encoding="utf-8")
            v_sig = subprocess.run(
                [openssl_bin, "dgst", "-sha256", "-verify", str(leaf_pub), "-signature", str(sig_file), str(target_path)],
                capture_output=True,
                text=True,
            )
            if v_sig.returncode != 0:
                fail("INVALID_SIGNATURE", f"{bname}: ECDSA signature verification failed for {target_path.name}")

            v_cp = subprocess.run(
                [openssl_bin, "dgst", "-sha256", "-verify", str(rekor_pub), "-signature", str(cp_sig_file), str(cp_body_file)],
                capture_output=True,
                text=True,
            )
            if v_cp.returncode != 0:
                fail("INVALID_REKOR_SIGNATURE", f"{bname}: Rekor checkpoint signature verification failed")

    return {"log_index": log_index, "integrated_time": integrated_time, "root_hash": root_hash_hex}


ROOT_DIR = Path(__file__).resolve().parents[1]
PRODUCTION_IMAGE_ORDER = [
    "ferqora-api",
    "ferqora-worker",
    "ferqora-admin",
    "ferqora-storefront",
    "ferqora-proxy",
]
SUPPLY_CHAIN_TRIGGER_FILES = (
    "container-image-digests.txt",
    "container-image-manifest.json",
    "apk-package-manifests.json",
    "trivy-provenance.json",
    "unsigned-build-provenance.json",
    "sbom-ferqora-api-cyclonedx-1.5.json",
    "sbom-ferqora-worker-cyclonedx-1.5.json",
    "sbom-ferqora-admin-cyclonedx-1.5.json",
    "sbom-ferqora-storefront-cyclonedx-1.5.json",
    "sbom-ferqora-proxy-cyclonedx-1.5.json",
)


def parse_container_digests_text(path: Path) -> dict[str, str]:
    digests: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        ln = raw_line.strip()
        if not ln:
            continue
        if "@" in ln:
            name_part, dig_part = ln.split("@", 1)
        elif "=" in ln:
            name_part, dig_part = ln.split("=", 1)
        else:
            fail("MALFORMED_IMAGE_DIGEST_LINE", f"{path.name}: invalid line `{ln}`")
        img_name = name_part.strip().split("/")[-1].split(":")[0]
        dig = dig_part.strip()
        if not dig or not dig.startswith("sha256:") or not HEX64_RE.match(dig.split(":", 1)[1].lower()):
            fail("MISSING_IMAGE_DIGEST", f"{path.name}: invalid or empty digest `{dig}` for `{img_name}`")
        if img_name in digests:
            fail("DUPLICATE_IMAGE_DIGEST", f"{path.name}: duplicate entry for `{img_name}`")
        digests[img_name] = dig.lower()
    return digests


def validate_base_digest_reference(ref: Any, context: str, expected_base_images: dict[str, Any] | None = None) -> tuple[str, str]:
    if not isinstance(ref, str) or "@" not in ref:
        fail("FLOATING_BASE_IMAGE_TAG_FORBIDDEN", f"{context}: floating or unpinned image reference `{ref}`")
    img_name, dig = ref.split("@", 1)
    if not dig.startswith("sha256:") or not HEX64_RE.match(dig.split(":", 1)[1].lower()):
        fail("FLOATING_BASE_IMAGE_TAG_FORBIDDEN", f"{context}: unpinned or malformed digest in `{ref}`")
    if expected_base_images is not None:
        if img_name not in expected_base_images:
            fail("UNREGISTERED_BASE_IMAGE", f"{context}: base image `{img_name}` not registered in base-images.lock.json")
        if dig.lower() != expected_base_images[img_name]["index_digest"].lower():
            fail(
                "DOCKERFILE_BASE_DIGEST_MISMATCH",
                f"{context}: `{img_name}` digest `{dig}` != canonical lockfile `{expected_base_images[img_name]['index_digest']}`",
            )
    return img_name, dig.lower()


def load_and_verify_lockfile_and_dockerfiles(
    repo_root: Path | None, lock_override: Path | None
) -> dict[str, Any] | None:
    lock_path = lock_override
    if lock_path is None and repo_root is not None:
        cand = repo_root / "deploy" / "compose" / "base-images.lock.json"
        if cand.is_file():
            lock_path = cand
    if lock_path is None:
        return None
    if not lock_path.is_file():
        fail("MISSING_BASE_IMAGE_LOCKFILE", f"Missing base-images lockfile: {lock_path}")
    try:
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
    except Exception as exc:
        fail("MALFORMED_BASE_IMAGE_LOCKFILE", f"Invalid JSON in {lock_path}: {exc}")

    # Cross-check Dockerfiles & Compose when running against a repo root
    vcr_path = ROOT_DIR / "tests" / "contract" / "validate_container_reproducibility.py"
    if vcr_path.is_file():
        import importlib.util

        spec = importlib.util.spec_from_file_location("ferqora_vcr", vcr_path)
        if spec and spec.loader:
            vcr = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(vcr)
            try:
                vcr.validate_lockfile_structure(lock)
                if repo_root is not None and (repo_root / "deploy" / "compose").is_dir():
                    vcr.validate_dockerfiles(repo_root, lock)
                    vcr.validate_compose_files(repo_root, lock)
            except vcr.ReproducibilityValidationError as exc:
                fail(exc.code, exc.message)
    return lock


def verify_container_supply_chain(
    dist_dir: Path,
    manifest: dict[str, Any],
    manifest_artifact_digests: dict[str, str],
    sum_map: dict[str, str],
    prov: dict[str, Any],
    prov_subjects: dict[str, str],
    lock: dict[str, Any] | None,
    expected_commit: str,
) -> dict[str, Any]:
    digests_path = dist_dir / "container-image-digests.txt"
    c_manifest_path = dist_dir / "container-image-manifest.json"
    apk_path = dist_dir / "apk-package-manifests.json"
    trivy_path = dist_dir / "trivy-provenance.json"
    unsigned_path = dist_dir / "unsigned-build-provenance.json"

    # Parse JSON files fail-closed
    try:
        c_manifest = json.loads(c_manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        fail("MALFORMED_CONTAINER_MANIFEST", f"Invalid JSON in container-image-manifest.json: {exc}")
    try:
        apk_doc = json.loads(apk_path.read_text(encoding="utf-8"))
    except Exception as exc:
        fail("MALFORMED_APK_MANIFEST", f"Invalid JSON in apk-package-manifests.json: {exc}")
    try:
        trivy_doc = json.loads(trivy_path.read_text(encoding="utf-8"))
    except Exception as exc:
        fail("MALFORMED_TRIVY_PROVENANCE", f"Invalid JSON in trivy-provenance.json: {exc}")
    try:
        unsigned_doc = json.loads(unsigned_path.read_text(encoding="utf-8"))
    except Exception as exc:
        fail("MALFORMED_UNSIGNED_PROVENANCE", f"Invalid JSON in unsigned-build-provenance.json: {exc}")

    for obj, code, name in (
        (c_manifest, "MALFORMED_CONTAINER_MANIFEST", "container-image-manifest.json"),
        (apk_doc, "MALFORMED_APK_MANIFEST", "apk-package-manifests.json"),
        (trivy_doc, "MALFORMED_TRIVY_PROVENANCE", "trivy-provenance.json"),
        (unsigned_doc, "MALFORMED_UNSIGNED_PROVENANCE", "unsigned-build-provenance.json"),
    ):
        if not isinstance(obj, dict):
            fail(code, f"{name} root must be a JSON object")

    base_images_lock = (lock or {}).get("base_images")
    txt_digests = parse_container_digests_text(digests_path)
    if set(txt_digests.keys()) != set(PRODUCTION_IMAGE_ORDER):
        missing = sorted(set(PRODUCTION_IMAGE_ORDER) - set(txt_digests.keys()))
        fail("MISSING_IMAGE_DIGEST", f"container-image-digests.txt missing image digests for: {missing}")

    cm_images = c_manifest.get("images")
    if not isinstance(cm_images, dict):
        fail("MALFORMED_CONTAINER_MANIFEST", "container-image-manifest.json missing 'images' object")
    man_c_images = manifest.get("container_images")
    if not isinstance(man_c_images, dict):
        fail("INCOMPLETE_RELEASE_MANIFEST", "release-manifest.json missing 'container_images' map")
    man_c_digests = manifest.get("container_image_digests")
    if not isinstance(man_c_digests, dict):
        fail("INCOMPLETE_RELEASE_MANIFEST", "release-manifest.json missing 'container_image_digests' map")

    apk_images = apk_doc.get("images")
    if not isinstance(apk_images, dict):
        fail("MALFORMED_APK_MANIFEST", "apk-package-manifests.json missing 'images' object")

    trivy_scans = trivy_doc.get("image_scans")
    if not isinstance(trivy_scans, dict):
        fail("MALFORMED_TRIVY_PROVENANCE", "trivy-provenance.json missing 'image_scans' object")

    out_digests_prov = unsigned_doc.get("output_image_digests")
    sbom_refs_prov = (unsigned_doc.get("sbom_references") or {}).get("per_image_sboms")
    if not isinstance(out_digests_prov, dict) or not isinstance(sbom_refs_prov, dict):
        fail("MALFORMED_UNSIGNED_PROVENANCE", "unsigned-build-provenance.json missing output_image_digests or sbom_references.per_image_sboms")

    # Trivy scanner digest & vulnerability DB provenance checks
    scanner = trivy_doc.get("scanner")
    if not isinstance(scanner, dict):
        fail("TRIVY_SCANNER_DIGEST_MISMATCH", "trivy-provenance.json missing scanner object")
    s_dig = str(scanner.get("image_digest", "")).lower()
    s_ref = str(scanner.get("pinned_reference", ""))
    if lock:
        expected_trivy = lock["security_scanner"]["trivy"]
        if s_dig != expected_trivy["index_digest"].lower() or s_ref != expected_trivy["pinned_reference"]:
            fail(
                "TRIVY_SCANNER_DIGEST_MISMATCH",
                f"Trivy scanner {s_ref} ({s_dig}) != canonical locked {expected_trivy['pinned_reference']}",
            )
    elif not s_dig.startswith("sha256:") or not HEX64_RE.match(s_dig.split(":", 1)[1]):
        fail("TRIVY_SCANNER_DIGEST_MISMATCH", f"Invalid Trivy scanner image_digest `{s_dig}`")

    man_trivy = manifest.get("trivy_provenance")
    if not isinstance(man_trivy, dict):
        fail("INCOMPLETE_RELEASE_MANIFEST", "release-manifest.json missing trivy_provenance")
    if str(man_trivy.get("scanner_image_digest", "")).lower() != s_dig:
        fail("TRIVY_SCANNER_DIGEST_MISMATCH", "release-manifest.json Trivy scanner digest disagrees with trivy-provenance.json")
    prov_trivy = unsigned_doc.get("trivy_scan_references") or {}
    if str(prov_trivy.get("scanner_image_digest", "")).lower() != s_dig:
        fail("TRIVY_SCANNER_DIGEST_MISMATCH", "unsigned-build-provenance.json Trivy scanner digest disagrees with trivy-provenance.json")

    vdb = trivy_doc.get("vulnerability_db")
    if not isinstance(vdb, dict):
        fail("MISSING_TRIVY_DB_PROVENANCE", "trivy-provenance.json missing vulnerability_db provenance")
    for req_db_key in ("version", "source", "updated_at", "downloaded_at", "db_sha256"):
        if req_db_key not in vdb or vdb[req_db_key] in (None, ""):
            fail("MISSING_TRIVY_DB_PROVENANCE", f"trivy-provenance.json vulnerability_db missing '{req_db_key}'")
    if not HEX64_RE.match(str(vdb["db_sha256"]).lower()):
        fail("MISSING_TRIVY_DB_PROVENANCE", "trivy-provenance.json vulnerability_db.db_sha256 is invalid")
    if str(man_trivy.get("db_sha256", "")).lower() != str(vdb["db_sha256"]).lower():
        fail("MISSING_TRIVY_DB_PROVENANCE", "release-manifest.json trivy_provenance.db_sha256 mismatch")
    prov_vdb = prov_trivy.get("vulnerability_db") or {}
    if str(prov_vdb.get("db_sha256", "")).lower() != str(vdb["db_sha256"]).lower():
        fail("MISSING_TRIVY_DB_PROVENANCE", "unsigned-build-provenance.json vulnerability_db.db_sha256 mismatch")

    # Unsigned build provenance flags & commit/digest bindings
    for flag in ("signed", "oidc_performed", "rekor_published", "github_release_published", "oci_published"):
        if unsigned_doc.get(flag) is not False:
            fail("INVALID_UNSIGNED_PROVENANCE", f"unsigned-build-provenance.json '{flag}' must be boolean false")
    if str(unsigned_doc.get("source_commit", "")).lower() != expected_commit.lower():
        fail(
            "PROVENANCE_COMMIT_MISMATCH",
            f"unsigned-build-provenance.json source_commit {unsigned_doc.get('source_commit')} != {expected_commit}",
        )
    if str(c_manifest.get("source_commit", "")).lower() != expected_commit.lower():
        fail("PROVENANCE_COMMIT_MISMATCH", "container-image-manifest.json source_commit mismatch")
    if str(trivy_doc.get("source_commit", "")).lower() != expected_commit.lower():
        fail("PROVENANCE_COMMIT_MISMATCH", "trivy-provenance.json source_commit mismatch")

    prov_base_digests = unsigned_doc.get("base_image_digests")
    if not isinstance(prov_base_digests, dict) or not prov_base_digests:
        fail("FLOATING_BASE_IMAGE_TAG_FORBIDDEN", "unsigned-build-provenance.json missing base_image_digests")
    for bimg, bmeta in prov_base_digests.items():
        if not isinstance(bmeta, dict):
            fail("FLOATING_BASE_IMAGE_TAG_FORBIDDEN", f"unsigned-build-provenance.json base_image_digests[{bimg}] invalid")
        validate_base_digest_reference(f"{bimg}@{bmeta.get('index_digest', '')}", f"unsigned-build-provenance[{bimg}]", base_images_lock)
        if bmeta.get("pinned_reference"):
            validate_base_digest_reference(bmeta["pinned_reference"], f"unsigned-build-provenance[{bimg}].pinned_reference", base_images_lock)

    # Validate each production image across digest list, container manifest, release manifest, per-image SBOM, APK manifest, Trivy, SLSA & unsigned provenance
    for img_name in PRODUCTION_IMAGE_ORDER:
        expected_idx_dig = txt_digests[img_name]
        cm_img = cm_images.get(img_name)
        rm_img = man_c_images.get(img_name)
        apk_img = apk_images.get(img_name)
        tr_img = trivy_scans.get(img_name)
        up_img = out_digests_prov.get(img_name)
        sb_ref = sbom_refs_prov.get(img_name)
        if not isinstance(cm_img, dict) or not isinstance(rm_img, dict):
            fail("MISSING_IMAGE_DIGEST", f"Missing manifest metadata for `{img_name}`")
        if not isinstance(apk_img, dict) or not isinstance(up_img, dict) or not isinstance(sb_ref, dict) or not isinstance(tr_img, dict):
            fail("INCOMPLETE_CONTAINER_SUPPLY_CHAIN", f"Incomplete supply-chain metadata for `{img_name}`")

        for src_label, cand_dig in (
            ("container-image-manifest.json", cm_img.get("index_digest")),
            ("release-manifest.container_images", rm_img.get("index_digest")),
            ("release-manifest.container_image_digests", man_c_digests.get(img_name)),
            ("unsigned-build-provenance.output_image_digests", up_img.get("index_digest")),
            ("trivy-provenance.image_scans", tr_img.get("image_digest")),
        ):
            if not isinstance(cand_dig, str) or not cand_dig.startswith("sha256:") or not HEX64_RE.match(cand_dig.split(":", 1)[1].lower()):
                fail("MISSING_IMAGE_DIGEST", f"{src_label}: invalid/missing digest for `{img_name}`: {cand_dig}")
            if cand_dig.lower() != expected_idx_dig:
                fail(
                    "IMAGE_DIGEST_MISMATCH",
                    f"{img_name}: {src_label} digest {cand_dig} != container-image-digests.txt {expected_idx_dig}",
                )

        # Base image reference pinning + lockfile parity
        r_base_name, _ = validate_base_digest_reference(
            cm_img.get("runtime_base_image"),
            f"container-image-manifest[{img_name}].runtime_base_image",
            base_images_lock,
        )
        validate_base_digest_reference(
            rm_img.get("runtime_base_image"),
            f"release-manifest[{img_name}].runtime_base_image",
            base_images_lock,
        )
        validate_base_digest_reference(
            apk_img.get("runtime_base_image"),
            f"apk-package-manifests[{img_name}].runtime_base_image",
            base_images_lock,
        )
        if cm_img.get("builder_base_image") is not None:
            validate_base_digest_reference(
                cm_img.get("builder_base_image"),
                f"container-image-manifest[{img_name}].builder_base_image",
                base_images_lock,
            )

        # Multi-architecture platform checks (Test 4 & Test 20)
        plats = cm_img.get("platforms")
        if not isinstance(plats, dict):
            fail("WRONG_IMAGE_ARCHITECTURE", f"{img_name}: platforms must be an object")
        required_plats = {"linux/amd64", "linux/arm64"}
        if set(plats.keys()) != required_plats:
            fail(
                "WRONG_IMAGE_ARCHITECTURE",
                f"{img_name}: platforms {sorted(plats.keys())} != required {sorted(required_plats)}",
            )
        seen_plat_digests: set[str] = set()
        for plat in ("linux/amd64", "linux/arm64"):
            pmeta = plats[plat]
            if not isinstance(pmeta, dict):
                fail("WRONG_IMAGE_ARCHITECTURE", f"{img_name} ({plat}): malformed platform entry")
            exp_os, exp_arch = plat.split("/", 1)
            if pmeta.get("os") != exp_os or pmeta.get("architecture") != exp_arch:
                fail(
                    "WRONG_IMAGE_ARCHITECTURE",
                    f"{img_name} ({plat}): os/arch `{pmeta.get('os')}/{pmeta.get('architecture')}` != `{exp_os}/{exp_arch}`",
                )
            pdig = str(pmeta.get("digest", "")).lower()
            if not pdig.startswith("sha256:") or not HEX64_RE.match(pdig.split(":", 1)[1]):
                fail("MISSING_IMAGE_DIGEST", f"{img_name} ({plat}): missing or invalid digest `{pdig}`")
            if pdig == expected_idx_dig:
                fail("PLATFORM_MANIFEST_INCONSISTENT", f"{img_name} ({plat}): platform digest equals OCI index digest")
            if pdig in seen_plat_digests:
                fail("PLATFORM_MANIFEST_INCONSISTENT", f"{img_name}: duplicate digest {pdig} across platforms")
            seen_plat_digests.add(pdig)
            if base_images_lock and r_base_name in base_images_lock:
                exp_base_pdig = base_images_lock[r_base_name]["platforms"][plat]["digest"].lower()
                if str(pmeta.get("base_platform_digest", "")).lower() != exp_base_pdig:
                    fail(
                        "PLATFORM_MANIFEST_INCONSISTENT",
                        f"{img_name} ({plat}): base_platform_digest {pmeta.get('base_platform_digest')} != lockfile {exp_base_pdig}",
                    )
            if pmeta.get("apk_manifest_sha256") != cm_img.get("apk_manifest_sha256"):
                fail("PLATFORM_MANIFEST_INCONSISTENT", f"{img_name} ({plat}): apk_manifest_sha256 diverges from image apk_manifest_sha256")
            if rm_img.get("platforms", {}).get(plat, {}).get("digest", "").lower() != pdig:
                fail("PLATFORM_MANIFEST_INCONSISTENT", f"{img_name} ({plat}): release-manifest digest disagrees with container-image-manifest.json")
            if up_img.get("platforms", {}).get(plat, {}).get("digest", "").lower() != pdig:
                fail("PLATFORM_MANIFEST_INCONSISTENT", f"{img_name} ({plat}): unsigned-build-provenance digest disagrees with container-image-manifest.json")

        # Trivy image scan status & per-platform (linux/amd64 + linux/arm64) digest/gate verification (P5-13B-A5-R3-R1)
        if tr_img.get("status") != "PASS":
            fail("TRIVY_SCAN_FAILED", f"{img_name}: Trivy scan status is {tr_img.get('status')}")
        for vmap_name in ("vulnerabilities_fixed", "vulnerabilities_unfixed", "vulnerabilities"):
            vmap = tr_img.get(vmap_name)
            if isinstance(vmap, dict):
                if int(vmap.get("CRITICAL", 0)) > 0 or int(vmap.get("HIGH", 0)) > 0:
                    fail("TRIVY_VULNERABILITY_POLICY_VIOLATION", f"{img_name}: non-zero CRITICAL/HIGH findings in {vmap_name}")

        tr_plats = tr_img.get("platforms")
        if not isinstance(tr_plats, dict) or set(tr_plats.keys()) != required_plats:
            fail(
                "TRIVY_PLATFORM_COVERAGE_INCOMPLETE",
                f"{img_name}: trivy-provenance.json must record separate scans for {sorted(required_plats)}",
            )
        seen_tr_plat_digests: set[str] = set()
        for plat in ("linux/amd64", "linux/arm64"):
            tr_p = tr_plats[plat]
            if not isinstance(tr_p, dict):
                fail("TRIVY_PLATFORM_COVERAGE_INCOMPLETE", f"{img_name} ({plat}): malformed Trivy platform entry")
            if tr_p.get("platform") != plat:
                fail("TRIVY_PLATFORM_DIGEST_MISMATCH", f"{img_name} ({plat}): platform field `{tr_p.get('platform')}` != `{plat}`")
            if str(tr_p.get("oci_index_digest", "")).lower() != expected_idx_dig:
                fail("TRIVY_PLATFORM_DIGEST_MISMATCH", f"{img_name} ({plat}): oci_index_digest disagrees with index digest")
            expected_pdig = plats[plat]["digest"].lower()
            actual_tr_pdig = str(tr_p.get("manifest_digest", "")).lower()
            if actual_tr_pdig != expected_pdig:
                fail(
                    "TRIVY_PLATFORM_DIGEST_MISMATCH",
                    f"{img_name} ({plat}): Trivy manifest_digest `{actual_tr_pdig}` != `{expected_pdig}`",
                )
            if actual_tr_pdig in seen_tr_plat_digests:
                fail("TRIVY_PLATFORM_DIGEST_MISMATCH", f"{img_name}: duplicate Trivy manifest_digest `{actual_tr_pdig}` across platforms")
            seen_tr_plat_digests.add(actual_tr_pdig)
            if tr_p.get("oci_scan_input_type") != "oci_layout_directory":
                fail(
                    "INVALID_TRIVY_SCAN_INPUT_TYPE",
                    f"{img_name} ({plat}): Trivy scan input type must be 'oci_layout_directory', got `{tr_p.get('oci_scan_input_type')}`",
                )
            if str(tr_p.get("scanner_image_digest", "")).lower() != s_dig:
                fail("TRIVY_SCANNER_DIGEST_MISMATCH", f"{img_name} ({plat}): scanner_image_digest mismatch")
            if str(tr_p.get("vulnerability_db_sha256", "")).lower() != str(vdb["db_sha256"]).lower():
                fail("MISSING_TRIVY_DB_PROVENANCE", f"{img_name} ({plat}): vulnerability_db_sha256 mismatch")
            if tr_p.get("status") != "PASS" or int(tr_p.get("gate_exit_code", -1)) != 0:
                fail("TRIVY_SCAN_FAILED", f"{img_name} ({plat}): platform scan status={tr_p.get('status')} rc={tr_p.get('gate_exit_code')}")
            for pv_name in ("vulnerabilities_fixed", "vulnerabilities_unfixed"):
                pv = tr_p.get(pv_name)
                if not isinstance(pv, dict):
                    fail("MALFORMED_TRIVY_PROVENANCE", f"{img_name} ({plat}): missing {pv_name}")
                if int(pv.get("CRITICAL", 0)) > 0 or int(pv.get("HIGH", 0)) > 0:
                    fail("TRIVY_VULNERABILITY_POLICY_VIOLATION", f"{img_name} ({plat}): non-zero CRITICAL/HIGH in {pv_name}")

        # Per-image SBOM binding & hash verification (Tests 5, 6, 7)
        sbom_fname = f"sbom-{img_name}-cyclonedx-1.5.json"
        if rm_img.get("sbom_file") != sbom_fname or sb_ref.get("filename") != sbom_fname:
            fail("IMAGE_SBOM_BINDING_MISMATCH", f"{img_name}: SBOM filename mismatch")
        img_sbom_path = dist_dir / sbom_fname
        actual_img_sbom_sha = sha256_file(img_sbom_path)
        if str(rm_img.get("sbom_sha256", "")).lower() != actual_img_sbom_sha:
            fail("IMAGE_SBOM_DIGEST_MISMATCH", f"{img_name}: release-manifest sbom_sha256 != actual disk digest")
        if str(sb_ref.get("sha256", "")).lower() != actual_img_sbom_sha:
            fail("IMAGE_SBOM_DIGEST_MISMATCH", f"{img_name}: unsigned-build-provenance SBOM sha256 != actual disk digest")
        if manifest_artifact_digests.get(sbom_fname) != actual_img_sbom_sha:
            fail("IMAGE_SBOM_DIGEST_MISMATCH", f"{img_name}: manifest.artifacts digest != actual disk digest")

        try:
            img_sbom = json.loads(img_sbom_path.read_text(encoding="utf-8"))
        except Exception as exc:
            fail("MALFORMED_SBOM", f"Invalid JSON in {sbom_fname}: {exc}")
        if img_sbom.get("bomFormat") != "CycloneDX" or img_sbom.get("specVersion") != "1.5":
            fail("INVALID_SBOM_FORMAT", f"{sbom_fname}: must be CycloneDX 1.5")
        im_meta = img_sbom.get("metadata") or {}
        im_comp = im_meta.get("component") or {}
        im_props = {p.get("name"): p.get("value") for p in im_meta.get("properties", []) if isinstance(p, dict)}
        im_hashes = {h.get("alg"): str(h.get("content", "")).lower() for h in im_comp.get("hashes", []) if isinstance(h, dict)}
        if (
            im_comp.get("name") != img_name
            or im_props.get("ferqora:image_name") != img_name
            or str(im_props.get("ferqora:image_digest", "")).lower() != expected_idx_dig
            or str(im_comp.get("version", "")).lower() != expected_idx_dig
            or im_hashes.get("SHA-256") != expected_idx_dig.split(":", 1)[1]
            or str(im_props.get("ferqora:platform_linux_amd64_digest", "")).lower() != plats["linux/amd64"]["digest"].lower()
            or str(im_props.get("ferqora:platform_linux_arm64_digest", "")).lower() != plats["linux/arm64"]["digest"].lower()
        ):
            fail("IMAGE_SBOM_BINDING_MISMATCH", f"{sbom_fname}: SBOM metadata/digest does not match {img_name}@{expected_idx_dig}")

        # SLSA provenance oci:<image> subject check
        oci_subj_name = f"oci:{img_name}"
        if prov_subjects.get(oci_subj_name) != expected_idx_dig.split(":", 1)[1]:
            fail("PROVENANCE_SUBJECT_MISMATCH", f"SLSA provenance subject `{oci_subj_name}` digest != {expected_idx_dig}")

    # Cross-check unsigned-build-provenance top-level manifest/slsa hashes
    if str(unsigned_doc.get("release_manifest_sha256", "")).lower() != sha256_file(dist_dir / "release-manifest.json"):
        fail("PROVENANCE_MANIFEST_MISMATCH", "unsigned-build-provenance.json release_manifest_sha256 != release-manifest.json")
    if str(unsigned_doc.get("slsa_provenance_sha256", "")).lower() != sha256_file(dist_dir / "slsa-provenance.v1.json"):
        fail("PROVENANCE_SUBJECT_MISMATCH", "unsigned-build-provenance.json slsa_provenance_sha256 != slsa-provenance.v1.json")

    return {"image_digests": txt_digests, "trivy_db_sha256": vdb["db_sha256"]}


def main() -> None:
    parser = argparse.ArgumentParser(description="FERQORA Fail-Closed Release Artifact & Provenance Verifier")
    parser.add_argument("--dir", default="dist-release")
    parser.add_argument("--certificate-identity", default="")
    parser.add_argument("--certificate-oidc-issuer", default=DEFAULT_OIDC_ISSUER)
    parser.add_argument("--expected-repository", default="")
    parser.add_argument("--expected-workflow", default="")
    parser.add_argument("--expected-commit", default="")
    parser.add_argument("--expected-builder-id", default="")
    parser.add_argument("--expected-runner-environment", default="")
    parser.add_argument("--expected-repository-visibility", default="")
    parser.add_argument("--allow-unsigned-local", action="store_true")
    parser.add_argument("--synthetic-trust-root", default="")
    parser.add_argument("--require-container-supply-chain", action="store_true")
    parser.add_argument("--base-images-lock", default="")
    parser.add_argument("--repo-root", default="")
    args = parser.parse_args()

    if args.allow_unsigned_local and args.synthetic_trust_root:
        fail("CONFLICTING_VERIFICATION_MODES", "--allow-unsigned-local and --synthetic-trust-root are mutually exclusive")

    dist_dir = Path(args.dir).resolve()
    if not dist_dir.is_dir():
        fail("MISSING_RELEASE_DIR", f"Directory not found: {dist_dir}")

    repo_root = Path(args.repo_root).resolve() if args.repo_root else ROOT_DIR
    lock_override = Path(args.base_images_lock).resolve() if args.base_images_lock else None
    lock_data = load_and_verify_lockfile_and_dockerfiles(repo_root, lock_override)

    # Reject any symlinks or subdirectories inside dist_dir (prevents symlink escape attacks)
    for entry in dist_dir.iterdir():
        if entry.is_symlink():
            fail("SYMLINK_FORBIDDEN_IN_RELEASE_DIR", f"Symlink forbidden in release directory: {entry.name}")
        if not entry.resolve().is_relative_to(dist_dir):
            fail("SYMLINK_FORBIDDEN_IN_RELEASE_DIR", f"Path escapes release directory: {entry.name}")

    sums_path = dist_dir / "SHA256SUMS.txt"
    manifest_path = dist_dir / "release-manifest.json"
    sbom_path = dist_dir / "sbom-cyclonedx-1.5.json"
    lic_path = dist_dir / "license-inventory.json"
    prov_path = dist_dir / "slsa-provenance.v1.json"

    if not sbom_path.is_file():
        fail("MISSING_SBOM", f"Required SBOM missing: {sbom_path.name}")
    for req in (sums_path, manifest_path, lic_path, prov_path):
        if not req.is_file():
            fail("MISSING_REQUIRED_ARTIFACT", f"Required artifact missing: {req.name}")

    # Detect container supply-chain mode BEFORE reading SHA256SUMS so missing files produce specific codes
    supply_chain_detected = args.require_container_supply_chain or any(
        (dist_dir / name).exists() for name in SUPPLY_CHAIN_TRIGGER_FILES
    )

    # Quick peek at manifest if valid JSON to check container_images trigger without masking malformed JSON later
    if not supply_chain_detected:
        try:
            _man_peek = json.loads(manifest_path.read_text(encoding="utf-8"))
            if isinstance(_man_peek, dict) and (
                _man_peek.get("container_images") or _man_peek.get("unsigned_build_provenance_ref")
            ):
                supply_chain_detected = True
        except Exception:
            pass

    if supply_chain_detected:
        if not (dist_dir / "container-image-digests.txt").is_file():
            fail("MISSING_IMAGE_DIGEST", "Required container-image-digests.txt missing in supply-chain mode")
        for img_name in PRODUCTION_IMAGE_ORDER:
            img_sbom = dist_dir / f"sbom-{img_name}-cyclonedx-1.5.json"
            if not img_sbom.is_file():
                fail("MISSING_IMAGE_SBOM", f"Required per-image SBOM missing: {img_sbom.name}")
        if not (dist_dir / "trivy-provenance.json").is_file():
            fail("MISSING_TRIVY_DB_PROVENANCE", "Required trivy-provenance.json missing in supply-chain mode")
        for sc_req in (
            "container-image-manifest.json",
            "apk-package-manifests.json",
            "unsigned-build-provenance.json",
        ):
            if not (dist_dir / sc_req).is_file():
                fail("MISSING_REQUIRED_ARTIFACT", f"Required container supply-chain artifact missing: {sc_req}")

    # 1. Verify SHA256SUMS.txt (strict format, no traversal, no duplicates)
    sum_map: dict[str, str] = {}
    for raw_line in sums_path.read_text(encoding="utf-8").splitlines():
        if not raw_line.strip():
            continue
        m = CHECKSUM_LINE_RE.match(raw_line)
        if not m:
            fail("MALFORMED_CHECKSUM_LINE", f"Invalid SHA256SUMS entry: {raw_line}")
        expected_hash, fname = m.group(1).lower(), m.group(2)
        if ".." in fname:
            fail("UNSAFE_CHECKSUM_FILENAME", f"Unsafe filename in SHA256SUMS: {fname}")
        if fname in sum_map:
            fail("DUPLICATE_CHECKSUM_ENTRY", f"Duplicate entry in SHA256SUMS: {fname}")
        target = dist_dir / fname
        if not target.is_file() or target.is_symlink():
            fail("CHECKSUM_TARGET_MISSING", f"Listed file missing or invalid: {fname}")
        actual_hash = sha256_file(target)
        if actual_hash != expected_hash:
            fail("CHECKSUM_MISMATCH", f"{fname}: expected {expected_hash}, got {actual_hash}")
        sum_map[fname] = actual_hash

    # 2. Verify release-manifest.json (strict mandatory fields — no optional skips)
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        fail("MALFORMED_RELEASE_MANIFEST", f"Invalid JSON: {exc}")

    if not isinstance(manifest, dict):
        fail("MALFORMED_RELEASE_MANIFEST", "Manifest root must be a JSON object")

    for field in (
        "schema_version",
        "version",
        "repository",
        "git_commit",
        "artifacts",
        "sbom_ref",
        "sbom_sha256",
        "provenance_ref",
        "signing",
    ):
        if field not in manifest or manifest[field] is None or manifest[field] == "":
            fail("INCOMPLETE_RELEASE_MANIFEST", f"Missing required field '{field}'")

    if manifest["schema_version"] != 1:
        fail("UNSUPPORTED_MANIFEST_SCHEMA", f"Unsupported schema_version: {manifest['schema_version']}")
    if not HEX40_RE.match(str(manifest["git_commit"]).lower()):
        fail("INVALID_GIT_COMMIT", "release-manifest.json git_commit must be a 40-char hex SHA")
    if args.expected_commit and manifest["git_commit"].lower() != args.expected_commit.lower():
        fail(
            "MANIFEST_COMMIT_MISMATCH",
            f"Manifest git_commit {manifest['git_commit']} != expected {args.expected_commit}",
        )
    if args.expected_repository and manifest["repository"] != args.expected_repository:
        fail(
            "MANIFEST_REPOSITORY_MISMATCH",
            f"Manifest repository '{manifest['repository']}' != expected '{args.expected_repository}'",
        )
    if manifest["sbom_ref"] != sbom_path.name or manifest["provenance_ref"] != prov_path.name:
        fail("INCOMPLETE_RELEASE_MANIFEST", "Manifest sbom_ref / provenance_ref mismatch")

    if not isinstance(manifest["artifacts"], list):
        fail("INCOMPLETE_RELEASE_MANIFEST", "Manifest artifacts must be a list")

    archive_entry = None
    manifest_artifact_digests: dict[str, str] = {}
    for art in manifest["artifacts"]:
        if not isinstance(art, dict):
            fail("INCOMPLETE_RELEASE_MANIFEST", f"Invalid artifact entry: {art}")
        aname = art.get("name", "")
        asha = str(art.get("sha256", "")).lower()
        if not aname or "/" in aname or "\\" in aname or ".." in aname:
            fail("UNSAFE_MANIFEST_FILENAME", f"Unsafe artifact filename in release-manifest.json: {art}")
        if not HEX64_RE.match(asha):
            fail("INCOMPLETE_RELEASE_MANIFEST", f"Invalid artifact sha256 in release-manifest.json: {art}")
        if aname in manifest_artifact_digests:
            fail("DUPLICATE_MANIFEST_ARTIFACT", f"Duplicate artifact in manifest: {aname}")
        ap = dist_dir / aname
        if not ap.is_file() or ap.is_symlink():
            fail("MANIFEST_ARTIFACT_MISSING", f"Artifact listed in manifest missing: {aname}")
        actual = sha256_file(ap)
        if actual != asha:
            if art.get("type") == "image_sbom_cyclonedx_1_5":
                fail("IMAGE_SBOM_DIGEST_MISMATCH", f"{aname}: manifest {asha} != actual {actual}")
            fail("MANIFEST_DIGEST_MISMATCH", f"{aname}: manifest {asha} != actual {actual}")
        if aname not in sum_map:
            fail("CHECKSUM_COVERAGE_INCOMPLETE", f"{aname} is missing from SHA256SUMS.txt")
        if sum_map[aname] != actual:
            fail("CHECKSUM_MANIFEST_DRIFT", f"{aname} digest disagrees with SHA256SUMS.txt")
        manifest_artifact_digests[aname] = actual
        if art.get("type") == "community_archive":
            if archive_entry is not None:
                fail("DUPLICATE_MANIFEST_ARTIFACT", "Multiple community_archive entries in manifest")
            archive_entry = art

    if archive_entry is None:
        fail("INCOMPLETE_RELEASE_MANIFEST", "Manifest missing community_archive artifact entry")

    expected_archive_name = f"ferqora-{manifest['version']}-community.tar.gz"
    if archive_entry["name"] != expected_archive_name:
        fail(
            "INCOMPLETE_RELEASE_MANIFEST",
            f"Archive name '{archive_entry['name']}' != expected '{expected_archive_name}'",
        )

    # Validate pinned_base_images (no floating tags, match base-images.lock.json when available)
    pinned_map = manifest.get("pinned_base_images")
    if not isinstance(pinned_map, dict) or not pinned_map:
        fail("FLOATING_BASE_IMAGE_TAG_FORBIDDEN", "release-manifest.json missing pinned_base_images")
    expected_lock_bases = (lock_data or {}).get("base_images")
    for bimg, bdig in pinned_map.items():
        if not isinstance(bdig, str) or not bdig.startswith("sha256:") or not HEX64_RE.match(bdig.split(":", 1)[1].lower()):
            fail("FLOATING_BASE_IMAGE_TAG_FORBIDDEN", f"release-manifest pinned_base_images[{bimg}] `{bdig}` is not a valid sha256 digest")
        if expected_lock_bases is not None:
            if bimg not in expected_lock_bases:
                fail("UNREGISTERED_BASE_IMAGE", f"release-manifest pinned_base_images[{bimg}] not in base-images.lock.json")
            if bdig.lower() != expected_lock_bases[bimg]["index_digest"].lower():
                fail(
                    "DOCKERFILE_BASE_DIGEST_MISMATCH",
                    f"release-manifest pinned_base_images[{bimg}] digest `{bdig}` != lockfile `{expected_lock_bases[bimg]['index_digest']}`",
                )

    # Exact canonical checksum coverage (no missing, no extra unverified files in SHA256SUMS.txt)
    expected_sum_files = {
        archive_entry["name"],
        sbom_path.name,
        lic_path.name,
        manifest_path.name,
        prov_path.name,
    }
    if supply_chain_detected:
        expected_sum_files |= set(SUPPLY_CHAIN_TRIGGER_FILES)
    if set(sum_map.keys()) != expected_sum_files:
        fail(
            "CHECKSUM_COVERAGE_INCOMPLETE",
            f"SHA256SUMS.txt file set {sorted(sum_map.keys())} != canonical {sorted(expected_sum_files)}",
        )

    # 2b. Safe streaming inspection of the community archive (blocks traversal, links, bombs)
    verify_community_archive_safety(dist_dir / archive_entry["name"], manifest["version"])

    # 2c. Verify license-inventory.json integrity & zero copyleft violations
    try:
        lic_data = json.loads(lic_path.read_text(encoding="utf-8"))
    except Exception as exc:
        fail("MALFORMED_LICENSE_INVENTORY", f"Invalid license-inventory.json: {exc}")
    if lic_data.get("git_commit_full") != manifest["git_commit"]:
        fail("LICENSE_COMMIT_MISMATCH", "license-inventory.json git_commit_full != manifest git_commit")
    if lic_data.get("copyleft_violations"):
        fail("COPYLEFT_VIOLATION", f"license-inventory.json contains copyleft violations: {lic_data['copyleft_violations']}")

    # 3. Verify CycloneDX 1.5 SBOM structure, digest & MANDATORY archive binding
    sbom_actual_sha = sha256_file(sbom_path)
    if str(manifest["sbom_sha256"]).lower() != sbom_actual_sha:
        fail(
            "SBOM_DIGEST_MISMATCH",
            f"Manifest sbom_sha256 {manifest['sbom_sha256']} != actual {sbom_actual_sha}",
        )
    if manifest_artifact_digests.get(sbom_path.name) != sbom_actual_sha:
        fail("SBOM_DIGEST_MISMATCH", "SBOM digest in manifest.artifacts does not match disk")

    try:
        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
    except Exception as exc:
        fail("MALFORMED_SBOM", f"Invalid SBOM JSON: {exc}")

    if sbom.get("bomFormat") != "CycloneDX" or sbom.get("specVersion") != "1.5":
        fail("INVALID_SBOM_FORMAT", "SBOM must be CycloneDX 1.5")
    sbom_meta = sbom.get("metadata") or {}
    sbom_comp = sbom_meta.get("component") or {}
    if sbom_comp.get("version") != manifest["version"]:
        fail("SBOM_VERSION_MISMATCH", f"SBOM version '{sbom_comp.get('version')}' != manifest version '{manifest['version']}'")
    if len(sbom.get("components", [])) < 50:
        fail("EMPTY_SBOM_COMPONENTS", "SBOM component inventory is unexpectedly small")

    sbom_props = {p.get("name"): p.get("value") for p in sbom_meta.get("properties", []) if isinstance(p, dict)}
    if sbom_props.get("ferqora:git_commit") != manifest["git_commit"]:
        fail(
            "SBOM_COMMIT_MISMATCH",
            f"SBOM ferqora:git_commit '{sbom_props.get('ferqora:git_commit')}' != manifest '{manifest['git_commit']}'",
        )
    # Mandatory archive SHA-256 binding in BOTH metadata.properties AND metadata.component.hashes
    if not sbom_props.get("ferqora:archive_sha256"):
        fail("SBOM_ARCHIVE_DIGEST_MISMATCH", "SBOM missing mandatory ferqora:archive_sha256 property")
    if str(sbom_props["ferqora:archive_sha256"]).lower() != archive_entry["sha256"].lower():
        fail("SBOM_ARCHIVE_DIGEST_MISMATCH", "SBOM ferqora:archive_sha256 does not match community archive digest")
    comp_hashes = {h.get("alg"): h.get("content") for h in sbom_comp.get("hashes", []) if isinstance(h, dict)}
    if "SHA-256" not in comp_hashes:
        fail("SBOM_ARCHIVE_DIGEST_MISMATCH", "SBOM metadata.component missing mandatory SHA-256 hash")
    if str(comp_hashes["SHA-256"]).lower() != archive_entry["sha256"].lower():
        fail("SBOM_ARCHIVE_DIGEST_MISMATCH", "SBOM metadata.component SHA-256 hash does not match community archive digest")

    # 4. Verify SLSA v1.0 Provenance statement (strict subjects, commit, repo, workflow & builder)
    try:
        prov = json.loads(prov_path.read_text(encoding="utf-8"))
    except Exception as exc:
        fail("MALFORMED_PROVENANCE", f"Invalid provenance JSON: {exc}")

    if prov.get("_type") != "https://in-toto.io/Statement/v1" or prov.get("predicateType") != "https://slsa.dev/provenance/v1":
        fail("INVALID_PROVENANCE_TYPE", "Provenance must be in-toto v1 + SLSA provenance v1")

    raw_subjects = prov.get("subject")
    if not isinstance(raw_subjects, list):
        fail("MALFORMED_PROVENANCE", "Provenance subject must be a list")
    prov_subjects: dict[str, str] = {}
    for subj in raw_subjects:
        if not isinstance(subj, dict) or not isinstance(subj.get("digest"), dict) or "sha256" not in subj["digest"]:
            fail("MALFORMED_PROVENANCE", f"Invalid provenance subject entry: {subj}")
        sname = subj.get("name", "")
        if sname in prov_subjects:
            fail("DUPLICATE_PROVENANCE_SUBJECT", f"Duplicate subject in provenance: {sname}")
        prov_subjects[sname] = str(subj["digest"]["sha256"]).lower()

    expected_prov_subjects = {
        archive_entry["name"]: archive_entry["sha256"].lower(),
        sbom_path.name: sbom_actual_sha,
        lic_path.name: sha256_file(lic_path),
        manifest_path.name: sha256_file(manifest_path),
    }
    if supply_chain_detected:
        for sc_file in (
            "container-image-digests.txt",
            "container-image-manifest.json",
            "apk-package-manifests.json",
            "trivy-provenance.json",
        ) + tuple(f"sbom-{img}-cyclonedx-1.5.json" for img in PRODUCTION_IMAGE_ORDER):
            expected_prov_subjects[sc_file] = sha256_file(dist_dir / sc_file)

        # Verify oci:<image> subjects separately inside verify_container_supply_chain
        non_oci_prov = {k: v for k, v in prov_subjects.items() if not k.startswith("oci:")}
        if set(non_oci_prov.keys()) != set(expected_prov_subjects.keys()):
            fail(
                "PROVENANCE_SUBJECT_MISMATCH",
                f"Provenance file subjects {sorted(non_oci_prov.keys())} != expected {sorted(expected_prov_subjects.keys())}",
            )
    elif set(prov_subjects.keys()) != set(expected_prov_subjects.keys()):
        fail(
            "PROVENANCE_SUBJECT_MISMATCH",
            f"Provenance subjects {sorted(prov_subjects.keys())} != expected {sorted(expected_prov_subjects.keys())}",
        )
    for sname, sdigest in expected_prov_subjects.items():
        if prov_subjects.get(sname) != sdigest:
            if sname == manifest_path.name:
                fail("PROVENANCE_MANIFEST_MISMATCH", "Provenance subject digest does not match release-manifest.json")
            fail("PROVENANCE_SUBJECT_MISMATCH", f"Provenance subject digest mismatch for {sname}")

    if supply_chain_detected:
        verify_container_supply_chain(
            dist_dir=dist_dir,
            manifest=manifest,
            manifest_artifact_digests=manifest_artifact_digests,
            sum_map=sum_map,
            prov=prov,
            prov_subjects=prov_subjects,
            lock=lock_data,
            expected_commit=(args.expected_commit or manifest["git_commit"]),
        )

    predicate = prov.get("predicate") or {}
    build_def = predicate.get("buildDefinition") or {}
    ext_params = build_def.get("externalParameters") or {}
    resolved_deps = build_def.get("resolvedDependencies") or []
    builder_id = (((predicate.get("runDetails") or {}).get("builder") or {}).get("id")) or ""

    expected_commit_check = (args.expected_commit or manifest["git_commit"]).lower()
    if not any(str((d.get("digest") or {}).get("gitCommit", "")).lower() == expected_commit_check for d in resolved_deps):
        fail("PROVENANCE_COMMIT_MISMATCH", "Provenance resolvedDependencies missing matching gitCommit")

    if args.expected_repository:
        if ext_params.get("repository") != args.expected_repository:
            fail(
                "PROVENANCE_REPOSITORY_MISMATCH",
                f"Provenance repository '{ext_params.get('repository')}' != expected '{args.expected_repository}'",
            )
        expected_git_uri = f"git+https://github.com/{args.expected_repository}"
        if not any(
            d.get("uri") == expected_git_uri and str((d.get("digest") or {}).get("gitCommit", "")).lower() == expected_commit_check
            for d in resolved_deps
        ):
            fail("PROVENANCE_REPOSITORY_MISMATCH", f"Provenance resolvedDependencies missing '{expected_git_uri}' @ {expected_commit_check}")

    if args.expected_workflow:
        wf_path = ext_params.get("workflowPath")
        wf_ref = str(ext_params.get("workflowRef", ""))
        if not wf_path or wf_path != args.expected_workflow:
            fail("PROVENANCE_WORKFLOW_MISMATCH", f"Provenance workflowPath '{wf_path}' != expected '{args.expected_workflow}'")
        expected_wf_fragment = f"/{args.expected_workflow.lstrip('/')}@"
        if expected_wf_fragment not in wf_ref:
            fail("PROVENANCE_WORKFLOW_MISMATCH", f"Provenance workflowRef '{wf_ref}' missing exact '{expected_wf_fragment}'")

    if args.expected_builder_id and builder_id != args.expected_builder_id:
        fail("PROVENANCE_BUILDER_MISMATCH", f"Provenance builder.id '{builder_id}' != expected '{args.expected_builder_id}'")

    # 5. Signature, Stray-File & Transparency-Log Verification
    canonical_files = {
        archive_entry["name"],
        sbom_path.name,
        lic_path.name,
        manifest_path.name,
        prov_path.name,
        sums_path.name,
    }
    if supply_chain_detected:
        canonical_files |= set(SUPPLY_CHAIN_TRIGGER_FILES)

    expected_bundle_names = {f"{name}.sigstore.json" for name in canonical_files}
    bundles = sorted(dist_dir.glob("*.sigstore.json"))
    if not bundles:
        for entry in dist_dir.iterdir():
            if entry.name not in canonical_files:
                fail("UNEXPECTED_UNSIGNED_ARTIFACT", f"Unexpected/unverified file in release directory: {entry.name}")
        if not args.allow_unsigned_local or args.synthetic_trust_root:
            fail(
                "UNSIGNED_RELEASE_ARTIFACTS",
                "No Sigstore Cosign *.sigstore.json bundles found. Local unsigned artifacts cannot pass the Release Supply-Chain Signing Gate (pass --allow-unsigned-local only for local integrity testing).",
            )
        print(
            f"RELEASE_VERIFIED_LOCAL_UNSIGNED: version={manifest['version']}, "
            f"commit={manifest['git_commit'][:7]}, artifacts={len(manifest['artifacts'])}, "
            f"sbom_components={len(sbom['components'])}, "
            f"container_supply_chain={'VERIFIED' if supply_chain_detected else 'NONE'}, "
            f"signing=UNSIGNED_LOCAL"
        )
        sys.exit(0)

    if not args.certificate_identity:
        fail("MISSING_CERTIFICATE_IDENTITY", "--certificate-identity is required when verifying Cosign bundles")
    if "*" in args.certificate_identity:
        fail("WILDCARD_IDENTITY_FORBIDDEN", "Certificate identity must be exact (wildcards forbidden)")
    if not args.certificate_oidc_issuer:
        fail("MISSING_OIDC_ISSUER", "--certificate-oidc-issuer is required")

    if not args.synthetic_trust_root and builder_id == LOCAL_UNATTESTED_BUILDER:
        fail("UNATTESTED_LOCAL_BUILDER", "Signed release cannot claim local-unattested builder identity")

    # Reject any unexpected / unsigned stray files inside dist_dir (blocks unverified payload injection)
    allowed_in_signed_dir = canonical_files | expected_bundle_names
    for entry in dist_dir.iterdir():
        if entry.name not in allowed_in_signed_dir:
            fail("UNEXPECTED_UNSIGNED_ARTIFACT", f"Unexpected/unsigned file in signed release directory: {entry.name}")

    present_bundle_names = {b.name for b in bundles}
    for req_file in sorted(canonical_files):
        req_bundle = f"{req_file}.sigstore.json"
        if req_bundle not in present_bundle_names:
            fail(
                "MISSING_SIGNATURE_BUNDLE",
                f"Required signature bundle missing for canonical artifact '{req_file}' ({req_bundle})",
            )

    synthetic_root_data = None
    if args.synthetic_trust_root:
        try:
            synthetic_root_data = json.loads(Path(args.synthetic_trust_root).read_text(encoding="utf-8"))
        except Exception as exc:
            fail("INVALID_SYNTHETIC_TRUST_ROOT", f"Failed reading synthetic trust root: {exc}")
        if not isinstance(synthetic_root_data, dict) or not synthetic_root_data.get("syntheticTestOnly"):
            fail("INVALID_SYNTHETIC_TRUST_ROOT", "Synthetic trust root must explicitly set syntheticTestOnly=true")

    cosign_bin = shutil.which("cosign") if synthetic_root_data is None else None

    verified_log_indices = []
    for bundle in bundles:
        target = Path(str(bundle).removesuffix(".sigstore.json"))
        if not target.is_file() or target.is_symlink():
            fail("BUNDLE_TARGET_MISSING", f"Signed target missing for {bundle.name}")
        target_sha = sha256_file(target)

        tlog_meta = verify_sigstore_bundle_prechecks(
            bundle_path=bundle,
            target_path=target,
            target_sha256=target_sha,
            cert_identity=args.certificate_identity,
            oidc_issuer=args.certificate_oidc_issuer,
            expected_repository=args.expected_repository or None,
            expected_workflow=args.expected_workflow or None,
            synthetic_trust_root=synthetic_root_data,
            expected_runner_environment=args.expected_runner_environment or None,
            expected_repository_visibility=args.expected_repository_visibility or None,
        )
        verified_log_indices.append(tlog_meta["log_index"])

        if synthetic_root_data is None:
            if not cosign_bin:
                fail("COSIGN_NOT_INSTALLED", "Cosign binary is required to verify real *.sigstore.json bundles")
            res = subprocess.run(
                [
                    cosign_bin,
                    "verify-blob",
                    "--bundle",
                    str(bundle),
                    "--certificate-identity",
                    args.certificate_identity,
                    "--certificate-oidc-issuer",
                    args.certificate_oidc_issuer,
                    str(target),
                ],
                capture_output=True,
                text=True,
            )
            if res.returncode != 0:
                fail("COSIGN_SIGNATURE_INVALID", f"{target.name}: {res.stderr.strip()}")

    if synthetic_root_data is not None:
        print(
            f"RELEASE_VERIFIED_SYNTHETIC_TEST_ONLY: version={manifest['version']}, "
            f"commit={manifest['git_commit'][:7]}, verified_bundles={len(bundles)}, "
            f"rekor_indices={verified_log_indices}, identity={args.certificate_identity}, "
            f"issuer={args.certificate_oidc_issuer}"
        )
    else:
        print(
            f"RELEASE_VERIFIED_SIGNED: version={manifest['version']}, "
            f"commit={manifest['git_commit'][:7]}, verified_bundles={len(bundles)}, "
            f"rekor_indices={verified_log_indices}, identity={args.certificate_identity}, "
            f"issuer={args.certificate_oidc_issuer}"
        )


if __name__ == "__main__":
    main()
