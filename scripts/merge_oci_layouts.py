#!/usr/bin/env python3
"""
FERQORA P5-14 Deterministic Single-Architecture OCI Packager & Dual-Architecture
OCI Image Index Merger (`scripts/merge_oci_layouts.py`).

Enables native per-architecture GitHub Actions runners (`ubuntu-24.04` for
`linux/amd64` and `ubuntu-24.04-arm` for `linux/arm64`) to build the five
FERQORA production images without QEMU emulation, transport one deduplicated
deterministic POSIX TAR archive per architecture, and merge them into five
strict two-platform OCI Image Layout directories accepted verbatim by the
unmodified:
  - `scripts/collect_container_supply_chain.py --strict-oci-index`
  - `scripts/generate_release_artifacts.py`
  - `scripts/verify_release_bundle.py`

Subcommands:
  - `pack-arch`: Validates all 5 single-platform OCI layouts for one target
    architecture (`linux/amd64` or `linux/arm64`), deduplicates verified blobs
    across the 5 images, and emits one deterministic USTAR archive + metadata JSON.
  - `merge`: Verifies combined archive budget (`<= 200,000,000` bytes default),
    verifies both archive SHA-256 digests, re-verifies all 10 platform images
    (manifests, configs, layers, `rootfs.diff_ids`, platform-vs-config parity,
    and `/etc/ferqora-apk-manifest.txt`), writes 5 deterministic two-platform
    OCI Image Layout directories with byte-identical original blobs/descriptors,
    and self-checks every merged output through unmodified
    `collect_container_supply_chain.inspect_oci_archive_file(..., strict_oci_index=True)`.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tarfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import collect_container_supply_chain as collector  # noqa: E402
from collect_container_supply_chain import (  # noqa: E402
    ALLOWED_CONFIG_MEDIA_TYPES,
    ALLOWED_INDEX_MEDIA_TYPES,
    ALLOWED_LAYER_MEDIA_TYPES,
    ALLOWED_MANIFEST_MEDIA_TYPES,
    PRODUCTION_IMAGES,
    SHA256_DIGEST_RE,
    OciValidationError,
    _decompress_layer_tar,
    _load_safe_oci_archive_members,
    _load_safe_oci_source,
    _normalize_safe_tar_path,
    _parse_json_object,
    _read_verified_blob,
    _validate_descriptor,
    extract_file_from_oci_layers,
    inspect_oci_archive_file,
    parse_apk_manifest_vv,
    resolve_oci_image_source,
    sha256_bytes,
)

OCI_INDEX_MEDIA_TYPE = "application/vnd.oci.image.index.v1+json"
DEFAULT_SOURCE_DATE_EPOCH = 1795651200
DEFAULT_APK_MANIFEST_PATH = "/etc/ferqora-apk-manifest.txt"
DEFAULT_MAX_PER_ARCH_BYTES = 100_000_000
DEFAULT_MAX_COMBINED_BYTES = 200_000_000
SUPPORTED_PLATFORMS = ("linux/amd64", "linux/arm64")
PACK_SCHEMA_VERSION = "ferqora-oci-arch-pack/v1"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 canonical JSON encoding (sorted keys, compact separators)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_file(path: Path) -> tuple[str, int]:
    """Stream-hash a regular file and return (hex_sha256, byte_size)."""
    if not path.is_file() or path.is_symlink():
        raise OciValidationError(
            "MISSING_OCI_ARCHIVE",
            f"Archive file missing or symlink: {path}",
        )
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest(), total


def _parse_platform(platform_str: str) -> tuple[str, str]:
    if platform_str not in SUPPORTED_PLATFORMS:
        raise OciValidationError(
            "UNEXPECTED_PLATFORM",
            f"Unsupported target platform `{platform_str}`; expected one of {SUPPORTED_PLATFORMS}",
        )
    os_name, arch = platform_str.split("/", 1)
    return os_name, arch


def _reject_unexpected_descriptor_fields(desc: dict[str, Any], context: str) -> None:
    if desc.get("artifactType") is not None:
        raise OciValidationError(
            "UNEXPECTED_OCI_DESCRIPTOR",
            f"{context}: OCI artifact descriptor (`artifactType={desc.get('artifactType')}`) forbidden",
        )
    annotations = desc.get("annotations")
    if isinstance(annotations, dict):
        if (
            "vnd.docker.reference.type" in annotations
            or "vnd.docker.reference.digest" in annotations
        ):
            raise OciValidationError(
                "UNEXPECTED_OCI_DESCRIPTOR",
                f"{context}: BuildKit attestation/reference annotation forbidden",
            )
    plat = desc.get("platform")
    if isinstance(plat, dict):
        if plat.get("os") == "unknown" or plat.get("architecture") == "unknown":
            raise OciValidationError(
                "UNEXPECTED_OCI_DESCRIPTOR",
                f"{context}: unknown platform descriptor `{plat}` forbidden",
            )


def _discover_exact_production_images(oci_dir: Path) -> dict[str, Path]:
    """
    Require exact 1:1 presence of all 5 PRODUCTION_IMAGES in `oci_dir`.
    Rejects missing images, extra/unexpected entries, symlinks, and ambiguous dir+tar pairs.
    """
    if not oci_dir.is_dir() or oci_dir.is_symlink():
        raise OciValidationError(
            "MISSING_OCI_DIRECTORY",
            f"Input OCI directory missing or symlink: {oci_dir}",
        )

    expected_names = set(PRODUCTION_IMAGES)
    seen_logical_images: dict[str, Path] = {}

    for entry in sorted(oci_dir.iterdir(), key=lambda p: p.name):
        if entry.is_symlink():
            raise OciValidationError(
                "UNSAFE_OCI_ARCHIVE_LINK",
                f"{oci_dir}: symlink entry forbidden `{entry.name}`",
            )
        if entry.name.endswith(".oci.tar") and entry.is_file():
            logical = entry.name[: -len(".oci.tar")]
        elif entry.is_dir():
            logical = entry.name
        else:
            raise OciValidationError(
                "UNEXPECTED_IMAGE",
                f"{oci_dir}: unexpected non-image entry `{entry.name}`",
            )

        if logical not in expected_names:
            raise OciValidationError(
                "UNEXPECTED_IMAGE",
                f"{oci_dir}: unexpected image entry `{entry.name}` (expected only {list(PRODUCTION_IMAGES)})",
            )
        if logical in seen_logical_images:
            raise OciValidationError(
                "DUPLICATE_IMAGE",
                f"{oci_dir}: duplicate/ambiguous source for image `{logical}`",
            )
        seen_logical_images[logical] = resolve_oci_image_source(oci_dir, logical)

    missing = [img for img in PRODUCTION_IMAGES if img not in seen_logical_images]
    if missing:
        raise OciValidationError(
            "MISSING_IMAGE",
            f"{oci_dir}: missing required production image(s): {missing}",
        )

    return {img: seen_logical_images[img] for img in PRODUCTION_IMAGES}


def inspect_single_platform_members(
    members_map: dict[str, bytes],
    image_ref: str,
    expected_platform: str,
    apk_manifest_path: str | None = DEFAULT_APK_MANIFEST_PATH,
    blob_lookup_map: dict[str, bytes] | None = None,
) -> dict[str, Any]:
    """
    Fail-closed verification of a single-platform OCI layout represented as
    `members_map` (relative paths -> raw bytes). Supports both:
      1. Direct image manifest descriptor in `index.json[0]` (standard Buildx
         single-platform `type=oci` export).
      2. Single-entry nested OCI Image Index blob referenced by `index.json[0]`.

    If `blob_lookup_map` is provided (e.g., deduplicated root `blobs/sha256/*`
    inside a packed archive), blobs are resolved from `blob_lookup_map`.
    """
    exp_os, exp_arch = _parse_platform(expected_platform)
    blobs_src = blob_lookup_map if blob_lookup_map is not None else members_map

    if "oci-layout" not in members_map:
        raise OciValidationError("INVALID_OCI_LAYOUT", f"{image_ref}: missing `oci-layout`")
    layout_obj = _parse_json_object(members_map["oci-layout"], f"{image_ref}:oci-layout")
    if layout_obj.get("imageLayoutVersion") != "1.0.0":
        raise OciValidationError(
            "INVALID_OCI_LAYOUT",
            f"{image_ref}: unsupported oci-layout version `{layout_obj.get('imageLayoutVersion')}`",
        )

    if "index.json" not in members_map:
        raise OciValidationError("INVALID_OCI_INDEX", f"{image_ref}: missing `index.json`")
    top_index = _parse_json_object(members_map["index.json"], f"{image_ref}:index.json")
    if top_index.get("schemaVersion") != 2:
        raise OciValidationError(
            "INVALID_OCI_INDEX",
            f"{image_ref}: index.json schemaVersion must be 2, got `{top_index.get('schemaVersion')}`",
        )
    if top_index.get("artifactType") is not None:
        raise OciValidationError(
            "UNEXPECTED_OCI_DESCRIPTOR",
            f"{image_ref}: index.json must not declare artifactType",
        )
    top_manifests = top_index.get("manifests")
    if not isinstance(top_manifests, list) or len(top_manifests) != 1:
        raise OciValidationError(
            "INVALID_OCI_INDEX",
            f"{image_ref}: single-platform index.json must have exactly 1 descriptor, "
            f"got {len(top_manifests) if isinstance(top_manifests, list) else 'invalid'}",
        )

    root_desc = top_manifests[0]
    root_mt, root_digest, root_size = _validate_descriptor(root_desc, f"{image_ref}:index.json[0]")
    _reject_unexpected_descriptor_fields(root_desc, f"{image_ref}:index.json[0]")

    # Unwrap either direct manifest OR 1-entry nested OCI index
    if root_mt in ALLOWED_MANIFEST_MEDIA_TYPES:
        m_desc = root_desc
        m_mt, m_digest, m_size = root_mt, root_digest, root_size
        m_ctx = f"{image_ref}:index.json[0]"
    elif root_mt in ALLOWED_INDEX_MEDIA_TYPES:
        idx_raw = _read_verified_blob(blobs_src, root_digest, root_size, f"{image_ref}:nested_index")
        idx_blob = _parse_json_object(idx_raw, f"{image_ref}:nested_index")
        if idx_blob.get("artifactType") is not None:
            raise OciValidationError(
                "UNEXPECTED_OCI_DESCRIPTOR",
                f"{image_ref}: nested OCI index blob must not declare artifactType",
            )
        if idx_blob.get("schemaVersion") != 2:
            raise OciValidationError(
                "INVALID_OCI_INDEX",
                f"{image_ref}: nested OCI index blob schemaVersion must be 2",
            )
        idx_mt = idx_blob.get("mediaType", root_mt)
        if idx_mt not in ALLOWED_INDEX_MEDIA_TYPES or idx_mt != root_mt:
            raise OciValidationError(
                "INVALID_OCI_MEDIA_TYPE",
                f"{image_ref}: nested index mediaType `{idx_mt}` != descriptor `{root_mt}`",
            )
        sub_manifests = idx_blob.get("manifests")
        if not isinstance(sub_manifests, list) or len(sub_manifests) != 1:
            raise OciValidationError(
                "UNEXPECTED_OCI_DESCRIPTOR",
                f"{image_ref}: single-platform nested OCI index must contain exactly 1 manifest descriptor, "
                f"got {len(sub_manifests) if isinstance(sub_manifests, list) else 'invalid'}",
            )
        m_desc = sub_manifests[0]
        m_ctx = f"{image_ref}:nested_index.manifests[0]"
        m_mt, m_digest, m_size = _validate_descriptor(m_desc, m_ctx)
        _reject_unexpected_descriptor_fields(m_desc, m_ctx)
        if m_mt not in ALLOWED_MANIFEST_MEDIA_TYPES:
            raise OciValidationError(
                "INVALID_OCI_MEDIA_TYPE",
                f"{m_ctx}: unsupported manifest mediaType `{m_mt}`",
            )
    else:
        raise OciValidationError(
            "INVALID_OCI_MEDIA_TYPE",
            f"{image_ref}: unsupported root descriptor mediaType `{root_mt}`",
        )

    # Check descriptor platform if present (mandatory on nested index; optional on Buildx direct single-platform)
    desc_plat = m_desc.get("platform")
    if desc_plat is not None:
        if not isinstance(desc_plat, dict):
            raise OciValidationError("MALFORMED_OCI_DESCRIPTOR", f"{m_ctx}: invalid platform object")
        d_os = desc_plat.get("os")
        d_arch = desc_plat.get("architecture")
        if d_os != exp_os or d_arch != exp_arch:
            raise OciValidationError(
                "PLATFORM_MISMATCH",
                f"{m_ctx}: descriptor platform `{d_os}/{d_arch}` != expected `{expected_platform}`",
            )
    elif root_mt in ALLOWED_INDEX_MEDIA_TYPES:
        raise OciValidationError(
            "MALFORMED_OCI_DESCRIPTOR",
            f"{m_ctx}: nested index manifest descriptor missing required platform object",
        )

    # Read & verify manifest blob
    man_raw = _read_verified_blob(blobs_src, m_digest, m_size, m_ctx)
    man_blob = _parse_json_object(man_raw, m_ctx)
    if man_blob.get("artifactType") is not None:
        raise OciValidationError(
            "UNEXPECTED_OCI_DESCRIPTOR",
            f"{m_ctx}: manifest blob must not declare artifactType",
        )
    if man_blob.get("schemaVersion") != 2:
        raise OciValidationError("MALFORMED_OCI_JSON", f"{m_ctx}: manifest schemaVersion must be 2")
    man_blob_mt = man_blob.get("mediaType", m_mt)
    if man_blob_mt not in ALLOWED_MANIFEST_MEDIA_TYPES or man_blob_mt != m_mt:
        raise OciValidationError(
            "INVALID_OCI_MEDIA_TYPE",
            f"{m_ctx}: manifest blob mediaType `{man_blob_mt}` != descriptor `{m_mt}`",
        )

    # Read & verify config blob
    cfg_mt, cfg_digest, cfg_size = _validate_descriptor(man_blob.get("config"), f"{m_ctx}:config")
    if cfg_mt not in ALLOWED_CONFIG_MEDIA_TYPES:
        raise OciValidationError(
            "INVALID_OCI_MEDIA_TYPE",
            f"{m_ctx}: unsupported config mediaType `{cfg_mt}`",
        )
    cfg_raw = _read_verified_blob(blobs_src, cfg_digest, cfg_size, f"{m_ctx}:config")
    cfg_blob = _parse_json_object(cfg_raw, f"{m_ctx}:config")

    cfg_os = cfg_blob.get("os")
    cfg_arch = cfg_blob.get("architecture")
    if cfg_os != exp_os or cfg_arch != exp_arch:
        raise OciValidationError(
            "PLATFORM_SUBSTITUTION_DETECTED",
            f"{m_ctx}: config platform `{cfg_os}/{cfg_arch}` != expected `{expected_platform}`",
        )

    layers_raw_list = man_blob.get("layers")
    if not isinstance(layers_raw_list, list) or not layers_raw_list:
        raise OciValidationError("CONFIG_MANIFEST_MISMATCH", f"{m_ctx}: manifest must contain at least 1 layer")

    rootfs = cfg_blob.get("rootfs")
    if not isinstance(rootfs, dict) or rootfs.get("type") != "layers":
        raise OciValidationError("CONFIG_MANIFEST_MISMATCH", f"{m_ctx}: config missing valid rootfs.type='layers'")
    diff_ids = rootfs.get("diff_ids")
    if not isinstance(diff_ids, list) or len(diff_ids) != len(layers_raw_list):
        raise OciValidationError(
            "CONFIG_MANIFEST_MISMATCH",
            f"{m_ctx}: layer count {len(layers_raw_list)} != rootfs.diff_ids count "
            f"{len(diff_ids) if isinstance(diff_ids, list) else 'invalid'}",
        )

    blobs: dict[str, bytes] = {}
    _put_verified_blob(blobs, m_digest.split(":", 1)[1], man_raw, f"{image_ref}:manifest")
    _put_verified_blob(blobs, cfg_digest.split(":", 1)[1], cfg_raw, f"{image_ref}:config")

    layer_digests: list[str] = []
    uncompressed_layers: list[bytes] = []
    for l_idx, l_desc in enumerate(layers_raw_list):
        l_ctx = f"{m_ctx}:layers[{l_idx}]"
        l_mt, l_digest, l_size = _validate_descriptor(l_desc, l_ctx)
        if l_mt not in ALLOWED_LAYER_MEDIA_TYPES:
            raise OciValidationError(
                "INVALID_OCI_MEDIA_TYPE",
                f"{l_ctx}: unsupported layer mediaType `{l_mt}`",
            )
        l_raw = _read_verified_blob(blobs_src, l_digest, l_size, l_ctx, missing_code="MISSING_OCI_LAYER")
        uncompressed = _decompress_layer_tar(l_raw, l_mt, l_ctx)
        actual_diff_id = f"sha256:{sha256_bytes(uncompressed)}"
        expected_diff_id = diff_ids[l_idx]
        if not isinstance(expected_diff_id, str) or actual_diff_id != expected_diff_id:
            raise OciValidationError(
                "CONFIG_MANIFEST_MISMATCH",
                f"{l_ctx}: uncompressed diff_id `{actual_diff_id}` != config rootfs.diff_ids[{l_idx}] `{expected_diff_id}`",
            )
        layer_digests.append(l_digest)
        uncompressed_layers.append(uncompressed)
        _put_verified_blob(blobs, l_digest.split(":", 1)[1], l_raw, l_ctx)

    apk_manifest_bytes: bytes | None = None
    apk_manifest_sha256: str | None = None
    apk_packages: dict[str, str] | None = None
    if apk_manifest_path is not None:
        apk_manifest_bytes = extract_file_from_oci_layers(
            uncompressed_layers, apk_manifest_path, f"{image_ref}({expected_platform})"
        )
        apk_manifest_sha256 = sha256_bytes(apk_manifest_bytes)
        apk_packages = parse_apk_manifest_vv(apk_manifest_bytes.decode("utf-8", errors="replace"))
        if not apk_packages:
            raise OciValidationError(
                "EMPTY_APK_MANIFEST",
                f"{image_ref}({expected_platform}): `{apk_manifest_path}` parsed 0 APK packages",
            )

    cfg_section = cfg_blob.get("config")
    if not isinstance(cfg_section, dict):
        raise OciValidationError("MALFORMED_OCI_JSON", f"{m_ctx}: config blob missing `config` object")

    return {
        "image": image_ref,
        "platform": expected_platform,
        "os": exp_os,
        "architecture": exp_arch,
        "manifest_media_type": m_mt,
        "manifest_digest": m_digest,
        "manifest_size": m_size,
        "config_media_type": cfg_mt,
        "config_digest": cfg_digest,
        "config_size": cfg_size,
        "layer_digests": layer_digests,
        "rootfs_diff_ids": diff_ids,
        "apk_manifest_sha256": apk_manifest_sha256,
        "apk_manifest_bytes_len": len(apk_manifest_bytes) if apk_manifest_bytes is not None else 0,
        "apk_package_count": len(apk_packages) if apk_packages is not None else 0,
        "descriptor": {
            "mediaType": m_mt,
            "digest": m_digest,
            "size": m_size,
            "platform": {"os": exp_os, "architecture": exp_arch},
        },
        "blobs": blobs,
    }


def _put_verified_blob(target: dict[str, bytes], hex_digest: str, raw: bytes, context: str) -> None:
    if not HEX64_RE.match(hex_digest):
        raise OciValidationError(
            "MALFORMED_OCI_DESCRIPTOR",
            f"{context}: invalid sha256 hex digest `{hex_digest}`",
        )
    actual_hex = sha256_bytes(raw)
    if actual_hex != hex_digest:
        raise OciValidationError(
            "OCI_DIGEST_MISMATCH",
            f"{context}: blob sha256 `{actual_hex}` != expected `{hex_digest}`",
        )
    existing = target.get(hex_digest)
    if existing is not None and existing != raw:
        raise OciValidationError(
            "DIGEST_BYTE_COLLISION",
            f"{context}: duplicate digest `sha256:{hex_digest}` with differing byte contents",
        )
    target[hex_digest] = raw


def enforce_transport_budget(
    *,
    amd64_bytes: int,
    arm64_bytes: int,
    max_per_arch_bytes: int = DEFAULT_MAX_PER_ARCH_BYTES,
    max_combined_bytes: int = DEFAULT_MAX_COMBINED_BYTES,
) -> int:
    """
    Fail-closed enforcement of both per-architecture (<= 100,000,000 B hard cap)
    and combined (<= 200,000,000 B hard cap) OCI transport budgets.
    Returns `combined_bytes` when within budget.
    """
    if max_per_arch_bytes <= 0 or max_per_arch_bytes > DEFAULT_MAX_PER_ARCH_BYTES:
        raise OciValidationError(
            "ARTIFACT_SIZE_LIMIT_EXCEEDED",
            f"Configured per-architecture ceiling {max_per_arch_bytes} bytes is outside allowed range 1..{DEFAULT_MAX_PER_ARCH_BYTES}",
        )
    if max_combined_bytes <= 0 or max_combined_bytes > DEFAULT_MAX_COMBINED_BYTES:
        raise OciValidationError(
            "ARTIFACT_SIZE_LIMIT_EXCEEDED",
            f"Configured combined ceiling {max_combined_bytes} bytes is outside allowed range 1..{DEFAULT_MAX_COMBINED_BYTES}",
        )
    if amd64_bytes <= 0 or arm64_bytes <= 0:
        raise OciValidationError(
            "OCI_SIZE_MISMATCH",
            f"Archive sizes must be positive integers (amd64={amd64_bytes}, arm64={arm64_bytes})",
        )
    combined_bytes = amd64_bytes + arm64_bytes
    if combined_bytes > max_combined_bytes:
        raise OciValidationError(
            "ARTIFACT_SIZE_LIMIT_EXCEEDED",
            f"Combined transport size {combined_bytes} bytes "
            f"(amd64={amd64_bytes}, arm64={arm64_bytes}) exceeds hard maximum {max_combined_bytes} bytes",
        )
    if amd64_bytes > max_per_arch_bytes:
        raise OciValidationError(
            "ARTIFACT_SIZE_LIMIT_EXCEEDED",
            f"linux/amd64 archive size {amd64_bytes} bytes exceeds hard per-architecture ceiling {max_per_arch_bytes} bytes",
        )
    if arm64_bytes > max_per_arch_bytes:
        raise OciValidationError(
            "ARTIFACT_SIZE_LIMIT_EXCEEDED",
            f"linux/arm64 archive size {arm64_bytes} bytes exceeds hard per-architecture ceiling {max_per_arch_bytes} bytes",
        )
    return combined_bytes


def _write_deterministic_tar(
    entries: dict[str, bytes],
    out_tar: Path,
    source_date_epoch: int,
    max_bytes: int,
) -> tuple[str, int]:
    """
    Write sorted regular-file entries into a deterministic POSIX USTAR archive
    with normalized metadata (`uid=0`, `gid=0`, `uname=""`, `gname=""`,
    `mode=0o644`, `mtime=source_date_epoch`).
    Enforces `max_bytes` (capped at `DEFAULT_MAX_PER_ARCH_BYTES = 100,000,000`)
    fail-closed before atomically committing `out_tar`.
    """
    if max_bytes <= 0 or max_bytes > DEFAULT_MAX_PER_ARCH_BYTES:
        raise OciValidationError(
            "ARTIFACT_SIZE_LIMIT_EXCEEDED",
            f"Configured per-architecture ceiling {max_bytes} bytes is outside allowed range 1..{DEFAULT_MAX_PER_ARCH_BYTES}",
        )
    out_tar.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_tar.parent / f".{out_tar.name}.tmp.{os.getpid()}"
    try:
        with tarfile.open(tmp_path, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            for rel_path in sorted(entries.keys()):
                norm = _normalize_safe_tar_path(rel_path, out_tar.name)
                if norm != rel_path or not norm:
                    raise OciValidationError(
                        "UNSAFE_OCI_ARCHIVE_PATH",
                        f"Refusing non-canonical archive entry path `{rel_path}`",
                    )
                payload = entries[rel_path]
                info = tarfile.TarInfo(name=rel_path)
                info.size = len(payload)
                info.mtime = source_date_epoch
                info.mode = 0o644
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.type = tarfile.REGTYPE
                tf.addfile(info, io.BytesIO(payload))

        tar_bytes = tmp_path.stat().st_size
        if tar_bytes > max_bytes:
            raise OciValidationError(
                "ARTIFACT_SIZE_LIMIT_EXCEEDED",
                f"Packed archive `{out_tar.name}` size {tar_bytes} bytes exceeds hard ceiling {max_bytes} bytes",
            )
        tar_sha256, hashed_bytes = sha256_file(tmp_path)
        if hashed_bytes != tar_bytes or hashed_bytes > max_bytes:
            raise OciValidationError(
                "ARTIFACT_SIZE_LIMIT_EXCEEDED",
                f"Packed archive `{out_tar.name}` size {hashed_bytes} bytes exceeds hard ceiling {max_bytes} bytes",
            )
        os.replace(tmp_path, out_tar)
        return tar_sha256, tar_bytes
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def pack_arch(
    oci_dir: Path,
    platform: str,
    out_tar: Path,
    meta_out: Path | None = None,
    max_bytes: int = DEFAULT_MAX_PER_ARCH_BYTES,
    source_date_epoch: int = DEFAULT_SOURCE_DATE_EPOCH,
    apk_manifest_path: str | None = DEFAULT_APK_MANIFEST_PATH,
) -> dict[str, Any]:
    """
    Validate all 5 single-platform OCI exports in `oci_dir` for `platform`,
    deduplicate verified blobs across all 5 images, and produce one deterministic
    TAR archive at `out_tar`.
    """
    _parse_platform(platform)
    image_sources = _discover_exact_production_images(oci_dir)

    dedup_blobs: dict[str, bytes] = {}
    images_meta: dict[str, Any] = {}
    tar_entries: dict[str, bytes] = {}
    raw_blob_bytes_before_dedup = 0

    for img in PRODUCTION_IMAGES:
        src_path = image_sources[img]
        members_map, _source_kind = _load_safe_oci_source(src_path)
        info = inspect_single_platform_members(
            members_map=members_map,
            image_ref=img,
            expected_platform=platform,
            apk_manifest_path=apk_manifest_path,
        )

        for hex_digest, blob_bytes in sorted(info["blobs"].items()):
            raw_blob_bytes_before_dedup += len(blob_bytes)
            _put_verified_blob(dedup_blobs, hex_digest, blob_bytes, f"{img}:blobs/sha256/{hex_digest}")

        # Emit canonical per-image oci-layout and single-platform index.json
        img_layout = canonical_json_bytes({"imageLayoutVersion": "1.0.0"}) + b"\n"
        img_index = canonical_json_bytes(
            {
                "schemaVersion": 2,
                "mediaType": OCI_INDEX_MEDIA_TYPE,
                "manifests": [info["descriptor"]],
            }
        ) + b"\n"
        tar_entries[f"images/{img}/oci-layout"] = img_layout
        tar_entries[f"images/{img}/index.json"] = img_index

        images_meta[img] = {
            "platform": platform,
            "manifest_media_type": info["manifest_media_type"],
            "manifest_digest": info["manifest_digest"],
            "manifest_size": info["manifest_size"],
            "config_media_type": info["config_media_type"],
            "config_digest": info["config_digest"],
            "config_size": info["config_size"],
            "layer_digests": info["layer_digests"],
            "rootfs_diff_ids": info["rootfs_diff_ids"],
            "apk_manifest_sha256": info["apk_manifest_sha256"],
            "apk_manifest_bytes_len": info["apk_manifest_bytes_len"],
            "apk_package_count": info["apk_package_count"],
        }

    dedup_blob_bytes = 0
    for hex_digest, blob_bytes in sorted(dedup_blobs.items()):
        tar_entries[f"blobs/sha256/{hex_digest}"] = blob_bytes
        dedup_blob_bytes += len(blob_bytes)

    pack_manifest = {
        "schema_version": PACK_SCHEMA_VERSION,
        "platform": platform,
        "source_date_epoch": source_date_epoch,
        "image_count": len(PRODUCTION_IMAGES),
        "images": images_meta,
        "deduplication": {
            "unique_blob_count": len(dedup_blobs),
            "raw_blob_bytes_before_dedup": raw_blob_bytes_before_dedup,
            "deduplicated_blob_bytes": dedup_blob_bytes,
            "saved_bytes": raw_blob_bytes_before_dedup - dedup_blob_bytes,
        },
    }
    tar_entries["pack-manifest.json"] = canonical_json_bytes(pack_manifest) + b"\n"

    tar_sha256, tar_bytes = _write_deterministic_tar(
        entries=tar_entries,
        out_tar=out_tar,
        source_date_epoch=source_date_epoch,
        max_bytes=max_bytes,
    )

    result = {
        "schema_version": PACK_SCHEMA_VERSION,
        "platform": platform,
        "tar_filename": out_tar.name,
        "tar_bytes": tar_bytes,
        "tar_sha256": tar_sha256,
        "max_bytes": max_bytes,
        "source_date_epoch": source_date_epoch,
        "image_count": len(PRODUCTION_IMAGES),
        "deduplication": pack_manifest["deduplication"],
        "images": images_meta,
    }
    if meta_out is not None:
        meta_out.parent.mkdir(parents=True, exist_ok=True)
        meta_out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result


def _load_and_verify_packed_arch_tar(
    tar_path: Path,
    expected_platform: str,
    expected_sha256: str | None = None,
    meta_path: Path | None = None,
    apk_manifest_path: str | None = DEFAULT_APK_MANIFEST_PATH,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """
    Fail-closed load and full cryptographic verification of one packed single-arch
    TAR archive produced by `pack-arch`.
    """
    _parse_platform(expected_platform)
    actual_sha256, actual_bytes = sha256_file(tar_path)

    if meta_path is not None:
        if not meta_path.is_file() or meta_path.is_symlink():
            raise OciValidationError("MISSING_OCI_ARCHIVE", f"Metadata file missing or symlink: {meta_path}")
        meta_obj = _parse_json_object(meta_path.read_bytes(), meta_path.name)
        meta_sha = meta_obj.get("tar_sha256")
        meta_plat = meta_obj.get("platform")
        meta_bytes = meta_obj.get("tar_bytes")
        if meta_plat != expected_platform:
            raise OciValidationError(
                "PLATFORM_MISMATCH",
                f"{meta_path.name}: metadata platform `{meta_plat}` != expected `{expected_platform}`",
            )
        if not isinstance(meta_sha, str) or not HEX64_RE.match(meta_sha):
            raise OciValidationError(
                "ARCHIVE_SHA256_MISMATCH",
                f"{meta_path.name}: invalid tar_sha256 `{meta_sha}`",
            )
        if meta_sha != actual_sha256:
            raise OciValidationError(
                "ARCHIVE_SHA256_MISMATCH",
                f"{tar_path.name}: actual sha256 `{actual_sha256}` != metadata `{meta_sha}`",
            )
        if meta_bytes != actual_bytes:
            raise OciValidationError(
                "OCI_SIZE_MISMATCH",
                f"{tar_path.name}: actual bytes {actual_bytes} != metadata {meta_bytes}",
            )

    if expected_sha256 is not None:
        norm_expected = expected_sha256.removeprefix("sha256:").strip().lower()
        if not HEX64_RE.match(norm_expected):
            raise OciValidationError(
                "ARCHIVE_SHA256_MISMATCH",
                f"{tar_path.name}: invalid expected sha256 format `{expected_sha256}`",
            )
        if actual_sha256 != norm_expected:
            raise OciValidationError(
                "ARCHIVE_SHA256_MISMATCH",
                f"{tar_path.name}: actual sha256 `{actual_sha256}` != expected `{norm_expected}`",
            )

    members = _load_safe_oci_archive_members(tar_path)
    if "pack-manifest.json" not in members:
        raise OciValidationError(
            "MALFORMED_OCI_ARCHIVE",
            f"{tar_path.name}: missing required `pack-manifest.json`",
        )
    pack_man = _parse_json_object(members["pack-manifest.json"], f"{tar_path.name}:pack-manifest.json")
    if pack_man.get("schema_version") != PACK_SCHEMA_VERSION:
        raise OciValidationError(
            "MALFORMED_OCI_ARCHIVE",
            f"{tar_path.name}: unsupported pack-manifest schema_version `{pack_man.get('schema_version')}`",
        )
    if pack_man.get("platform") != expected_platform:
        raise OciValidationError(
            "PLATFORM_MISMATCH",
            f"{tar_path.name}: archive platform `{pack_man.get('platform')}` != expected `{expected_platform}`",
        )

    man_images = pack_man.get("images")
    if not isinstance(man_images, dict):
        raise OciValidationError(
            "MALFORMED_OCI_ARCHIVE",
            f"{tar_path.name}: pack-manifest.json missing `images` mapping",
        )
    if set(man_images.keys()) != set(PRODUCTION_IMAGES):
        missing = sorted(set(PRODUCTION_IMAGES) - set(man_images.keys()))
        extra = sorted(set(man_images.keys()) - set(PRODUCTION_IMAGES))
        code = "MISSING_IMAGE" if missing else "UNEXPECTED_IMAGE"
        raise OciValidationError(
            code,
            f"{tar_path.name}: pack-manifest images mismatch (missing={missing}, extra={extra})",
        )

    # Verify archive structure has no unexpected top-level files or extra images
    blob_members: dict[str, bytes] = {}
    image_dirs_seen: set[str] = set()
    for m_path, m_bytes in members.items():
        if m_path == "pack-manifest.json":
            continue
        if m_path.startswith("blobs/sha256/"):
            hex_part = m_path[len("blobs/sha256/") :]
            if "/" in hex_part or not HEX64_RE.match(hex_part):
                raise OciValidationError(
                    "MALFORMED_OCI_ARCHIVE",
                    f"{tar_path.name}: invalid blob path `{m_path}`",
                )
            actual_blob_hex = sha256_bytes(m_bytes)
            if actual_blob_hex != hex_part:
                raise OciValidationError(
                    "OCI_DIGEST_MISMATCH",
                    f"{tar_path.name}: blob `{m_path}` actual sha256 `{actual_blob_hex}` != filename `{hex_part}`",
                )
            blob_members[m_path] = m_bytes
        elif m_path.startswith("images/"):
            parts = m_path.split("/")
            if len(parts) != 3 or parts[2] not in ("oci-layout", "index.json"):
                raise OciValidationError(
                    "MALFORMED_OCI_ARCHIVE",
                    f"{tar_path.name}: unexpected image entry `{m_path}`",
                )
            image_dirs_seen.add(parts[1])
        else:
            raise OciValidationError(
                "MALFORMED_OCI_ARCHIVE",
                f"{tar_path.name}: unexpected archive entry `{m_path}`",
            )

    if image_dirs_seen != set(PRODUCTION_IMAGES):
        missing = sorted(set(PRODUCTION_IMAGES) - image_dirs_seen)
        extra = sorted(image_dirs_seen - set(PRODUCTION_IMAGES))
        code = "MISSING_IMAGE" if missing else "UNEXPECTED_IMAGE"
        raise OciValidationError(
            code,
            f"{tar_path.name}: archive image directories mismatch (missing={missing}, extra={extra})",
        )

    verified_images: dict[str, dict[str, Any]] = {}
    for img in PRODUCTION_IMAGES:
        layout_key = f"images/{img}/oci-layout"
        index_key = f"images/{img}/index.json"
        if layout_key not in members or index_key not in members:
            raise OciValidationError(
                "INVALID_OCI_LAYOUT",
                f"{tar_path.name}: image `{img}` missing oci-layout or index.json",
            )
        img_members = {
            "oci-layout": members[layout_key],
            "index.json": members[index_key],
        }
        info = inspect_single_platform_members(
            members_map=img_members,
            image_ref=img,
            expected_platform=expected_platform,
            apk_manifest_path=apk_manifest_path,
            blob_lookup_map=blob_members,
        )
        # Cross-check against pack-manifest.json claims
        claimed = man_images[img]
        if not isinstance(claimed, dict):
            raise OciValidationError("MALFORMED_OCI_ARCHIVE", f"{tar_path.name}: invalid pack-manifest entry for `{img}`")
        for field in ("manifest_digest", "config_digest", "apk_manifest_sha256"):
            if claimed.get(field) != info[field]:
                raise OciValidationError(
                    "OCI_DIGEST_MISMATCH",
                    f"{tar_path.name}:{img}: pack-manifest `{field}` ({claimed.get(field)}) != verified ({info[field]})",
                )
        if claimed.get("layer_digests") != info["layer_digests"]:
            raise OciValidationError(
                "OCI_DIGEST_MISMATCH",
                f"{tar_path.name}:{img}: pack-manifest layer_digests mismatch",
            )
        verified_images[img] = info

    archive_meta = {
        "tar_filename": tar_path.name,
        "tar_bytes": actual_bytes,
        "tar_sha256": actual_sha256,
        "platform": expected_platform,
        "unique_blob_count": len(blob_members),
    }
    return verified_images, archive_meta


def merge_arch_tars(
    amd64_tar: Path,
    arm64_tar: Path,
    out_dir: Path,
    expected_amd64_sha256: str | None = None,
    expected_arm64_sha256: str | None = None,
    amd64_meta: Path | None = None,
    arm64_meta: Path | None = None,
    max_per_arch_bytes: int = DEFAULT_MAX_PER_ARCH_BYTES,
    max_combined_bytes: int = DEFAULT_MAX_COMBINED_BYTES,
    summary_out: Path | None = None,
    apk_manifest_path: str | None = DEFAULT_APK_MANIFEST_PATH,
) -> dict[str, Any]:
    """
    Fail-closed merge of verified `linux/amd64` and `linux/arm64` packed OCI TAR
    archives into 5 deterministic two-platform OCI Image Layout directories under
    `out_dir/<image>/`.
    """
    # Step 1: Budget enforcement BEFORE reading/unpacking archive payloads
    for p in (amd64_tar, arm64_tar):
        if not p.is_file() or p.is_symlink():
            raise OciValidationError("MISSING_OCI_ARCHIVE", f"Archive file missing or symlink: {p}")
    amd64_stat_bytes = amd64_tar.stat().st_size
    arm64_stat_bytes = arm64_tar.stat().st_size
    enforce_transport_budget(
        amd64_bytes=amd64_stat_bytes,
        arm64_bytes=arm64_stat_bytes,
        max_per_arch_bytes=max_per_arch_bytes,
        max_combined_bytes=max_combined_bytes,
    )
    amd64_sha, amd64_bytes = sha256_file(amd64_tar)
    arm64_sha, arm64_bytes = sha256_file(arm64_tar)
    combined_bytes = enforce_transport_budget(
        amd64_bytes=amd64_bytes,
        arm64_bytes=arm64_bytes,
        max_per_arch_bytes=max_per_arch_bytes,
        max_combined_bytes=max_combined_bytes,
    )

    # Step 2: Cryptographically verify both architecture archives end-to-end
    amd64_images, amd64_info = _load_and_verify_packed_arch_tar(
        tar_path=amd64_tar,
        expected_platform="linux/amd64",
        expected_sha256=expected_amd64_sha256,
        meta_path=amd64_meta,
        apk_manifest_path=apk_manifest_path,
    )
    arm64_images, arm64_info = _load_and_verify_packed_arch_tar(
        tar_path=arm64_tar,
        expected_platform="linux/arm64",
        expected_sha256=expected_arm64_sha256,
        meta_path=arm64_meta,
        apk_manifest_path=apk_manifest_path,
    )

    # Step 3: Refuse symlink out_dir and prepare clean target directories
    if out_dir.is_symlink():
        raise OciValidationError("UNSAFE_OCI_ARCHIVE_LINK", f"Output directory must not be a symlink: {out_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)

    merged_summary_images: dict[str, Any] = {}

    for img in PRODUCTION_IMAGES:
        a64 = amd64_images[img]
        r64 = arm64_images[img]

        if a64["manifest_digest"] == r64["manifest_digest"]:
            raise OciValidationError(
                "DUPLICATE_MANIFEST_DIGEST",
                f"{img}: amd64 and arm64 share identical manifest digest `{a64['manifest_digest']}`",
            )

        # Combine verified blobs byte-for-byte with collision detection
        merged_blobs: dict[str, bytes] = {}
        for src_label, plat_info in (("linux/amd64", a64), ("linux/arm64", r64)):
            for hex_digest, blob_bytes in sorted(plat_info["blobs"].items()):
                _put_verified_blob(merged_blobs, hex_digest, blob_bytes, f"{img}({src_label})")

        # Build canonical deterministic two-platform OCI Image Index blob
        index_blob_obj = {
            "schemaVersion": 2,
            "mediaType": OCI_INDEX_MEDIA_TYPE,
            "manifests": [
                {
                    "mediaType": a64["manifest_media_type"],
                    "digest": a64["manifest_digest"],
                    "size": a64["manifest_size"],
                    "platform": {"architecture": "amd64", "os": "linux"},
                },
                {
                    "mediaType": r64["manifest_media_type"],
                    "digest": r64["manifest_digest"],
                    "size": r64["manifest_size"],
                    "platform": {"architecture": "arm64", "os": "linux"},
                },
            ],
        }
        index_blob_bytes = canonical_json_bytes(index_blob_obj)
        index_blob_hex = sha256_bytes(index_blob_bytes)
        index_digest = f"sha256:{index_blob_hex}"
        _put_verified_blob(merged_blobs, index_blob_hex, index_blob_bytes, f"{img}:index_blob")

        root_index_obj = {
            "schemaVersion": 2,
            "mediaType": OCI_INDEX_MEDIA_TYPE,
            "manifests": [
                {
                    "mediaType": OCI_INDEX_MEDIA_TYPE,
                    "digest": index_digest,
                    "size": len(index_blob_bytes),
                }
            ],
        }
        root_index_bytes = canonical_json_bytes(root_index_obj)
        oci_layout_bytes = canonical_json_bytes({"imageLayoutVersion": "1.0.0"})

        # Stage into sibling temp directory, verify strictly, then atomically place at `<out_dir>/<img >`
        img_target = out_dir / img
        if img_target.is_symlink():
            raise OciValidationError("UNSAFE_OCI_ARCHIVE_LINK", f"Refusing symlink target `{img_target}`")
        stage_dir = out_dir / f".{img}.merge-stage.{os.getpid()}"
        if stage_dir.exists():
            shutil.rmtree(stage_dir)
        try:
            blobs_dir = stage_dir / "blobs" / "sha256"
            blobs_dir.mkdir(parents=True, exist_ok=True)
            (stage_dir / "oci-layout").write_bytes(oci_layout_bytes)
            (stage_dir / "index.json").write_bytes(root_index_bytes)
            for hex_digest in sorted(merged_blobs.keys()):
                (blobs_dir / hex_digest).write_bytes(merged_blobs[hex_digest])

            # Defense-in-depth self-check using unmodified strict collector!
            strict_check = inspect_oci_archive_file(
                source_path=stage_dir,
                image_ref=img,
                expected_platforms=list(SUPPORTED_PLATFORMS),
                apk_manifest_path=apk_manifest_path,
                include_verified_blobs=False,
                strict_oci_index=True,
            )
            assert strict_check["index_digest"] == index_digest
            assert strict_check["platforms"]["linux/amd64"]["digest"] == a64["manifest_digest"]
            assert strict_check["platforms"]["linux/arm64"]["digest"] == r64["manifest_digest"]
            assert strict_check["platforms"]["linux/amd64"]["config_digest"] == a64["config_digest"]
            assert strict_check["platforms"]["linux/arm64"]["config_digest"] == r64["config_digest"]

            if img_target.exists():
                shutil.rmtree(img_target)
            os.replace(stage_dir, img_target)
        except Exception:
            if stage_dir.exists():
                shutil.rmtree(stage_dir)
            raise

        merged_summary_images[img] = {
            "index_digest": index_digest,
            "index_size_bytes": len(index_blob_bytes),
            "platforms": {
                "linux/amd64": {
                    "manifest_digest": a64["manifest_digest"],
                    "manifest_size": a64["manifest_size"],
                    "config_digest": a64["config_digest"],
                    "layer_digests": a64["layer_digests"],
                    "apk_manifest_sha256": a64["apk_manifest_sha256"],
                    "apk_package_count": a64["apk_package_count"],
                },
                "linux/arm64": {
                    "manifest_digest": r64["manifest_digest"],
                    "manifest_size": r64["manifest_size"],
                    "config_digest": r64["config_digest"],
                    "layer_digests": r64["layer_digests"],
                    "apk_manifest_sha256": r64["apk_manifest_sha256"],
                    "apk_package_count": r64["apk_package_count"],
                },
            },
        }

    summary = {
        "schema_version": "ferqora-oci-dual-arch-merge/v1",
        "strict_oci_index_verified": True,
        "image_count": len(PRODUCTION_IMAGES),
        "platform_count": len(PRODUCTION_IMAGES) * len(SUPPORTED_PLATFORMS),
        "transport": {
            "amd64": amd64_info,
            "arm64": arm64_info,
            "combined_bytes": combined_bytes,
            "max_per_arch_bytes": max_per_arch_bytes,
            "max_combined_bytes": max_combined_bytes,
            "budget_utilization_pct": round((combined_bytes / max_combined_bytes) * 100.0, 2)
            if max_combined_bytes > 0
            else 0.0,
        },
        "images": merged_summary_images,
    }
    if summary_out is not None:
        summary_out.parent.mkdir(parents=True, exist_ok=True)
        summary_out.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic single-arch OCI packager and dual-arch OCI Image Index merger."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_pack = subparsers.add_parser("pack-arch", help="Pack 5 verified single-platform OCI exports into one deterministic TAR")
    p_pack.add_argument("--oci-dir", required=True, type=Path, help="Directory containing exact 5 single-platform OCI layouts")
    p_pack.add_argument("--platform", required=True, choices=SUPPORTED_PLATFORMS, help="Expected target platform")
    p_pack.add_argument("--out-tar", required=True, type=Path, help="Output deterministic POSIX TAR path")
    p_pack.add_argument("--meta-out", type=Path, default=None, help="Optional JSON metadata output path")
    p_pack.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_PER_ARCH_BYTES, help="Hard max archive size in bytes")
    p_pack.add_argument("--source-date-epoch", type=int, default=DEFAULT_SOURCE_DATE_EPOCH, help="Deterministic TAR mtime epoch")
    p_pack.add_argument("--apk-manifest-path", default=DEFAULT_APK_MANIFEST_PATH, help="Expected in-image APK manifest path")

    p_merge = subparsers.add_parser("merge", help="Verify and merge amd64 + arm64 TARs into 5 strict two-platform OCI layouts")
    p_merge.add_argument("--amd64-tar", required=True, type=Path, help="Packed linux/amd64 TAR archive")
    p_merge.add_argument("--arm64-tar", required=True, type=Path, help="Packed linux/arm64 TAR archive")
    p_merge.add_argument("--out-dir", required=True, type=Path, help="Output directory for 5 merged OCI layout directories")
    p_merge.add_argument("--expected-amd64-sha256", default=None, help="Expected SHA-256 hex digest of amd64 TAR")
    p_merge.add_argument("--expected-arm64-sha256", default=None, help="Expected SHA-256 hex digest of arm64 TAR")
    p_merge.add_argument("--amd64-meta", type=Path, default=None, help="Optional amd64 pack-arch metadata JSON")
    p_merge.add_argument("--arm64-meta", type=Path, default=None, help="Optional arm64 pack-arch metadata JSON")
    p_merge.add_argument("--max-per-arch-bytes", type=int, default=DEFAULT_MAX_PER_ARCH_BYTES, help="Hard per-architecture byte ceiling (<= 100,000,000)")
    p_merge.add_argument("--max-combined-bytes", type=int, default=DEFAULT_MAX_COMBINED_BYTES, help="Hard combined byte ceiling (<= 200,000,000)")
    p_merge.add_argument("--summary-out", type=Path, default=None, help="Optional merged summary JSON output path")
    p_merge.add_argument("--apk-manifest-path", default=DEFAULT_APK_MANIFEST_PATH, help="Expected in-image APK manifest path")

    args = parser.parse_args(argv)
    try:
        if args.command == "pack-arch":
            result = pack_arch(
                oci_dir=args.oci_dir,
                platform=args.platform,
                out_tar=args.out_tar,
                meta_out=args.meta_out,
                max_bytes=args.max_bytes,
                source_date_epoch=args.source_date_epoch,
                apk_manifest_path=args.apk_manifest_path,
            )
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0

        if args.command == "merge":
            result = merge_arch_tars(
                amd64_tar=args.amd64_tar,
                arm64_tar=args.arm64_tar,
                out_dir=args.out_dir,
                expected_amd64_sha256=args.expected_amd64_sha256,
                expected_arm64_sha256=args.expected_arm64_sha256,
                amd64_meta=args.amd64_meta,
                arm64_meta=args.arm64_meta,
                max_per_arch_bytes=args.max_per_arch_bytes,
                max_combined_bytes=args.max_combined_bytes,
                summary_out=args.summary_out,
                apk_manifest_path=args.apk_manifest_path,
            )
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0
    except OciValidationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
