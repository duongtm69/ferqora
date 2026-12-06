#!/usr/bin/env python3
"""
FERQORA P5-13A / P5-13B-A5-R3-R1 Container Supply-Chain Collector, Multi-Arch OCI Layout
Inspector & Per-Platform Pinned Trivy Runner (`scripts/collect_container_supply_chain.py`).

Verified Architecture (P5-13B-A5-R3-R1 — grounded in `aquasecurity/trivy@v0.76.2/pkg/fanal/image/oci.go`
and Docker Buildx OCI exporter docs):
  - Preferred Buildx export: `--output type=oci,tar=false,dest=<oci-dir>/<image>` (OCI Image Layout
    directory), consumed via `--oci-dir <oci-dir>`. Also supports safe fail-closed materialization
    of existing `<image>.oci.tar` archives in `--oci-dir` without ever passing an OCI `.tar` path
    directly to `trivy image --input`.
  - Validates archive/directory safety (no path traversal, no symlinks/hardlinks/special files,
    no duplicate member paths), `oci-layout` v1.0.0, OCI Image Index media types & digest, exact
    platform coverage (`linux/amd64`, `linux/arm64`), manifest/config/layer digests, uncompressed
    `rootfs.diff_ids`, platform-vs-config parity (anti-substitution), runtime `User` and
    `Entrypoint`, and deterministic multi-arch `/etc/ferqora-apk-manifest.txt` layer replay.
  - Because `trivy@v0.76.2` (`pkg/fanal/image/oci.go:getOCIImage`) opens OCI layouts as directories
    via `layout.FromPath` and unconditionally selects only the first manifest in a child index,
    this collector materializes dedicated, digest-verified single-platform OCI layout directories
    (`linux/amd64` and `linux/arm64` separately) referencing the exact unmodified original
    manifest, config, and layer blobs — producing `5 images × 2 platforms = 10` independently
    verified Trivy scans with independent `CRITICAL,HIGH` gating.

Emits deterministic JSON & checksum artifacts compatible with `generate_release_artifacts.py`
and `verify_release_bundle.py`:
  - container-image-digests.txt
  - container-image-manifest.json
  - apk-package-manifests.json
  - trivy-provenance.json
  - optional reproducibility comparison report JSON (`--repro-report-out`)
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import posixpath
import re
import subprocess
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
LOCKFILE_PATH = ROOT / "deploy" / "compose" / "base-images.lock.json"
PRODUCTION_IMAGES = (
    "ferqora-api",
    "ferqora-worker",
    "ferqora-admin",
    "ferqora-storefront",
    "ferqora-proxy",
)

SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

ALLOWED_INDEX_MEDIA_TYPES = frozenset(
    {
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
    }
)
ALLOWED_MANIFEST_MEDIA_TYPES = frozenset(
    {
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    }
)
ALLOWED_CONFIG_MEDIA_TYPES = frozenset(
    {
        "application/vnd.oci.image.config.v1+json",
        "application/vnd.docker.container.image.v1+json",
    }
)
ALLOWED_LAYER_MEDIA_TYPES = frozenset(
    {
        "application/vnd.oci.image.layer.v1.tar",
        "application/vnd.oci.image.layer.v1.tar+gzip",
        "application/vnd.docker.image.rootfs.diff.tar",
        "application/vnd.docker.image.rootfs.diff.tar.gzip",
    }
)


class OciValidationError(ValueError):
    """Fail-closed structured error for OCI layout, archive, and scanner inspection."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"[{code}] {message}")


def run(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(cmd, cwd=str(ROOT), text=True, capture_output=True)
    if check and res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_apk_manifest_vv(raw_text: str) -> dict[str, str]:
    """Parse `apk info -vv | sort` lines like `musl-1.2.6-r3 - the musl c library ...`."""
    pkgs: dict[str, str] = {}
    for line in raw_text.splitlines():
        s = line.strip()
        if not s:
            continue
        nv = s.split(" - ", 1)[0].strip()
        parts = nv.rsplit("-", 2)
        if len(parts) == 3 and parts[2].startswith("r"):
            name = parts[0]
            ver = f"{parts[1]}-{parts[2]}"
            pkgs[name] = ver
    return dict(sorted(pkgs.items()))


def _normalize_safe_tar_path(raw_name: str, context: str) -> str:
    if "\x00" in raw_name or "\\" in raw_name:
        raise OciValidationError("UNSAFE_OCI_ARCHIVE_PATH", f"{context}: invalid characters in member path `{raw_name}`")
    if raw_name.startswith("/"):
        raise OciValidationError("UNSAFE_OCI_ARCHIVE_PATH", f"{context}: absolute path forbidden `{raw_name}`")
    parts = [p for p in raw_name.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise OciValidationError("UNSAFE_OCI_ARCHIVE_PATH", f"{context}: path traversal forbidden `{raw_name}`")
    return "/".join(parts)


def _load_safe_oci_archive_members(tar_path: Path) -> dict[str, bytes]:
    """
    Safely read all regular files from an OCI layout tar archive.
    Rejects symlinks, hardlinks, device/FIFO nodes, traversal/absolute paths, and duplicate paths.
    """
    if not tar_path.is_file() or tar_path.is_symlink():
        raise OciValidationError("MISSING_OCI_ARCHIVE", f"OCI archive missing or symlink: {tar_path}")

    members_map: dict[str, bytes] = {}
    seen_all_paths: set[str] = set()
    try:
        with tarfile.open(tar_path, "r:*") as tf:
            for member in tf.getmembers():
                if member.issym() or member.islnk():
                    raise OciValidationError(
                        "UNSAFE_OCI_ARCHIVE_LINK",
                        f"{tar_path.name}: symlink/hardlink member forbidden `{member.name}`",
                    )
                if not (member.isfile() or member.isdir()):
                    raise OciValidationError(
                        "UNSAFE_OCI_ARCHIVE_MEMBER",
                        f"{tar_path.name}: unsupported tar member type `{member.name}`",
                    )
                norm = _normalize_safe_tar_path(member.name, tar_path.name)
                if not norm:
                    continue
                if norm in seen_all_paths:
                    raise OciValidationError(
                        "DUPLICATE_OCI_ARCHIVE_PATH",
                        f"{tar_path.name}: duplicate tar member path `{norm}`",
                    )
                seen_all_paths.add(norm)
                if member.isfile():
                    fh = tf.extractfile(member)
                    if fh is None:
                        raise OciValidationError(
                            "MALFORMED_OCI_ARCHIVE",
                            f"{tar_path.name}: failed to read file member `{norm}`",
                        )
                    members_map[norm] = fh.read()
    except OciValidationError:
        raise
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise OciValidationError("MALFORMED_OCI_ARCHIVE", f"{tar_path.name}: unreadable tar archive: {exc}") from exc

    return members_map


def _load_safe_oci_directory_members(oci_dir: Path) -> dict[str, bytes]:
    """
    Safely read all regular files from an OCI Image Layout directory (`type=oci,tar=false`).
    Rejects symlinks, special files, and any path escaping the layout root.
    """
    if not oci_dir.is_dir() or oci_dir.is_symlink():
        raise OciValidationError("MISSING_OCI_DIRECTORY", f"OCI directory missing or symlink: {oci_dir}")

    root_resolved = oci_dir.resolve()
    members_map: dict[str, bytes] = {}

    for dirpath, dirnames, filenames in os.walk(oci_dir, followlinks=False):
        cur_dir = Path(dirpath)
        for dname in dirnames:
            dp = cur_dir / dname
            if dp.is_symlink():
                raise OciValidationError(
                    "UNSAFE_OCI_ARCHIVE_LINK",
                    f"{oci_dir.name}: symlink directory forbidden `{dp.relative_to(oci_dir)}`",
                )
        for fname in filenames:
            fp = cur_dir / fname
            if fp.is_symlink():
                raise OciValidationError(
                    "UNSAFE_OCI_ARCHIVE_LINK",
                    f"{oci_dir.name}: symlink file forbidden `{fp.relative_to(oci_dir)}`",
                )
            if not fp.is_file():
                raise OciValidationError(
                    "UNSAFE_OCI_ARCHIVE_MEMBER",
                    f"{oci_dir.name}: non-regular file forbidden `{fp.relative_to(oci_dir)}`",
                )
            resolved = fp.resolve()
            if root_resolved not in resolved.parents:
                raise OciValidationError(
                    "UNSAFE_OCI_ARCHIVE_PATH",
                    f"{oci_dir.name}: path escape detected `{fp}`",
                )
            rel_posix = fp.relative_to(oci_dir).as_posix()
            norm = _normalize_safe_tar_path(rel_posix, oci_dir.name)
            if norm in members_map:
                raise OciValidationError(
                    "DUPLICATE_OCI_ARCHIVE_PATH",
                    f"{oci_dir.name}: duplicate normalized path `{norm}`",
                )
            members_map[norm] = fp.read_bytes()

    return members_map


def _load_safe_oci_source(source_path: Path) -> tuple[dict[str, bytes], str]:
    """Load an OCI layout from either a validated directory (`type=oci,tar=false`) or `.oci.tar`."""
    if source_path.is_symlink():
        raise OciValidationError("UNSAFE_OCI_ARCHIVE_LINK", f"OCI source path must not be a symlink: {source_path}")
    if source_path.is_dir():
        return _load_safe_oci_directory_members(source_path), "oci_layout_directory"
    if source_path.is_file():
        return _load_safe_oci_archive_members(source_path), "oci_tar_archive"
    raise OciValidationError("MISSING_OCI_ARCHIVE", f"OCI layout directory or archive not found: {source_path}")


def resolve_oci_image_source(oci_dir: Path, img_name: str) -> Path:
    """
    Resolve explicit OCI layout input for `img_name` inside `oci_dir`.
    Prefers direct OCI Image Layout directory (`<oci_dir>/<img_name>/` from `type=oci,tar=false`);
    falls back to `<oci_dir>/<img_name>.oci.tar` ONLY if directory is absent.
    Rejects ambiguity if both exist simultaneously.
    """
    dir_cand = oci_dir / img_name
    tar_cand = oci_dir / f"{img_name}.oci.tar"
    if dir_cand.exists() and tar_cand.exists():
        raise OciValidationError(
            "AMBIGUOUS_OCI_SOURCE",
            f"{img_name}: both OCI directory `{dir_cand.name}` and tarball `{tar_cand.name}` exist in `{oci_dir}`",
        )
    if dir_cand.exists():
        return dir_cand
    if tar_cand.exists():
        return tar_cand
    raise OciValidationError(
        "MISSING_OCI_ARCHIVE",
        f"{img_name}: neither OCI directory `{dir_cand}` nor archive `{tar_cand}` exists",
    )


def _validate_descriptor(desc: Any, context: str) -> tuple[str, str, int]:
    if not isinstance(desc, dict):
        raise OciValidationError("MALFORMED_OCI_DESCRIPTOR", f"{context}: descriptor must be an object")
    media_type = desc.get("mediaType")
    digest = desc.get("digest")
    size = desc.get("size")
    if not isinstance(media_type, str) or not media_type:
        raise OciValidationError("MALFORMED_OCI_DESCRIPTOR", f"{context}: missing or invalid mediaType")
    if not isinstance(digest, str) or not SHA256_DIGEST_RE.match(digest):
        raise OciValidationError("MALFORMED_OCI_DESCRIPTOR", f"{context}: invalid sha256 digest `{digest}`")
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        raise OciValidationError("MALFORMED_OCI_DESCRIPTOR", f"{context}: invalid descriptor size `{size}`")
    return media_type, digest, size


def _read_verified_blob(
    members_map: dict[str, bytes],
    digest: str,
    expected_size: int,
    context: str,
    missing_code: str = "MISSING_OCI_BLOB",
) -> bytes:
    hex_digest = digest.split(":", 1)[1]
    blob_path = f"blobs/sha256/{hex_digest}"
    if blob_path not in members_map:
        raise OciValidationError(missing_code, f"{context}: referenced blob `{blob_path}` missing from OCI layout")
    raw = members_map[blob_path]
    if len(raw) != expected_size:
        raise OciValidationError(
            "OCI_SIZE_MISMATCH",
            f"{context}: blob `{blob_path}` length {len(raw)} != descriptor size {expected_size}",
        )
    actual_digest = f"sha256:{sha256_bytes(raw)}"
    if actual_digest != digest:
        raise OciValidationError(
            "OCI_DIGEST_MISMATCH",
            f"{context}: blob `{blob_path}` actual digest `{actual_digest}` != expected `{digest}`",
        )
    return raw


def _parse_json_object(raw: bytes, context: str) -> dict[str, Any]:
    try:
        obj = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise OciValidationError("MALFORMED_OCI_JSON", f"{context}: invalid JSON: {exc}") from exc
    if not isinstance(obj, dict):
        raise OciValidationError("MALFORMED_OCI_JSON", f"{context}: JSON root must be an object")
    return obj


def _decompress_layer_tar(raw_layer: bytes, media_type: str, context: str) -> bytes:
    if media_type.endswith("+gzip") or media_type.endswith(".gzip"):
        try:
            return gzip.decompress(raw_layer)
        except Exception as exc:
            raise OciValidationError("MALFORMED_OCI_LAYER", f"{context}: invalid gzip layer: {exc}") from exc
    return raw_layer


def extract_file_from_oci_layers(
    layer_tars: list[bytes],
    target_path: str,
    context: str,
) -> bytes:
    """
    Deterministically replay ordered uncompressed OCI layer tarballs to resolve `target_path`
    (respecting OCI `.wh.<name>` and `.wh..wh..opq` whiteouts) without invoking `docker run`.
    """
    norm_target = posixpath.normpath(target_path.lstrip("/"))
    if norm_target.startswith("..") or ("/" not in norm_target and norm_target in ("", ".")):
        raise OciValidationError("UNSAFE_OCI_ARCHIVE_PATH", f"{context}: invalid target path `{target_path}`")

    current_content: bytes | None = None

    for idx, layer_bytes in enumerate(layer_tars):
        layer_ctx = f"{context}:layer[{idx}]"
        seen_in_layer: set[str] = set()
        try:
            with tarfile.open(fileobj=io.BytesIO(layer_bytes), mode="r:") as ltf:
                for member in ltf.getmembers():
                    m_norm = _normalize_safe_tar_path(member.name, layer_ctx)
                    if not m_norm:
                        continue
                    if m_norm in seen_in_layer:
                        raise OciValidationError(
                            "DUPLICATE_OCI_ARCHIVE_PATH",
                            f"{layer_ctx}: duplicate path `{m_norm}` inside layer",
                        )
                    seen_in_layer.add(m_norm)

                    m_dir = posixpath.dirname(m_norm)
                    m_base = posixpath.basename(m_norm)

                    if m_base == ".wh..wh..opq":
                        if m_dir == "" or norm_target == m_dir or norm_target.startswith(m_dir + "/"):
                            current_content = None
                        continue

                    if m_base.startswith(".wh."):
                        wh_target = posixpath.join(m_dir, m_base[4:]) if m_dir else m_base[4:]
                        if norm_target == wh_target or norm_target.startswith(wh_target + "/"):
                            current_content = None
                        continue

                    if m_norm == norm_target:
                        if member.issym() or member.islnk() or not member.isfile():
                            raise OciValidationError(
                                "UNSAFE_OCI_ARCHIVE_LINK",
                                f"{layer_ctx}: target `{norm_target}` must be a regular file",
                            )
                        fh = ltf.extractfile(member)
                        if fh is None:
                            raise OciValidationError(
                                "MALFORMED_OCI_LAYER",
                                f"{layer_ctx}: failed extracting `{norm_target}`",
                            )
                        current_content = fh.read()
        except OciValidationError:
            raise
        except (tarfile.TarError, EOFError, OSError) as exc:
            raise OciValidationError("MALFORMED_OCI_LAYER", f"{layer_ctx}: unreadable tar layer: {exc}") from exc

    if current_content is None:
        raise OciValidationError("MISSING_APK_MANIFEST", f"{context}: `{target_path}` not found in image layers")
    return current_content


def inspect_oci_archive_file(
    source_path: Path,
    image_ref: str,
    expected_platforms: list[str],
    apk_manifest_path: str | None = None,
    include_verified_blobs: bool = False,
    strict_oci_index: bool = False,
) -> dict[str, Any]:
    """
    Fail-closed inspection of an explicit OCI Image Layout directory (`type=oci,tar=false`)
    OR OCI Image Layout tar archive (`type=oci` / `docker save`).
    Verifies layout safety, `oci-layout`, OCI Image Index media type & digest, all expected
    platforms, manifest/config/layer digests, uncompressed `rootfs.diff_ids`, platform-vs-config
    parity, runtime metadata, and optional deterministic APK manifest extraction from layers.

    When `strict_oci_index=True` (P5-13B-A5-R4-R1 strict mode for `--provenance=false --sbom=false`),
    rejects ALL BuildKit attestation descriptors, OCI artifact descriptors, unknown-platform entries,
    and any descriptor count other than exact 1:1 parity with `expected_platforms`.
    """
    members_map, source_kind = _load_safe_oci_source(source_path)

    if "oci-layout" not in members_map:
        raise OciValidationError("INVALID_OCI_LAYOUT", f"{image_ref}: missing `oci-layout` in {source_path.name}")
    layout_obj = _parse_json_object(members_map["oci-layout"], f"{image_ref}:oci-layout")
    if layout_obj.get("imageLayoutVersion") != "1.0.0":
        raise OciValidationError(
            "INVALID_OCI_LAYOUT",
            f"{image_ref}: unsupported oci-layout version `{layout_obj.get('imageLayoutVersion')}`",
        )

    if "index.json" not in members_map:
        raise OciValidationError("INVALID_OCI_INDEX", f"{image_ref}: missing `index.json` in {source_path.name}")
    top_index = _parse_json_object(members_map["index.json"], f"{image_ref}:index.json")
    if top_index.get("schemaVersion") != 2:
        raise OciValidationError(
            "INVALID_OCI_INDEX",
            f"{image_ref}: index.json schemaVersion must be 2, got `{top_index.get('schemaVersion')}`",
        )
    top_manifests = top_index.get("manifests")
    if not isinstance(top_manifests, list) or not top_manifests:
        raise OciValidationError("INVALID_OCI_INDEX", f"{image_ref}: index.json manifests must be a non-empty list")

    if len(top_manifests) != 1:
        raise OciValidationError(
            "INVALID_OCI_INDEX",
            f"{image_ref}: expected exactly 1 root index descriptor in index.json, got {len(top_manifests)}",
        )

    root_mt, index_digest, root_size = _validate_descriptor(top_manifests[0], f"{image_ref}:index.json[0]")
    if strict_oci_index and top_manifests[0].get("artifactType") is not None:
        raise OciValidationError(
            "UNEXPECTED_OCI_DESCRIPTOR",
            f"{image_ref}: root descriptor must not declare artifactType `{top_manifests[0].get('artifactType')}` in strict OCI index mode",
        )
    if root_mt not in ALLOWED_INDEX_MEDIA_TYPES:
        raise OciValidationError(
            "INVALID_OCI_MEDIA_TYPE",
            f"{image_ref}: root descriptor mediaType `{root_mt}` is not a multi-platform OCI Image Index",
        )

    index_raw = _read_verified_blob(members_map, index_digest, root_size, f"{image_ref}:index_blob")
    index_blob = _parse_json_object(index_raw, f"{image_ref}:index_blob")
    if strict_oci_index and index_blob.get("artifactType") is not None:
        raise OciValidationError(
            "UNEXPECTED_OCI_DESCRIPTOR",
            f"{image_ref}: OCI index blob must not declare artifactType `{index_blob.get('artifactType')}` in strict OCI index mode",
        )
    index_blob_mt = index_blob.get("mediaType", root_mt)
    if index_blob_mt not in ALLOWED_INDEX_MEDIA_TYPES or index_blob_mt != root_mt:
        raise OciValidationError(
            "INVALID_OCI_MEDIA_TYPE",
            f"{image_ref}: index blob mediaType `{index_blob_mt}` inconsistent with descriptor `{root_mt}`",
        )
    if index_blob.get("schemaVersion") != 2:
        raise OciValidationError("INVALID_OCI_INDEX", f"{image_ref}: OCI index blob schemaVersion must be 2")
    sub_manifests = index_blob.get("manifests")
    if not isinstance(sub_manifests, list) or not sub_manifests:
        raise OciValidationError("INVALID_OCI_INDEX", f"{image_ref}: OCI index blob has no platform manifests")

    expected_set = set(expected_platforms)
    platforms_out: dict[str, Any] = {}
    apk_bytes_by_plat: dict[str, bytes] = {}
    seen_manifest_digests: set[str] = set()
    verified_platform_blobs: dict[str, dict[str, bytes]] = {}
    verified_platform_descriptors: dict[str, dict[str, Any]] = {}

    for m_idx, m_desc in enumerate(sub_manifests):
        m_ctx = f"{image_ref}:index.manifests[{m_idx}]"
        m_mt, m_digest, m_size = _validate_descriptor(m_desc, m_ctx)

        annotations = m_desc.get("annotations") or {}
        plat_obj = m_desc.get("platform")
        is_buildkit_attestation = (
            isinstance(annotations, dict)
            and annotations.get("vnd.docker.reference.type") == "attestation-manifest"
            and isinstance(plat_obj, dict)
            and plat_obj.get("os") == "unknown"
            and plat_obj.get("architecture") == "unknown"
        )
        if strict_oci_index:
            if m_desc.get("artifactType") is not None:
                raise OciValidationError(
                    "UNEXPECTED_OCI_DESCRIPTOR",
                    f"{m_ctx}: OCI artifact descriptor (`artifactType={m_desc.get('artifactType')}`) forbidden in strict R4 OCI index mode",
                )
            if is_buildkit_attestation or (
                isinstance(annotations, dict)
                and (
                    "vnd.docker.reference.type" in annotations
                    or "vnd.docker.reference.digest" in annotations
                )
            ):
                raise OciValidationError(
                    "UNEXPECTED_OCI_DESCRIPTOR",
                    f"{m_ctx}: BuildKit attestation/reference descriptor forbidden in strict R4 OCI index mode",
                )
            if isinstance(plat_obj, dict) and (
                plat_obj.get("os") == "unknown" or plat_obj.get("architecture") == "unknown"
            ):
                raise OciValidationError(
                    "UNEXPECTED_OCI_DESCRIPTOR",
                    f"{m_ctx}: unknown platform descriptor (`{plat_obj}`) forbidden in strict R4 OCI index mode",
                )
            if m_mt not in ALLOWED_MANIFEST_MEDIA_TYPES:
                raise OciValidationError(
                    "UNEXPECTED_OCI_DESCRIPTOR",
                    f"{m_ctx}: unsupported descriptor mediaType `{m_mt}` forbidden in strict R4 OCI index mode",
                )
        elif is_buildkit_attestation:
            continue

        if m_mt not in ALLOWED_MANIFEST_MEDIA_TYPES:
            raise OciValidationError(
                "INVALID_OCI_MEDIA_TYPE",
                f"{m_ctx}: unsupported image manifest mediaType `{m_mt}`",
            )
        if not isinstance(plat_obj, dict):
            raise OciValidationError("MALFORMED_OCI_DESCRIPTOR", f"{m_ctx}: missing platform object")
        os_name = plat_obj.get("os")
        arch = plat_obj.get("architecture")
        if not isinstance(os_name, str) or not os_name or not isinstance(arch, str) or not arch:
            raise OciValidationError("MALFORMED_OCI_DESCRIPTOR", f"{m_ctx}: platform os/architecture required")

        plat_key = f"{os_name}/{arch}"
        if plat_key not in expected_set:
            raise OciValidationError(
                "UNEXPECTED_PLATFORM",
                f"{m_ctx}: unexpected platform `{plat_key}` not in required {sorted(expected_set)}",
            )
        if plat_key in platforms_out:
            raise OciValidationError("DUPLICATE_PLATFORM", f"{m_ctx}: duplicate platform `{plat_key}` in OCI index")
        if m_digest in seen_manifest_digests:
            raise OciValidationError(
                "DUPLICATE_MANIFEST_DIGEST",
                f"{m_ctx}: duplicate manifest digest `{m_digest}` shared across platforms",
            )
        seen_manifest_digests.add(m_digest)

        man_raw = _read_verified_blob(members_map, m_digest, m_size, m_ctx)
        man_blob = _parse_json_object(man_raw, m_ctx)
        if strict_oci_index and man_blob.get("artifactType") is not None:
            raise OciValidationError(
                "UNEXPECTED_OCI_DESCRIPTOR",
                f"{m_ctx}: manifest blob must not declare artifactType `{man_blob.get('artifactType')}` in strict R4 OCI index mode",
            )
        if man_blob.get("schemaVersion") != 2:
            raise OciValidationError("MALFORMED_OCI_JSON", f"{m_ctx}: manifest schemaVersion must be 2")
        man_blob_mt = man_blob.get("mediaType", m_mt)
        if man_blob_mt not in ALLOWED_MANIFEST_MEDIA_TYPES or man_blob_mt != m_mt:
            raise OciValidationError(
                "INVALID_OCI_MEDIA_TYPE",
                f"{m_ctx}: manifest blob mediaType `{man_blob_mt}` != descriptor `{m_mt}`",
            )

        cfg_mt, cfg_digest, cfg_size = _validate_descriptor(man_blob.get("config"), f"{m_ctx}:config")
        if cfg_mt not in ALLOWED_CONFIG_MEDIA_TYPES:
            raise OciValidationError(
                "INVALID_OCI_MEDIA_TYPE",
                f"{m_ctx}: unsupported config mediaType `{cfg_mt}`",
            )
        cfg_raw = _read_verified_blob(members_map, cfg_digest, cfg_size, f"{m_ctx}:config")
        cfg_blob = _parse_json_object(cfg_raw, f"{m_ctx}:config")

        cfg_os = cfg_blob.get("os")
        cfg_arch = cfg_blob.get("architecture")
        if cfg_os != os_name or cfg_arch != arch:
            raise OciValidationError(
                "PLATFORM_SUBSTITUTION_DETECTED",
                f"{m_ctx}: descriptor platform `{plat_key}` != config `{cfg_os}/{cfg_arch}`",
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
                f"{m_ctx}: layer count {len(layers_raw_list)} != config rootfs.diff_ids count {len(diff_ids) if isinstance(diff_ids, list) else 'invalid'}",
            )

        plat_blobs: dict[str, bytes] = {
            m_digest.split(":", 1)[1]: man_raw,
            cfg_digest.split(":", 1)[1]: cfg_raw,
        }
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
            l_raw = _read_verified_blob(
                members_map, l_digest, l_size, l_ctx, missing_code="MISSING_OCI_LAYER"
            )
            uncompressed = _decompress_layer_tar(l_raw, l_mt, l_ctx)
            actual_diff_id = f"sha256:{sha256_bytes(uncompressed)}"
            expected_diff_id = diff_ids[l_idx]
            if not isinstance(expected_diff_id, str) or actual_diff_id != expected_diff_id:
                raise OciValidationError(
                    "CONFIG_MANIFEST_MISMATCH",
                    f"{l_ctx}: uncompressed layer diff_id `{actual_diff_id}` != config rootfs.diff_ids[{l_idx}] `{expected_diff_id}`",
                )
            layer_digests.append(l_digest)
            uncompressed_layers.append(uncompressed)
            plat_blobs[l_digest.split(":", 1)[1]] = l_raw

        if apk_manifest_path is not None:
            apk_bytes_by_plat[plat_key] = extract_file_from_oci_layers(
                uncompressed_layers, apk_manifest_path, f"{image_ref}({plat_key})"
            )

        cfg_section = cfg_blob.get("config")
        if not isinstance(cfg_section, dict):
            raise OciValidationError("MALFORMED_OCI_JSON", f"{m_ctx}: config blob missing `config` object")

        platforms_out[plat_key] = {
            "digest": m_digest,
            "media_type": m_mt,
            "manifest_size_bytes": m_size,
            "config_digest": cfg_digest,
            "os": cfg_os,
            "architecture": cfg_arch,
            "created": cfg_blob.get("created"),
            "user": cfg_section.get("User"),
            "entrypoint": cfg_section.get("Entrypoint"),
            "layer_digests": layer_digests,
            "rootfs_diff_ids": diff_ids,
        }
        verified_platform_blobs[plat_key] = plat_blobs
        verified_platform_descriptors[plat_key] = {
            "mediaType": m_mt,
            "digest": m_digest,
            "size": m_size,
            "platform": {"os": os_name, "architecture": arch},
        }

    for req_p in expected_platforms:
        if req_p not in platforms_out:
            raise OciValidationError(
                "MISSING_REQUIRED_PLATFORM",
                f"{image_ref}: missing required platform `{req_p}` in OCI index",
            )

    if strict_oci_index and (
        len(sub_manifests) != len(expected_platforms)
        or len(platforms_out) != len(expected_platforms)
        or len(seen_manifest_digests) != len(expected_platforms)
    ):
        raise OciValidationError(
            "UNEXPECTED_OCI_DESCRIPTOR",
            f"{image_ref}: strict R4 OCI index requires exactly {len(expected_platforms)} distinct platform descriptors, got {len(sub_manifests)}",
        )

    result: dict[str, Any] = {
        "image_ref": image_ref,
        "source_kind": source_kind,
        "strict_oci_index": strict_oci_index,
        "index_descriptor_count": len(sub_manifests),
        "index_digest": index_digest,
        "media_type": root_mt,
        "platforms": {k: platforms_out[k] for k in expected_platforms},
    }
    if apk_manifest_path is not None:
        result["apk_manifest_bytes"] = {k: apk_bytes_by_plat[k] for k in expected_platforms}
    if include_verified_blobs:
        result["verified_platform_blobs"] = {k: verified_platform_blobs[k] for k in expected_platforms}
        result["verified_platform_descriptors"] = {k: verified_platform_descriptors[k] for k in expected_platforms}
    return result


def materialize_single_platform_oci_layout(
    oci_meta: dict[str, Any],
    platform: str,
    dest_dir: Path,
) -> Path:
    """
    Materialize a dedicated single-platform OCI Image Layout v1.0.0 directory for `platform`
    (`linux/amd64` or `linux/arm64`) using ONLY the exact unmodified original manifest, config,
    and layer blobs already verified from the multi-platform OCI layout.

    Required because `trivy@v0.76.2` (`pkg/fanal/image/oci.go`) requires a directory via
    `layout.FromPath` and unconditionally selects only the first manifest inside a child index.
    """
    if "verified_platform_blobs" not in oci_meta or "verified_platform_descriptors" not in oci_meta:
        raise OciValidationError(
            "MISSING_OCI_BLOB",
            f"materialize_single_platform_oci_layout requires inspect_oci_archive_file(..., include_verified_blobs=True)",
        )
    if platform not in oci_meta["platforms"]:
        raise OciValidationError(
            "MISSING_REQUIRED_PLATFORM",
            f"{oci_meta.get('image_ref')}: cannot materialize missing platform `{platform}`",
        )

    pinfo = oci_meta["platforms"][platform]
    pdesc = oci_meta["verified_platform_descriptors"][platform]
    pblobs = oci_meta["verified_platform_blobs"][platform]

    if dest_dir.exists():
        raise OciValidationError("DUPLICATE_OCI_ARCHIVE_PATH", f"Target single-platform OCI dir already exists: {dest_dir}")
    blobs_dir = dest_dir / "blobs" / "sha256"
    blobs_dir.mkdir(parents=True, exist_ok=False)

    # Write exact unmodified original blobs (manifest, config, layers)
    for hex_dig, raw_bytes in sorted(pblobs.items()):
        if sha256_bytes(raw_bytes) != hex_dig:
            raise OciValidationError("OCI_DIGEST_MISMATCH", f"In-memory blob digest corruption for `{hex_dig}`")
        (blobs_dir / hex_dig).write_bytes(raw_bytes)

    # Write `oci-layout` v1.0.0 and single-manifest `index.json` pointing to exact original manifest digest
    (dest_dir / "oci-layout").write_text(
        json.dumps({"imageLayoutVersion": "1.0.0"}, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    single_index = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [pdesc],
    }
    (dest_dir / "index.json").write_text(
        json.dumps(single_index, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    # Immediately verify the materialized single-platform directory fail-closed before returning
    verify_single_platform_oci_directory(
        plat_dir=dest_dir,
        expected_manifest_digest=pinfo["digest"],
        expected_config_digest=pinfo["config_digest"],
        expected_layer_digests=pinfo["layer_digests"],
        expected_platform=platform,
    )
    return dest_dir


def verify_single_platform_oci_directory(
    plat_dir: Path,
    expected_manifest_digest: str,
    expected_config_digest: str,
    expected_layer_digests: list[str],
    expected_platform: str,
) -> dict[str, Any]:
    """Fail-closed verification that a materialized single-platform OCI layout directory is exact."""
    members_map = _load_safe_oci_directory_members(plat_dir)
    if "oci-layout" not in members_map or "index.json" not in members_map:
        raise OciValidationError("INVALID_OCI_LAYOUT", f"{plat_dir}: missing oci-layout or index.json")
    layout_obj = _parse_json_object(members_map["oci-layout"], f"{plat_dir.name}:oci-layout")
    if layout_obj.get("imageLayoutVersion") != "1.0.0":
        raise OciValidationError("INVALID_OCI_LAYOUT", f"{plat_dir.name}: invalid oci-layout version")

    idx = _parse_json_object(members_map["index.json"], f"{plat_dir.name}:index.json")
    manifests = idx.get("manifests")
    if idx.get("schemaVersion") != 2 or not isinstance(manifests, list) or len(manifests) != 1:
        raise OciValidationError(
            "INVALID_OCI_INDEX",
            f"{plat_dir.name}: single-platform OCI directory must contain exactly 1 manifest descriptor",
        )
    m_mt, m_dig, m_size = _validate_descriptor(manifests[0], f"{plat_dir.name}:index.json[0]")
    if m_mt not in ALLOWED_MANIFEST_MEDIA_TYPES:
        raise OciValidationError("INVALID_OCI_MEDIA_TYPE", f"{plat_dir.name}: unexpected manifest mediaType `{m_mt}`")
    if m_dig != expected_manifest_digest:
        raise OciValidationError(
            "OCI_DIGEST_MISMATCH",
            f"{plat_dir.name}: single-platform manifest digest `{m_dig}` != original `{expected_manifest_digest}`",
        )
    p_obj = manifests[0].get("platform") or {}
    exp_os, exp_arch = expected_platform.split("/", 1)
    if p_obj.get("os") != exp_os or p_obj.get("architecture") != exp_arch:
        raise OciValidationError(
            "PLATFORM_SUBSTITUTION_DETECTED",
            f"{plat_dir.name}: descriptor platform `{p_obj}` != `{expected_platform}`",
        )

    man_raw = _read_verified_blob(members_map, m_dig, m_size, f"{plat_dir.name}:manifest")
    man_obj = _parse_json_object(man_raw, f"{plat_dir.name}:manifest")
    _, cfg_dig, cfg_size = _validate_descriptor(man_obj.get("config"), f"{plat_dir.name}:config")
    if cfg_dig != expected_config_digest:
        raise OciValidationError(
            "CONFIG_MANIFEST_MISMATCH",
            f"{plat_dir.name}: config digest `{cfg_dig}` != original `{expected_config_digest}`",
        )
    cfg_raw = _read_verified_blob(members_map, cfg_dig, cfg_size, f"{plat_dir.name}:config")
    cfg_obj = _parse_json_object(cfg_raw, f"{plat_dir.name}:config")
    if cfg_obj.get("os") != exp_os or cfg_obj.get("architecture") != exp_arch:
        raise OciValidationError(
            "PLATFORM_SUBSTITUTION_DETECTED",
            f"{plat_dir.name}: config `{cfg_obj.get('os')}/{cfg_obj.get('architecture')}` != `{expected_platform}`",
        )

    layers = man_obj.get("layers") or []
    actual_layer_digests: list[str] = []
    for l_idx, l_desc in enumerate(layers):
        _, l_dig, l_size = _validate_descriptor(l_desc, f"{plat_dir.name}:layers[{l_idx}]")
        _read_verified_blob(members_map, l_dig, l_size, f"{plat_dir.name}:layers[{l_idx}]", missing_code="MISSING_OCI_LAYER")
        actual_layer_digests.append(l_dig)
    if actual_layer_digests != expected_layer_digests:
        raise OciValidationError(
            "CONFIG_MANIFEST_MISMATCH",
            f"{plat_dir.name}: layer digests {actual_layer_digests} != original {expected_layer_digests}",
        )

    return {
        "oci_dir": str(plat_dir),
        "platform": expected_platform,
        "manifest_digest": m_dig,
        "config_digest": cfg_dig,
        "layer_digests": actual_layer_digests,
    }


def inspect_oci_image_archive(
    image_ref: str,
    expected_platforms: list[str],
    apk_manifest_path: str | None = None,
    include_verified_blobs: bool = False,
    strict_oci_index: bool = False,
) -> dict[str, Any]:
    """
    Legacy local Docker daemon fallback using `docker save` routed through the exact same
    fail-closed OCI layout inspector (`inspect_oci_archive_file`).
    """
    with tempfile.TemporaryDirectory(prefix="ferqora_oci_save_") as td:
        tar_path = Path(td) / "image.oci.tar"
        run(["docker", "save", image_ref, "-o", str(tar_path)])
        return inspect_oci_archive_file(
            tar_path,
            image_ref,
            expected_platforms,
            apk_manifest_path=apk_manifest_path,
            include_verified_blobs=include_verified_blobs,
            strict_oci_index=strict_oci_index,
        )


def collect_oci_supply_chain_metadata(
    oci_archives: dict[str, Path],
    lock: dict[str, Any],
    version: str,
    git_sha_full: str,
    run2_oci_archives: dict[str, Path] | None = None,
    include_verified_blobs: bool = False,
    strict_oci_index: bool = False,
) -> dict[str, Any]:
    """
    Pure-Python deterministic supply-chain metadata collector over explicit OCI Image Layout
    directories (`type=oci,tar=false`, preferred) or `.oci.tar` archives. Zero Docker daemon calls.
    """
    required_plats = list(lock["required_platforms"])
    images_manifest: dict[str, Any] = {}
    apk_manifests: dict[str, Any] = {}
    digest_lines: list[str] = []
    image_index_digests: dict[str, str] = {}
    oci_inspections: dict[str, dict[str, Any]] = {}
    repro_comparison: dict[str, Any] = {}

    for img_name in PRODUCTION_IMAGES:
        if img_name not in oci_archives:
            raise OciValidationError("MISSING_OCI_ARCHIVE", f"Missing OCI layout path for `{img_name}`")
        spec = lock["production_images"][img_name]
        src1 = oci_archives[img_name]
        ref1 = f"{img_name}:{version}"
        oci1 = inspect_oci_archive_file(
            src1,
            ref1,
            required_plats,
            apk_manifest_path=spec["apk_manifest_path"],
            include_verified_blobs=include_verified_blobs,
            strict_oci_index=strict_oci_index,
        )
        oci_inspections[img_name] = oci1
        image_index_digests[img_name] = oci1["index_digest"]
        digest_lines.append(f"{img_name}@{oci1['index_digest']}")

        r_base = spec["runtime_base_image"]
        r_ref = lock["base_images"][r_base]["pinned_reference"]
        b_base = spec["builder_base_image"]
        b_ref = lock["base_images"][b_base]["pinned_reference"] if b_base else None
        profile_name = spec["runtime_apk_profile"]
        expected_installed = lock["shared_apk_profiles"][profile_name]["expected_installed_packages"]

        apk_plat_map: dict[str, Any] = {}
        plat_manifest_map: dict[str, Any] = {}
        installed_by_plat: dict[str, dict[str, str]] = {}

        for plat in required_plats:
            raw_apk_bytes = oci1["apk_manifest_bytes"][plat]
            apk_sha = sha256_bytes(raw_apk_bytes)
            apk_pkgs = parse_apk_manifest_vv(raw_apk_bytes.decode("utf-8"))
            if apk_pkgs != expected_installed:
                diff_keys = sorted(set(apk_pkgs.keys()) ^ set(expected_installed.keys()))
                ver_diffs = {
                    k: (apk_pkgs.get(k), expected_installed.get(k))
                    for k in sorted(set(apk_pkgs) | set(expected_installed))
                    if apk_pkgs.get(k) != expected_installed.get(k)
                }
                raise OciValidationError(
                    "APK_INVENTORY_DRIFT",
                    f"{img_name} ({plat}) APK inventory drift vs lockfile: diff_keys={diff_keys}, ver_diffs={ver_diffs}",
                )
            installed_by_plat[plat] = apk_pkgs
            pinfo = oci1["platforms"][plat]
            if pinfo["user"] != spec["runtime_user"]:
                raise OciValidationError(
                    "RUNTIME_USER_MISMATCH",
                    f"{img_name} ({plat}) runtime user `{pinfo['user']}` != expected `{spec['runtime_user']}`",
                )
            if pinfo["entrypoint"] != spec["entrypoint"]:
                raise OciValidationError(
                    "RUNTIME_ENTRYPOINT_MISMATCH",
                    f"{img_name} ({plat}) entrypoint `{pinfo['entrypoint']}` != expected `{spec['entrypoint']}`",
                )
            plat_manifest_map[plat] = {
                "digest": pinfo["digest"],
                "config_digest": pinfo["config_digest"],
                "os": pinfo["os"],
                "architecture": pinfo["architecture"],
                "base_platform_digest": lock["base_images"][r_base]["platforms"][plat]["digest"],
                "package_count": len(apk_pkgs),
                "apk_manifest_sha256": apk_sha,
                "layer_digests": pinfo["layer_digests"],
                "rootfs_diff_ids": pinfo["rootfs_diff_ids"],
            }
            apk_plat_map[plat] = {
                "apk_arch": "x86_64" if plat.endswith("amd64") else "aarch64",
                "package_count": len(apk_pkgs),
                "apk_manifest_sha256": apk_sha,
            }

        if apk_plat_map["linux/amd64"]["apk_manifest_sha256"] != apk_plat_map["linux/arm64"]["apk_manifest_sha256"]:
            raise OciValidationError(
                "APK_MANIFEST_PARITY_MISMATCH",
                f"{img_name}: linux/amd64 and linux/arm64 APK manifest SHA-256 hashes diverge",
            )
        common_apk_sha = apk_plat_map["linux/arm64"]["apk_manifest_sha256"]

        images_manifest[img_name] = {
            "image": img_name,
            "service": spec["service"],
            "dockerfile": spec["dockerfile"],
            "index_digest": oci1["index_digest"],
            "media_type": oci1["media_type"],
            "runtime_base_image": r_ref,
            "builder_base_image": b_ref,
            "runtime_user": spec["runtime_user"],
            "entrypoint": spec["entrypoint"],
            "apk_manifest_path": spec["apk_manifest_path"],
            "apk_manifest_sha256": common_apk_sha,
            "platforms": plat_manifest_map,
        }
        apk_manifests[img_name] = {
            "image": img_name,
            "dockerfile": spec["dockerfile"],
            "runtime_base_image": r_ref,
            "alpine_branch": lock["shared_apk_profiles"][profile_name]["alpine_branch"],
            "apk_repositories": lock["base_images"][r_base]["apk_repositories"],
            "pinned_apk_packages": lock["shared_apk_profiles"][profile_name]["pinned_apk_packages"],
            "installed_packages": expected_installed,
            "package_count": len(expected_installed),
            "platforms": apk_plat_map,
        }

        if run2_oci_archives is not None:
            src2 = run2_oci_archives[img_name]
            oci2 = inspect_oci_archive_file(
                src2,
                f"{img_name}:{version}-run2",
                required_plats,
                apk_manifest_path=spec["apk_manifest_path"],
                strict_oci_index=strict_oci_index,
            )
            plat_comp = {}
            for plat in required_plats:
                apk2_bytes = oci2["apk_manifest_bytes"][plat]
                apk2_sha = sha256_bytes(apk2_bytes)
                apk2_pkgs = parse_apk_manifest_vv(apk2_bytes.decode("utf-8"))
                p1 = oci1["platforms"][plat]
                p2 = oci2["platforms"][plat]
                plat_comp[plat] = {
                    "run1_manifest_digest": p1["digest"],
                    "run2_manifest_digest": p2["digest"],
                    "manifest_digest_identical": p1["digest"] == p2["digest"],
                    "run1_config_digest": p1["config_digest"],
                    "run2_config_digest": p2["config_digest"],
                    "config_digest_identical": p1["config_digest"] == p2["config_digest"],
                    "rootfs_diff_ids_identical": p1["rootfs_diff_ids"] == p2["rootfs_diff_ids"],
                    "layer_digests_identical": p1["layer_digests"] == p2["layer_digests"],
                    "run1_apk_manifest_sha256": apk_plat_map[plat]["apk_manifest_sha256"],
                    "run2_apk_manifest_sha256": apk2_sha,
                    "apk_inventory_identical": apk2_pkgs == installed_by_plat[plat],
                    "run1_created": p1["created"],
                    "run2_created": p2["created"],
                }
            repro_comparison[img_name] = {
                "run1_index_digest": oci1["index_digest"],
                "run2_index_digest": oci2["index_digest"],
                "index_digest_identical": oci1["index_digest"] == oci2["index_digest"],
                "platforms": plat_comp,
                "all_configs_identical": all(v["config_digest_identical"] for v in plat_comp.values()),
                "all_diff_ids_identical": all(v["rootfs_diff_ids_identical"] for v in plat_comp.values()),
                "all_apk_inventories_identical": all(v["apk_inventory_identical"] for v in plat_comp.values()),
            }

    return {
        "digest_lines": digest_lines,
        "image_index_digests": image_index_digests,
        "oci_inspections": oci_inspections,
        "container_image_manifest": {
            "schema_version": "ferqora.container-image-manifest.v1",
            "phase": "P5-13A",
            "version": version,
            "source_commit": git_sha_full,
            "source_date_epoch": lock["source_date_epoch"],
            "required_platforms": required_plats,
            "images": images_manifest,
        },
        "apk_package_manifests": {
            "schema_version": "ferqora.apk-package-manifests.v1",
            "phase": "P5-13A",
            "version": version,
            "source_commit": git_sha_full,
            "images": apk_manifests,
        },
        "repro_comparison": repro_comparison,
    }


def build_trivy_oci_directory_commands(
    trivy_ref: str,
    trivy_cache_volume: str,
    host_oci_dir: Path,
    container_oci_path: str = "/oci-input",
    skip_db_update: bool = False,
) -> tuple[list[str], list[str]]:
    """
    Construct the exact pinned Trivy CLI commands for scanning a single-platform OCI layout
    DIRECTORY (`--input /oci-input`). Never accepts a `.tar` path.
    Defaults to `skip_db_update=False` so remote runners perform normal Trivy DB updates.
    """
    if host_oci_dir.suffix == ".tar" or not host_oci_dir.is_dir():
        raise OciValidationError(
            "INVALID_TRIVY_OCI_INPUT",
            f"Trivy OCI input must be a validated directory (never a .tar archive): {host_oci_dir}",
        )
    if container_oci_path.endswith(".tar"):
        raise OciValidationError(
            "INVALID_TRIVY_OCI_INPUT",
            f"Trivy container --input path must be a directory (never a .tar path): {container_oci_path}",
        )

    base = [
        "docker",
        "run",
        "--rm",
        "-v",
        f"{host_oci_dir.resolve()}:{container_oci_path}:ro",
        "-v",
        f"{trivy_cache_volume}:/root/.cache/trivy",
        trivy_ref,
        "image",
    ]
    if skip_db_update:
        base.append("--skip-db-update")
    json_cmd = [
        *base,
        "--format",
        "json",
        "--severity",
        "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL",
        "--input",
        container_oci_path,
    ]
    gate_cmd = [
        *base,
        "--severity",
        "CRITICAL,HIGH",
        "--exit-code",
        "1",
        "--input",
        container_oci_path,
    ]
    return json_cmd, gate_cmd


def _count_trivy_vulns(scan_json: dict[str, Any]) -> tuple[dict[str, int], dict[str, int]]:
    fixed_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    unfixed_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    for res_entry in scan_json.get("Results") or []:
        for v in res_entry.get("Vulnerabilities") or []:
            sev = str(v.get("Severity", "UNKNOWN")).upper()
            if sev not in fixed_counts:
                sev = "UNKNOWN"
            if v.get("FixedVersion"):
                fixed_counts[sev] += 1
            else:
                unfixed_counts[sev] += 1
    return fixed_counts, unfixed_counts


def collect_trivy_provenance(
    lock: dict[str, Any],
    image_refs: dict[str, str],
    image_index_digests: dict[str, str],
    oci_inspections: dict[str, dict[str, Any]],
    git_sha_full: str,
    version: str,
    trivy_cache_volume: str,
    runner: Callable[..., subprocess.CompletedProcess[str]] = run,
    skip_db_update: bool = False,
) -> dict[str, Any]:
    """
    Execute independently verified pinned Trivy scans across ALL 5 production images × 2 platforms
    (`linux/amd64` and `linux/arm64` = 10 total platform scans) using materialized single-platform
    OCI Image Layout directories (`--input /oci-input`). Fails closed if ANY platform fails.
    """
    trivy_lock = lock["security_scanner"]["trivy"]
    trivy_ref = trivy_lock["pinned_reference"]
    alpine_ref = lock["base_images"]["alpine:3.20"]["pinned_reference"]
    required_plats = list(lock["required_platforms"])

    # Allow normal Trivy vulnerability DB update unless offline `--skip-db-update` was explicitly requested
    if not skip_db_update:
        runner(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{trivy_cache_volume}:/root/.cache/trivy",
                trivy_ref,
                "image",
                "--download-db-only",
            ]
        )

    # Read Trivy DB metadata & compute SHA-256 of trivy.db inside cache volume
    meta_res = runner(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{trivy_cache_volume}:/root/.cache/trivy:ro",
            alpine_ref,
            "sh",
            "-c",
            "cat /root/.cache/trivy/db/metadata.json && echo '---HASH---' && sha256sum /root/.cache/trivy/db/trivy.db && sha256sum /root/.cache/trivy/db/metadata.json",
        ]
    )
    parts = meta_res.stdout.split("---HASH---\n", 1)
    db_meta = json.loads(parts[0].strip())
    hash_lines = [ln.strip().split()[0] for ln in parts[1].strip().splitlines() if ln.strip()]
    db_sha256 = hash_lines[0]
    meta_sha256 = hash_lines[1]

    # Verify Trivy binary version from pinned image
    ver_res = runner(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{trivy_cache_volume}:/root/.cache/trivy",
            trivy_ref,
            "version",
            "--format",
            "json",
        ]
    )
    trivy_ver_json = json.loads(ver_res.stdout)
    scanner_version = trivy_ver_json.get("Version", trivy_lock["version"])

    # Scan each production image separately on linux/amd64 and linux/arm64 using dedicated
    # materialized single-platform OCI layout directories (cleanup guaranteed on exit).
    image_scans: dict[str, Any] = {}
    verified_platform_scans = 0
    failed_platforms: list[str] = []

    with tempfile.TemporaryDirectory(prefix="ferqora_trivy_oci_plat_") as staging_root:
        staging_base = Path(staging_root)
        for img_name in PRODUCTION_IMAGES:
            if img_name not in oci_inspections:
                raise OciValidationError("MISSING_OCI_ARCHIVE", f"Missing verified OCI inspection for `{img_name}`")
            oci_meta = oci_inspections[img_name]
            img_ref = image_refs[img_name]
            idx_digest = image_index_digests[img_name]

            platform_results: dict[str, Any] = {}
            agg_fixed = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
            agg_unfixed = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
            worst_gate_exit = 0

            for plat in required_plats:
                if plat not in oci_meta["platforms"]:
                    raise OciValidationError(
                        "MISSING_REQUIRED_PLATFORM",
                        f"{img_name}: cannot run Trivy scan for missing platform `{plat}`",
                    )
                pinfo = oci_meta["platforms"][plat]
                plat_slug = plat.replace("/", "-")
                plat_oci_dir = materialize_single_platform_oci_layout(
                    oci_meta=oci_meta,
                    platform=plat,
                    dest_dir=staging_base / img_name / plat_slug,
                )

                json_cmd, gate_cmd = build_trivy_oci_directory_commands(
                    trivy_ref=trivy_ref,
                    trivy_cache_volume=trivy_cache_volume,
                    host_oci_dir=plat_oci_dir,
                    container_oci_path="/oci-input",
                    skip_db_update=skip_db_update,
                )
                scan_res = runner(json_cmd, check=True)
                scan_json = json.loads(scan_res.stdout)
                fixed_counts, unfixed_counts = _count_trivy_vulns(scan_json)

                # Enforce CRITICAL,HIGH gate independently per platform (do not mask failures)
                gate_res = runner(gate_cmd, check=False)
                plat_gate_rc = int(gate_res.returncode)
                plat_pass = (
                    plat_gate_rc == 0
                    and fixed_counts["CRITICAL"] == 0
                    and fixed_counts["HIGH"] == 0
                    and unfixed_counts["CRITICAL"] == 0
                    and unfixed_counts["HIGH"] == 0
                )
                if not plat_pass:
                    worst_gate_exit = plat_gate_rc if plat_gate_rc != 0 else 1
                    failed_platforms.append(f"{img_name}({plat}):rc={plat_gate_rc}")
                else:
                    verified_platform_scans += 1

                for sev in agg_fixed:
                    agg_fixed[sev] += fixed_counts[sev]
                    agg_unfixed[sev] += unfixed_counts[sev]

                platform_results[plat] = {
                    "image": img_name,
                    "platform": plat,
                    "oci_index_digest": idx_digest,
                    "manifest_digest": pinfo["digest"],
                    "config_digest": pinfo["config_digest"],
                    "oci_scan_input_type": "oci_layout_directory",
                    "scanner_version": scanner_version,
                    "scanner_image_digest": trivy_lock["index_digest"],
                    "vulnerability_db_version": db_meta["Version"],
                    "vulnerability_db_sha256": db_sha256,
                    "vulnerabilities_fixed": fixed_counts,
                    "vulnerabilities_unfixed": unfixed_counts,
                    "gated_severities": ["CRITICAL", "HIGH"],
                    "gate_exit_code": plat_gate_rc,
                    "status": "PASS" if plat_pass else "FAIL",
                }

            all_plats_passed = all(platform_results[p]["status"] == "PASS" for p in required_plats)
            image_scans[img_name] = {
                "image": img_name,
                "image_ref": img_ref,
                "image_digest": idx_digest,
                "oci_index_digest": idx_digest,
                "scan_input_type": "oci_layout_directory_single_platform",
                "required_platforms": required_plats,
                "platforms": platform_results,
                "vulnerabilities_fixed": agg_fixed,
                "vulnerabilities_unfixed": agg_unfixed,
                "gated_severities": ["CRITICAL", "HIGH"],
                "gate_exit_code": worst_gate_exit,
                "status": "PASS" if all_plats_passed else "FAIL",
            }

    if failed_platforms:
        raise OciValidationError(
            "TRIVY_PLATFORM_GATE_FAILED",
            f"Trivy CRITICAL,HIGH policy gate failed on platform(s): {', '.join(failed_platforms)}",
        )

    # Config scan (`deploy/compose`) across all severities
    cfg_res = runner(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{ROOT}:/workspace:ro",
            "-v",
            f"{trivy_cache_volume}:/root/.cache/trivy",
            trivy_ref,
            "config",
            "--format",
            "json",
            "--severity",
            "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL",
            "/workspace/deploy/compose",
        ]
    )
    cfg_json = json.loads(cfg_res.stdout)
    cfg_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    for res_entry in cfg_json.get("Results") or []:
        for m in res_entry.get("Misconfigurations") or []:
            sev = str(m.get("Severity", "UNKNOWN")).upper()
            cfg_counts[sev if sev in cfg_counts else "UNKNOWN"] += 1

    # Filesystem / lockfile scan
    fs_cmd = [
        "docker",
        "run",
        "--rm",
        "-v",
        f"{ROOT}:/workspace:ro",
        "-v",
        f"{trivy_cache_volume}:/root/.cache/trivy",
        trivy_ref,
        "fs",
    ]
    if skip_db_update:
        fs_cmd.append("--skip-db-update")
    fs_cmd += [
        "--skip-dirs",
        "target,node_modules,dist,.git,dist-release",
        "--format",
        "json",
        "--severity",
        "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL",
        "/workspace",
    ]
    fs_all_res = runner(fs_cmd)
    fs_counts_fixed, fs_counts_unfixed = _count_trivy_vulns(json.loads(fs_all_res.stdout))

    checks_res = runner(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{trivy_cache_volume}:/root/.cache/trivy:ro",
            alpine_ref,
            "sh",
            "-c",
            "test -f /root/.cache/trivy/policy/metadata.json && sha256sum /root/.cache/trivy/policy/metadata.json && echo '---POLICY-META---' && cat /root/.cache/trivy/policy/metadata.json || true",
        ]
    )
    checks_sha = sha256_bytes(b"trivy-policy-unavailable")
    policy_meta = {}
    if "---POLICY-META---" in checks_res.stdout:
        hash_part, meta_part = checks_res.stdout.split("---POLICY-META---\n", 1)
        if hash_part.strip():
            checks_sha = hash_part.strip().splitlines()[0].split()[0]
        if meta_part.strip():
            policy_meta = json.loads(meta_part.strip())

    return {
        "schema_version": "ferqora.trivy-provenance.v1",
        "phase": "P5-13B-A5-R3-R1",
        "version": version,
        "source_commit": git_sha_full,
        "scanner": {
            "name": "aquasec/trivy",
            "version": scanner_version,
            "image_digest": trivy_lock["index_digest"],
            "pinned_reference": trivy_ref,
            "platforms": trivy_lock["platforms"],
        },
        "vulnerability_db": {
            "version": db_meta["Version"],
            "source": trivy_lock["vulnerability_db_repository"],
            "updated_at": db_meta["UpdatedAt"],
            "next_update": db_meta["NextUpdate"],
            "downloaded_at": db_meta["DownloadedAt"],
            "db_sha256": db_sha256,
            "metadata_sha256": meta_sha256,
            "checks_bundle_source": trivy_lock["checks_bundle_repository"],
            "checks_bundle_sha256": checks_sha,
            "checks_bundle_metadata": policy_meta,
        },
        "platform_scan_coverage": {
            "expected_total_scans": len(PRODUCTION_IMAGES) * len(required_plats),
            "verified_platform_scans": verified_platform_scans,
            "required_platforms": required_plats,
            "oci_scan_input_type": "oci_layout_directory",
        },
        "image_scans": image_scans,
        "config_scan": {
            "target": "deploy/compose",
            "misconfigurations": cfg_counts,
            "status": "PASS" if (cfg_counts["CRITICAL"] == 0 and cfg_counts["HIGH"] == 0) else "FAIL",
        },
        "filesystem_scan": {
            "target": "/workspace (skip target,node_modules,dist)",
            "vulnerabilities_fixed": fs_counts_fixed,
            "vulnerabilities_unfixed": fs_counts_unfixed,
            "status": "PASS" if (fs_counts_fixed["CRITICAL"] == 0 and fs_counts_fixed["HIGH"] == 0) else "FAIL",
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Collect P5-13A/R3-R1 multi-arch OCI container & per-platform Trivy provenance metadata."
    )
    parser.add_argument(
        "--oci-dir",
        type=Path,
        default=None,
        help="Explicit directory of Buildx `type=oci,tar=false` directories (`<image>/`, preferred) or `<image>.oci.tar` archives",
    )
    parser.add_argument(
        "--run2-oci-dir",
        type=Path,
        default=None,
        help="Optional Pass 2 OCI layout directory for two-pass reproducibility comparison",
    )
    parser.add_argument(
        "--tag",
        default=None,
        help="Legacy Docker daemon tag mode (mutually exclusive with --oci-dir)",
    )
    parser.add_argument(
        "--run2-tag",
        default=None,
        help="Optional Pass 2 Docker tag for legacy daemon mode",
    )
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--trivy-cache-volume", default="ferqora-trivy-cache")
    parser.add_argument("--repro-report-out", type=Path, default=None)
    parser.add_argument(
        "--strict-oci-index",
        action="store_true",
        default=False,
        help="Strict R4 OCI index contract: fail closed on any BuildKit attestation or unexpected OCI descriptor",
    )
    args = parser.parse_args()

    if bool(args.oci_dir) == bool(args.tag):
        parser.error("Specify exactly one explicit input mode: either --oci-dir (preferred) OR --tag (legacy daemon)")

    lock = json.loads(LOCKFILE_PATH.read_text(encoding="utf-8"))
    git_sha_full = run(["git", "rev-parse", "HEAD"]).stdout.strip()
    args.out_dir.mkdir(parents=True, exist_ok=True)

    if args.oci_dir is not None:
        oci_sources = {img: resolve_oci_image_source(args.oci_dir, img) for img in PRODUCTION_IMAGES}
        run2_sources = (
            {img: resolve_oci_image_source(args.run2_oci_dir, img) for img in PRODUCTION_IMAGES}
            if args.run2_oci_dir is not None
            else None
        )
        collected = collect_oci_supply_chain_metadata(
            oci_archives=oci_sources,
            lock=lock,
            version=args.version,
            git_sha_full=git_sha_full,
            run2_oci_archives=run2_sources,
            include_verified_blobs=True,
            strict_oci_index=args.strict_oci_index,
        )
        digest_lines = collected["digest_lines"]
        image_index_digests = collected["image_index_digests"]
        oci_inspections = collected["oci_inspections"]
        container_manifest_doc = collected["container_image_manifest"]
        apk_manifests_doc = collected["apk_package_manifests"]
        repro_comparison = collected["repro_comparison"]
        image_refs = {img: f"{img}:{args.version}" for img in PRODUCTION_IMAGES}
    else:
        required_plats = lock["required_platforms"]
        images_manifest: dict[str, Any] = {}
        apk_manifests: dict[str, Any] = {}
        digest_lines = []
        image_refs = {}
        image_index_digests = {}
        oci_inspections = {}
        repro_comparison = {}

        for img_name in PRODUCTION_IMAGES:
            spec = lock["production_images"][img_name]
            ref1 = f"{img_name}:{args.tag}"
            image_refs[img_name] = ref1
            oci1 = inspect_oci_image_archive(
                ref1,
                required_plats,
                apk_manifest_path=spec["apk_manifest_path"],
                include_verified_blobs=True,
                strict_oci_index=args.strict_oci_index,
            )
            oci_inspections[img_name] = oci1
            image_index_digests[img_name] = oci1["index_digest"]
            digest_lines.append(f"{img_name}@{oci1['index_digest']}")

            r_base = spec["runtime_base_image"]
            r_ref = lock["base_images"][r_base]["pinned_reference"]
            b_base = spec["builder_base_image"]
            b_ref = lock["base_images"][b_base]["pinned_reference"] if b_base else None
            profile_name = spec["runtime_apk_profile"]
            expected_installed = lock["shared_apk_profiles"][profile_name]["expected_installed_packages"]

            apk_plat_map: dict[str, Any] = {}
            plat_manifest_map: dict[str, Any] = {}
            installed_by_plat: dict[str, dict[str, str]] = {}

            for plat in required_plats:
                raw_apk = oci1["apk_manifest_bytes"][plat]
                apk_sha = sha256_bytes(raw_apk)
                apk_pkgs = parse_apk_manifest_vv(raw_apk.decode("utf-8"))
                if apk_pkgs != expected_installed:
                    raise OciValidationError("APK_INVENTORY_DRIFT", f"{img_name} ({plat}) APK inventory drift")
                installed_by_plat[plat] = apk_pkgs
                pinfo = oci1["platforms"][plat]
                if pinfo["user"] != spec["runtime_user"]:
                    raise OciValidationError("RUNTIME_USER_MISMATCH", f"{img_name} ({plat}) user mismatch")
                if pinfo["entrypoint"] != spec["entrypoint"]:
                    raise OciValidationError("RUNTIME_ENTRYPOINT_MISMATCH", f"{img_name} ({plat}) entrypoint mismatch")
                plat_manifest_map[plat] = {
                    "digest": pinfo["digest"],
                    "config_digest": pinfo["config_digest"],
                    "os": pinfo["os"],
                    "architecture": pinfo["architecture"],
                    "base_platform_digest": lock["base_images"][r_base]["platforms"][plat]["digest"],
                    "package_count": len(apk_pkgs),
                    "apk_manifest_sha256": apk_sha,
                    "layer_digests": pinfo["layer_digests"],
                    "rootfs_diff_ids": pinfo["rootfs_diff_ids"],
                }
                apk_plat_map[plat] = {
                    "apk_arch": "x86_64" if plat.endswith("amd64") else "aarch64",
                    "package_count": len(apk_pkgs),
                    "apk_manifest_sha256": apk_sha,
                }

            if apk_plat_map["linux/amd64"]["apk_manifest_sha256"] != apk_plat_map["linux/arm64"]["apk_manifest_sha256"]:
                raise OciValidationError("APK_MANIFEST_PARITY_MISMATCH", f"{img_name} APK manifest parity mismatch")
            common_apk_sha = apk_plat_map["linux/arm64"]["apk_manifest_sha256"]

            images_manifest[img_name] = {
                "image": img_name,
                "service": spec["service"],
                "dockerfile": spec["dockerfile"],
                "index_digest": oci1["index_digest"],
                "media_type": oci1["media_type"],
                "runtime_base_image": r_ref,
                "builder_base_image": b_ref,
                "runtime_user": spec["runtime_user"],
                "entrypoint": spec["entrypoint"],
                "apk_manifest_path": spec["apk_manifest_path"],
                "apk_manifest_sha256": common_apk_sha,
                "platforms": plat_manifest_map,
            }
            apk_manifests[img_name] = {
                "image": img_name,
                "dockerfile": spec["dockerfile"],
                "runtime_base_image": r_ref,
                "alpine_branch": lock["shared_apk_profiles"][profile_name]["alpine_branch"],
                "apk_repositories": lock["base_images"][r_base]["apk_repositories"],
                "pinned_apk_packages": lock["shared_apk_profiles"][profile_name]["pinned_apk_packages"],
                "installed_packages": expected_installed,
                "package_count": len(expected_installed),
                "platforms": apk_plat_map,
            }

            if args.run2_tag:
                ref2 = f"{img_name}:{args.run2_tag}"
                oci2 = inspect_oci_image_archive(
                    ref2,
                    required_plats,
                    apk_manifest_path=spec["apk_manifest_path"],
                    strict_oci_index=args.strict_oci_index,
                )
                plat_comp = {}
                for plat in required_plats:
                    apk2_bytes = oci2["apk_manifest_bytes"][plat]
                    apk2_sha = sha256_bytes(apk2_bytes)
                    apk2_pkgs = parse_apk_manifest_vv(apk2_bytes.decode("utf-8"))
                    p1 = oci1["platforms"][plat]
                    p2 = oci2["platforms"][plat]
                    plat_comp[plat] = {
                        "run1_manifest_digest": p1["digest"],
                        "run2_manifest_digest": p2["digest"],
                        "manifest_digest_identical": p1["digest"] == p2["digest"],
                        "run1_config_digest": p1["config_digest"],
                        "run2_config_digest": p2["config_digest"],
                        "config_digest_identical": p1["config_digest"] == p2["config_digest"],
                        "rootfs_diff_ids_identical": p1["rootfs_diff_ids"] == p2["rootfs_diff_ids"],
                        "layer_digests_identical": p1["layer_digests"] == p2["layer_digests"],
                        "run1_apk_manifest_sha256": apk_plat_map[plat]["apk_manifest_sha256"],
                        "run2_apk_manifest_sha256": apk2_sha,
                        "apk_inventory_identical": apk2_pkgs == installed_by_plat[plat],
                        "run1_created": p1["created"],
                        "run2_created": p2["created"],
                    }
                repro_comparison[img_name] = {
                    "run1_index_digest": oci1["index_digest"],
                    "run2_index_digest": oci2["index_digest"],
                    "index_digest_identical": oci1["index_digest"] == oci2["index_digest"],
                    "platforms": plat_comp,
                    "all_configs_identical": all(v["config_digest_identical"] for v in plat_comp.values()),
                    "all_diff_ids_identical": all(v["rootfs_diff_ids_identical"] for v in plat_comp.values()),
                    "all_apk_inventories_identical": all(v["apk_inventory_identical"] for v in plat_comp.values()),
                }

        container_manifest_doc = {
            "schema_version": "ferqora.container-image-manifest.v1",
            "phase": "P5-13A",
            "version": args.version,
            "source_commit": git_sha_full,
            "source_date_epoch": lock["source_date_epoch"],
            "required_platforms": required_plats,
            "images": images_manifest,
        }
        apk_manifests_doc = {
            "schema_version": "ferqora.apk-package-manifests.v1",
            "phase": "P5-13A",
            "version": args.version,
            "source_commit": git_sha_full,
            "images": apk_manifests,
        }

    (args.out_dir / "container-image-digests.txt").write_text("\n".join(digest_lines) + "\n", encoding="utf-8")
    (args.out_dir / "container-image-manifest.json").write_text(
        json.dumps(container_manifest_doc, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    (args.out_dir / "apk-package-manifests.json").write_text(
        json.dumps(apk_manifests_doc, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    trivy_prov = collect_trivy_provenance(
        lock=lock,
        image_refs=image_refs,
        image_index_digests=image_index_digests,
        oci_inspections=oci_inspections,
        git_sha_full=git_sha_full,
        version=args.version,
        trivy_cache_volume=args.trivy_cache_volume,
    )
    (args.out_dir / "trivy-provenance.json").write_text(
        json.dumps(trivy_prov, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    if args.repro_report_out and repro_comparison:
        args.repro_report_out.parent.mkdir(parents=True, exist_ok=True)
        args.repro_report_out.write_text(
            json.dumps(
                {
                    "source_commit": git_sha_full,
                    "source_date_epoch": lock["source_date_epoch"],
                    "run1_source": str(args.oci_dir) if args.oci_dir else args.tag,
                    "run2_source": str(args.run2_oci_dir) if args.run2_oci_dir else args.run2_tag,
                    "images": repro_comparison,
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )

    print(
        f"CONTAINER_SUPPLY_CHAIN_COLLECTED: mode={'oci_layout' if args.oci_dir else 'docker_daemon'}, "
        f"images={len(container_manifest_doc['images'])}, "
        f"verified_platform_scans={trivy_prov['platform_scan_coverage']['verified_platform_scans']}/"
        f"{trivy_prov['platform_scan_coverage']['expected_total_scans']}, "
        f"trivy_db_sha256={trivy_prov['vulnerability_db']['db_sha256'][:16]}..., "
        f"two_pass_compared={bool(repro_comparison)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
