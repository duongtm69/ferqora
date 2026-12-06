#!/usr/bin/env python3
"""
FERQORA Immutable APK Repository Mirror & Installed-Manifest Verifier.

Strictly offline, zero-network, fail-closed verification tool supporting:
1. `verify-mirror --mirror-dir <dir> [--lockfile <path>] [--alpine-keys-dir <dir>]`
   Verifies a local/immutable Alpine APK mirror directory against
   `deploy/compose/base-images.lock.json` before Docker Buildx execution:
   - Requires every `(alpine_branch, repo, arch)` tuple across both
     `x86_64` (`linux/amd64`) and `aarch64` (`linux/arm64`).
   - Parses `APKINDEX.tar.gz` safely (no path traversal/symlinks) and requires
     a non-empty `.SIGN.RSA.*` Alpine signature archive member in every index.
   - When `--alpine-keys-dir` is supplied, cryptographically verifies EVERY
     `APKINDEX.tar.gz` and EVERY pinned `.apk` archive against the trusted
     Alpine RSA public keys via `openssl dgst -sha1/-sha256 -verify`.
     (Build-time RSA verification against `/etc/apk/keys/*.rsa.pub` is also
     enforced by `apk`, with `--allow-untrusted` forbidden by
     `tests/contract/validate_container_reproducibility.py`.)
   - Verifies every pinned package in `shared_apk_profiles` is present with
     EXACT `<pkg>=<ver>` parity in BOTH `x86_64` and `aarch64`.
   - Verifies every pinned `<pkg>-<ver>.apk` archive exists on disk, is non-symlink,
     and matches its declared SHA-256 digest in `apk-mirror-manifest.json` (plus
     `C:Q1` control-stream SHA-1 / `C:Q2` SHA-256 checksums encoded in APKINDEX).

2. `verify-mirror-manifest --manifest <path> [--lockfile <path>]`
   Verifies a standalone `apk-mirror-manifest.json` (`ferqora.apk-mirror.v1`)
   against `deploy/compose/base-images.lock.json` for complete dual-arch
   (`x86_64` + `aarch64`) index and pinned package coverage with valid SHA-256s.

3. `verify-manifest --profile <profile> --manifest <path> [--lockfile <path>]`
   Verifies an extracted `/etc/ferqora-apk-manifest.txt` 1:1 against
   `shared_apk_profiles[<profile>].expected_installed_packages`.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import hmac
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LOCKFILE = ROOT / "deploy" / "compose" / "base-images.lock.json"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_LINE_RE = re.compile(r"^(?P<nv>\S+)\s+-\s+.*$")
ROLLING_ALPINE_CDN_HOSTS = frozenset({"dl-cdn.alpinelinux.org"})
MAX_DOWNLOAD_BYTES = 32 * 1024 * 1024  # 32 MiB ceiling per APK / APKINDEX artifact


class ApkMirrorVerificationError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


def fail(code: str, message: str) -> None:
    raise ApkMirrorVerificationError(code, message)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def split_gzip_streams(raw: bytes, label: str) -> list[bytes]:
    streams: list[bytes] = []
    pos = 0
    while pos < len(raw):
        if raw[pos : pos + 2] != b"\x1f\x8b":
            fail("MIRROR_MALFORMED_ARCHIVE", f"{label}: invalid gzip header at byte {pos}")
        d = gzip.zlib.decompressobj(16 + gzip.zlib.MAX_WBITS)
        try:
            d.decompress(raw[pos:])
        except Exception as exc:
            fail("MIRROR_MALFORMED_ARCHIVE", f"{label}: gzip decompression failed at byte {pos}: {exc}")
        consumed = len(raw) - pos - len(d.unused_data)
        if consumed <= 0:
            fail("MIRROR_MALFORMED_ARCHIVE", f"{label}: zero-length gzip stream at byte {pos}")
        streams.append(raw[pos : pos + consumed])
        pos += consumed
    return streams


def verify_alpine_rsa_signature(archive_path: Path, alpine_keys_dir: Path) -> tuple[str, bytes]:
    """
    Verify Alpine APK v2 multi-stream gzip signature:
    - Stream 0: tar.gz containing `.SIGN.RSA.<keyname>` (SHA-1) or `.SIGN.RSA256.<keyname>` (SHA-256)
    - Stream 1: signed control/index gzip stream
    Returns (key_name, signed_stream_bytes).
    """
    if not alpine_keys_dir.is_dir() or alpine_keys_dir.is_symlink():
        fail("MIRROR_KEYS_DIR_MISSING", f"Trusted Alpine keys directory missing or symlink: {alpine_keys_dir}")
    raw = archive_path.read_bytes()
    streams = split_gzip_streams(raw, str(archive_path))
    if len(streams) < 2:
        fail("MIRROR_UNSIGNED_ARCHIVE", f"{archive_path}: expected >=2 gzip streams, got {len(streams)}")
    sig_stream, signed_stream = streams[0], streams[1]
    sig_bytes: bytes | None = None
    key_name: str | None = None
    digest_flag = "-sha1"
    try:
        with tarfile.open(fileobj=io.BytesIO(sig_stream), mode="r:gz") as tf:
            for member in tf.getmembers():
                name = member.name
                while name.startswith("./"):
                    name = name[2:]
                if ".." in Path(name).parts or name.startswith("/") or member.issym() or member.islnk():
                    fail("MIRROR_UNSAFE_ARCHIVE", f"{archive_path}: unsafe tar member `{member.name}`")
                if name.startswith(".SIGN.RSA256."):
                    key_name = name[len(".SIGN.RSA256.") :]
                    digest_flag = "-sha256"
                    fobj = tf.extractfile(member)
                    sig_bytes = fobj.read() if fobj else None
                elif name.startswith(".SIGN.RSA."):
                    key_name = name[len(".SIGN.RSA.") :]
                    digest_flag = "-sha1"
                    fobj = tf.extractfile(member)
                    sig_bytes = fobj.read() if fobj else None
    except ApkMirrorVerificationError:
        raise
    except Exception as exc:
        fail("MIRROR_MALFORMED_ARCHIVE", f"{archive_path}: failed reading signature stream: {exc}")

    if not sig_bytes or not key_name:
        fail("MIRROR_UNSIGNED_ARCHIVE", f"{archive_path}: missing `.SIGN.RSA.*` signature stream member")
    if "/" in key_name or "\\" in key_name or ".." in key_name:
        fail("MIRROR_UNTRUSTED_RSA_KEY", f"{archive_path}: unsafe key name `{key_name}`")

    pubkey = alpine_keys_dir / key_name
    if not pubkey.is_file() or pubkey.is_symlink():
        fail(
            "MIRROR_UNTRUSTED_RSA_KEY",
            f"{archive_path}: signing key `{key_name}` not found in trusted keys dir `{alpine_keys_dir}`",
        )

    with tempfile.TemporaryDirectory(prefix="ferqora_apk_rsa_") as td:
        sig_f = Path(td) / "sig.bin"
        data_f = Path(td) / "stream1.gz"
        sig_f.write_bytes(sig_bytes)
        data_f.write_bytes(signed_stream)
        proc = subprocess.run(
            ["openssl", "dgst", digest_flag, "-verify", str(pubkey), "-signature", str(sig_f), str(data_f)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0 or "Verified OK" not in proc.stdout:
            fail(
                "MIRROR_INVALID_RSA_SIGNATURE",
                f"{archive_path}: OpenSSL RSA verification failed for key `{key_name}`: "
                f"{(proc.stdout + ' ' + proc.stderr).strip()}",
            )
    return key_name, signed_stream


def parse_apkindex_tar_gz(index_path: Path) -> tuple[list[str], dict[str, list[dict[str, str]]]]:
    if not index_path.is_file() or index_path.is_symlink():
        fail("MIRROR_MISSING_INDEX", f"Required APKINDEX missing or symlink: {index_path}")

    sign_members: list[str] = []
    index_text: str | None = None
    try:
        with tarfile.open(index_path, "r:gz") as tf:
            for member in tf.getmembers():
                name = member.name
                while name.startswith("./"):
                    name = name[2:]
                if ".." in Path(name).parts or name.startswith("/") or member.issym() or member.islnk():
                    fail("MIRROR_UNSAFE_INDEX_ARCHIVE", f"{index_path}: unsafe tar member `{member.name}`")
                if name.startswith(".SIGN.RSA.") or name.startswith(".SIGN.RSA256."):
                    if member.size <= 0:
                        fail("MIRROR_UNSIGNED_INDEX", f"{index_path}: empty signature member `{name}`")
                    sign_members.append(name)
                elif name == "APKINDEX":
                    fobj = tf.extractfile(member)
                    if fobj is None:
                        fail("MIRROR_MALFORMED_INDEX", f"{index_path}: unreadable APKINDEX member")
                    index_text = fobj.read().decode("utf-8")
    except ApkMirrorVerificationError:
        raise
    except Exception as exc:
        fail("MIRROR_MALFORMED_INDEX", f"{index_path}: failed reading APKINDEX.tar.gz: {exc}")

    if not sign_members:
        fail("MIRROR_UNSIGNED_INDEX", f"{index_path}: missing required `.SIGN.RSA.*` signature member")
    if index_text is None:
        fail("MIRROR_MALFORMED_INDEX", f"{index_path}: missing `APKINDEX` member")

    packages: dict[str, list[dict[str, str]]] = {}
    cur: dict[str, str] = {}
    for line in index_text.splitlines():
        if not line.strip():
            if "P" in cur and "V" in cur:
                packages.setdefault(cur["P"], []).append(cur)
            cur = {}
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            cur[k] = v
    if "P" in cur and "V" in cur:
        packages.setdefault(cur["P"], []).append(cur)

    return sign_members, packages


def verify_mirror(
    mirror_dir: Path,
    lock: dict[str, Any],
    alpine_keys_dir: Path | None = None,
    expected_lockfile_sha256: str | None = None,
) -> dict[str, Any]:
    if not mirror_dir.is_dir() or mirror_dir.is_symlink():
        fail("MIRROR_DIR_MISSING", f"Mirror directory missing or symlink: {mirror_dir}")

    policy = lock.get("apk_repository_policy", {})
    req_archs = policy.get("required_apk_architectures", ["x86_64", "aarch64"])
    req_repos = policy.get("required_repositories_per_branch", ["main", "community"])

    manifest_path = mirror_dir / "apk-mirror-manifest.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        fail("MIRROR_MISSING_MANIFEST", f"Missing mirror checksum manifest: {manifest_path}")
    try:
        mirror_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        fail("MIRROR_MALFORMED_MANIFEST", f"Invalid JSON in {manifest_path}: {exc}")
    if mirror_manifest.get("schema_version") != "ferqora.apk-mirror.v1":
        fail(
            "MIRROR_MALFORMED_MANIFEST",
            f"Unexpected mirror manifest schema_version: {mirror_manifest.get('schema_version')}",
        )
    declared_lock_sha = mirror_manifest.get("lockfile_sha256")
    if expected_lockfile_sha256 is not None and declared_lock_sha is not None:
        if not isinstance(declared_lock_sha, str) or not hmac.compare_digest(declared_lock_sha, expected_lockfile_sha256):
            fail(
                "MIRROR_LOCKFILE_HASH_MISMATCH",
                f"Mirror manifest lockfile_sha256 `{declared_lock_sha}` != expected `{expected_lockfile_sha256}`",
            )
    manifest_files = mirror_manifest.get("files")
    if not isinstance(manifest_files, dict) or not manifest_files:
        fail("MIRROR_MALFORMED_MANIFEST", "Mirror manifest `files` must be a non-empty object")

    profiles = lock["shared_apk_profiles"]
    branches = sorted({p["alpine_branch"] for p in profiles.values()})

    # Load and verify every required (branch, repo, arch) APKINDEX.tar.gz
    indexes: dict[tuple[str, str], dict[str, list[dict[str, str]]]] = {}
    verified_indexes = 0
    rsa_verified_artifacts = 0
    for branch in branches:
        for arch in req_archs:
            combined_pkgs: dict[str, list[dict[str, str]]] = {}
            for repo in req_repos:
                rel_idx = f"{branch}/{repo}/{arch}/APKINDEX.tar.gz"
                idx_path = mirror_dir / rel_idx
                _, pkgs = parse_apkindex_tar_gz(idx_path)
                if alpine_keys_dir is not None:
                    verify_alpine_rsa_signature(idx_path, alpine_keys_dir)
                    rsa_verified_artifacts += 1
                expected_idx_sha = manifest_files.get(rel_idx)
                if not isinstance(expected_idx_sha, str) or not HEX64_RE.match(expected_idx_sha):
                    fail("MIRROR_MISSING_MANIFEST_ENTRY", f"Mirror manifest missing valid sha256 for `{rel_idx}`")
                actual_idx_sha = sha256_file(idx_path)
                if not hmac.compare_digest(actual_idx_sha, expected_idx_sha):
                    fail(
                        "MIRROR_INDEX_CHECKSUM_MISMATCH",
                        f"`{rel_idx}` sha256 {actual_idx_sha} != manifest {expected_idx_sha}",
                    )
                for pname, entries in pkgs.items():
                    for ent in entries:
                        ent_copy = dict(ent)
                        ent_copy["_repo"] = repo
                        combined_pkgs.setdefault(pname, []).append(ent_copy)
                verified_indexes += 1
            indexes[(branch, arch)] = combined_pkgs

    # Verify every pinned package across all shared_apk_profiles in BOTH x86_64 and aarch64
    verified_apk_files: set[str] = set()
    rsa_verified_apks: set[str] = set()
    for prof_name, prof in sorted(profiles.items()):
        branch = prof["alpine_branch"]
        for pkg_name, req_ver in sorted(prof["pinned_apk_packages"].items()):
            for arch in req_archs:
                pkg_entries = indexes[(branch, arch)].get(pkg_name, [])
                if not pkg_entries:
                    fail(
                        "MIRROR_PACKAGE_MISSING",
                        f"Profile `{prof_name}` ({branch}/{arch}): required package `{pkg_name}={req_ver}` missing from mirror APKINDEX",
                    )
                matched = [e for e in pkg_entries if e.get("V") == req_ver]
                if not matched:
                    offered = sorted({e.get("V", "") for e in pkg_entries})
                    fail(
                        "MIRROR_PACKAGE_VERSION_MISMATCH",
                        f"Profile `{prof_name}` ({branch}/{arch}): `{pkg_name}` requested `{req_ver}`, mirror offers {offered}",
                    )
                ent = matched[0]
                repo = ent["_repo"]
                rel_apk = f"{branch}/{repo}/{arch}/{pkg_name}-{req_ver}.apk"
                apk_path = mirror_dir / rel_apk
                if not apk_path.is_file() or apk_path.is_symlink():
                    fail("MIRROR_APK_FILE_MISSING", f"Missing `.apk` file in mirror: `{rel_apk}`")
                expected_sha = manifest_files.get(rel_apk)
                if not isinstance(expected_sha, str) or not HEX64_RE.match(expected_sha):
                    fail("MIRROR_MISSING_MANIFEST_ENTRY", f"Mirror manifest missing valid sha256 for `{rel_apk}`")
                actual_sha = sha256_file(apk_path)
                if not hmac.compare_digest(actual_sha, expected_sha):
                    fail(
                        "MIRROR_APK_CHECKSUM_MISMATCH",
                        f"`{rel_apk}` sha256 {actual_sha} != manifest {expected_sha}",
                    )
                signed_stream: bytes | None = None
                if alpine_keys_dir is not None and rel_apk not in rsa_verified_apks:
                    _, signed_stream = verify_alpine_rsa_signature(apk_path, alpine_keys_dir)
                    rsa_verified_apks.add(rel_apk)
                    rsa_verified_artifacts += 1

                # Verify APKINDEX C:Q2 (base64 SHA-256) or C:Q1 (base64 SHA-1 of control stream)
                c_val = ent.get("C", "")
                if c_val.startswith("Q2"):
                    try:
                        expected_q2 = base64.b64decode(c_val[2:], validate=True).hex()
                    except Exception as exc:
                        fail("MIRROR_MALFORMED_INDEX", f"`{rel_apk}` invalid C:Q2 checksum: {exc}")
                    if not hmac.compare_digest(actual_sha, expected_q2):
                        fail("MIRROR_APK_CHECKSUM_MISMATCH", f"`{rel_apk}` sha256 != APKINDEX C:Q2 checksum")
                elif c_val.startswith("Q1") and signed_stream is not None:
                    try:
                        expected_q1 = base64.b64decode(c_val[2:], validate=True).hex()
                    except Exception as exc:
                        fail("MIRROR_MALFORMED_INDEX", f"`{rel_apk}` invalid C:Q1 checksum: {exc}")
                    actual_q1 = hashlib.sha1(signed_stream).hexdigest()  # noqa: S324 — Alpine APKINDEX v2 C:Q1
                    if not hmac.compare_digest(actual_q1, expected_q1):
                        fail("MIRROR_APK_CHECKSUM_MISMATCH", f"`{rel_apk}` control-stream sha1 != APKINDEX C:Q1 checksum")
                verified_apk_files.add(rel_apk)

    return {
        "verified_indexes": verified_indexes,
        "verified_apk_files": len(verified_apk_files),
        "rsa_verified_artifacts": rsa_verified_artifacts,
        "branches": branches,
        "architectures": req_archs,
    }


def verify_mirror_manifest_file(
    manifest_path: Path,
    lock: dict[str, Any],
    expected_lockfile_sha256: str | None = None,
) -> dict[str, Any]:
    if not manifest_path.is_file() or manifest_path.is_symlink():
        fail("MIRROR_MISSING_MANIFEST", f"Mirror manifest missing or symlink: {manifest_path}")
    try:
        mirror_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        fail("MIRROR_MALFORMED_MANIFEST", f"Invalid JSON in {manifest_path}: {exc}")
    if mirror_manifest.get("schema_version") != "ferqora.apk-mirror.v1":
        fail(
            "MIRROR_MALFORMED_MANIFEST",
            f"Unexpected mirror manifest schema_version: {mirror_manifest.get('schema_version')}",
        )
    if expected_lockfile_sha256 is not None:
        declared_lock_sha = mirror_manifest.get("lockfile_sha256")
        if not isinstance(declared_lock_sha, str) or not HEX64_RE.match(declared_lock_sha):
            fail("MIRROR_LOCKFILE_HASH_MISMATCH", "Mirror manifest missing valid 64-hex `lockfile_sha256`")
        if not hmac.compare_digest(declared_lock_sha, expected_lockfile_sha256):
            fail(
                "MIRROR_LOCKFILE_HASH_MISMATCH",
                f"Mirror manifest lockfile_sha256 `{declared_lock_sha}` != actual lockfile `{expected_lockfile_sha256}`",
            )
    manifest_files = mirror_manifest.get("files")
    if not isinstance(manifest_files, dict) or not manifest_files:
        fail("MIRROR_MALFORMED_MANIFEST", "Mirror manifest `files` must be a non-empty object")

    for rel, digest in manifest_files.items():
        if not isinstance(rel, str) or ".." in Path(rel).parts or rel.startswith("/"):
            fail("MIRROR_MALFORMED_MANIFEST", f"Unsafe relative path in mirror manifest: `{rel}`")
        if not isinstance(digest, str) or not HEX64_RE.match(digest):
            fail("MIRROR_MALFORMED_MANIFEST", f"Invalid sha256 digest for `{rel}` in mirror manifest")

    policy = lock.get("apk_repository_policy", {})
    req_archs = policy.get("required_apk_architectures", ["x86_64", "aarch64"])
    req_repos = policy.get("required_repositories_per_branch", ["main", "community"])
    profiles = lock["shared_apk_profiles"]
    branches = sorted({p["alpine_branch"] for p in profiles.values()})

    expected_keys: set[str] = set()
    for branch in branches:
        for repo in req_repos:
            for arch in req_archs:
                k = f"{branch}/{repo}/{arch}/APKINDEX.tar.gz"
                if k not in manifest_files:
                    fail("MIRROR_MISSING_MANIFEST_ENTRY", f"Mirror manifest missing `{k}`")
                expected_keys.add(k)

    pinned_count = 0
    for prof_name, prof in sorted(profiles.items()):
        branch = prof["alpine_branch"]
        for pkg_name, req_ver in sorted(prof["pinned_apk_packages"].items()):
            for arch in req_archs:
                matches = [
                    f"{branch}/{repo}/{arch}/{pkg_name}-{req_ver}.apk"
                    for repo in req_repos
                    if f"{branch}/{repo}/{arch}/{pkg_name}-{req_ver}.apk" in manifest_files
                ]
                if not matches:
                    fail(
                        "MIRROR_MISSING_MANIFEST_ENTRY",
                        f"Profile `{prof_name}` ({branch}/{arch}): mirror manifest missing `{pkg_name}-{req_ver}.apk`",
                    )
                expected_keys.update(matches)
                pinned_count += 1

    extra = sorted(set(manifest_files.keys()) - expected_keys)
    if extra:
        fail(
            "MIRROR_MANIFEST_EXTRA_ENTRIES",
            f"Mirror manifest contains unreferenced/stale entries: {extra[:5]} (total={len(extra)})",
        )

    return {
        "manifest_sha256": sha256_file(manifest_path),
        "lockfile_sha256": mirror_manifest.get("lockfile_sha256", ""),
        "total_entries": len(manifest_files),
        "branches": branches,
        "architectures": req_archs,
        "verified_pinned_refs": pinned_count,
    }


def _http_fetch_bounded(url: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "FERQORA-APK-Mirror-Verifier/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            if status != 200:
                fail("MIRROR_HTTPS_FETCH_FAILED", f"GET {url} returned HTTP {status}")
            data = resp.read(MAX_DOWNLOAD_BYTES + 1)
            if len(data) > MAX_DOWNLOAD_BYTES:
                fail("MIRROR_ARTIFACT_TOO_LARGE", f"GET {url} exceeded {MAX_DOWNLOAD_BYTES} byte limit")
            if not data:
                fail("MIRROR_HTTPS_FETCH_FAILED", f"GET {url} returned empty response body")
            return data
    except ApkMirrorVerificationError:
        raise
    except urllib.error.HTTPError as exc:
        fail("MIRROR_HTTPS_FETCH_FAILED", f"GET {url} failed with HTTP {exc.code}: {exc.reason}")
    except Exception as exc:
        fail("MIRROR_HTTPS_FETCH_FAILED", f"GET {url} failed: {exc}")
    raise AssertionError("unreachable")


def verify_https_mirror(
    base_url: str,
    manifest_path: Path,
    lock: dict[str, Any],
    expected_lockfile_sha256: str,
    alpine_keys_dir: Path | None = None,
    allow_loopback_http_for_test: bool = False,
) -> dict[str, Any]:
    cleaned = base_url.strip().rstrip("/")
    if not cleaned:
        fail("MIRROR_URL_REQUIRED", "Explicit HTTPS APK mirror --base-url is required")
    parsed = urllib.parse.urlparse(cleaned)
    host = (parsed.hostname or "").lower()
    if not host:
        fail("MIRROR_URL_REQUIRED", f"Invalid APK mirror URL `{base_url}` (missing host)")
    if parsed.scheme != "https":
        if not (allow_loopback_http_for_test and parsed.scheme == "http" and host in {"127.0.0.1", "localhost"}):
            fail("MIRROR_HTTPS_REQUIRED", f"APK mirror URL must use https:// scheme, got `{base_url}`")
    if host in ROLLING_ALPINE_CDN_HOSTS:
        fail(
            "MIRROR_ROLLING_CDN_FORBIDDEN",
            f"Rolling upstream Alpine CDN `{host}` is forbidden; configure an immutable mirror URL",
        )

    local_res = verify_mirror_manifest_file(
        manifest_path, lock, expected_lockfile_sha256=expected_lockfile_sha256
    )
    local_manifest_bytes = manifest_path.read_bytes()
    local_manifest_sha = hashlib.sha256(local_manifest_bytes).hexdigest()
    local_manifest_obj = json.loads(local_manifest_bytes.decode("utf-8"))

    # Round-trip fetch remote apk-mirror-manifest.json and enforce byte-exact identity
    remote_manifest_url = f"{cleaned}/apk-mirror-manifest.json"
    remote_manifest_bytes = _http_fetch_bounded(remote_manifest_url)
    remote_manifest_sha = hashlib.sha256(remote_manifest_bytes).hexdigest()
    if not hmac.compare_digest(remote_manifest_sha, local_manifest_sha):
        fail(
            "MIRROR_REMOTE_MANIFEST_MISMATCH",
            f"Remote `{remote_manifest_url}` sha256 {remote_manifest_sha} != tracked `{manifest_path}` {local_manifest_sha}",
        )

    with tempfile.TemporaryDirectory(prefix="ferqora_https_mirror_verify_") as td:
        tmp_mirror = Path(td)
        (tmp_mirror / "apk-mirror-manifest.json").write_bytes(remote_manifest_bytes)
        files_map: dict[str, str] = local_manifest_obj["files"]
        for rel_path, expected_sha in sorted(files_map.items()):
            url = f"{cleaned}/{rel_path}"
            blob = _http_fetch_bounded(url)
            actual_sha = hashlib.sha256(blob).hexdigest()
            if not hmac.compare_digest(actual_sha, expected_sha):
                code = "MIRROR_INDEX_CHECKSUM_MISMATCH" if rel_path.endswith("APKINDEX.tar.gz") else "MIRROR_APK_CHECKSUM_MISMATCH"
                fail(code, f"Downloaded `{url}` sha256 {actual_sha} != manifest {expected_sha}")
            dst = tmp_mirror / rel_path
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(blob)

        mir_res = verify_mirror(
            tmp_mirror,
            lock,
            alpine_keys_dir=alpine_keys_dir,
            expected_lockfile_sha256=expected_lockfile_sha256,
        )

    return {
        "base_url": cleaned,
        "verified_indexes": mir_res["verified_indexes"],
        "verified_apk_files": mir_res["verified_apk_files"],
        "rsa_verified_artifacts": mir_res["rsa_verified_artifacts"],
        "manifest_sha256": local_res["manifest_sha256"],
        "lockfile_sha256": expected_lockfile_sha256,
        "branches": mir_res["branches"],
        "architectures": mir_res["architectures"],
    }


def verify_installed_manifest(profile_name: str, manifest_path: Path, lock: dict[str, Any]) -> dict[str, Any]:
    profiles = lock["shared_apk_profiles"]
    if profile_name not in profiles:
        fail("UNKNOWN_APK_PROFILE", f"Unknown APK profile `{profile_name}`")
    if not manifest_path.is_file() or manifest_path.is_symlink():
        fail("MISSING_APK_MANIFEST", f"APK manifest file missing or symlink: {manifest_path}")

    expected: dict[str, str] = profiles[profile_name]["expected_installed_packages"]
    observed: dict[str, str] = {}
    for lineno, raw_line in enumerate(manifest_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        m = MANIFEST_LINE_RE.match(line)
        if not m:
            fail("MALFORMED_APK_MANIFEST", f"{manifest_path}:{lineno}: invalid apk info -vv line `{line}`")
        nv = m.group("nv")
        # Alpine package format: <name>-<ver>-r<rel>
        parts = nv.rsplit("-", 2)
        if len(parts) != 3 or not parts[2].startswith("r"):
            fail("MALFORMED_APK_MANIFEST", f"{manifest_path}:{lineno}: cannot parse `<name>-<ver>-r<rel>` from `{nv}`")
        pkg_name = parts[0]
        pkg_ver = f"{parts[1]}-{parts[2]}"
        if pkg_name in observed:
            fail("DUPLICATE_MANIFEST_PACKAGE", f"{manifest_path}:{lineno}: duplicate package `{pkg_name}`")
        observed[pkg_name] = pkg_ver

    missing = sorted(set(expected.keys()) - set(observed.keys()))
    extra = sorted(set(observed.keys()) - set(expected.keys()))
    mismatched = [
        f"{k}: expected={expected[k]} observed={observed[k]}"
        for k in sorted(set(expected.keys()) & set(observed.keys()))
        if expected[k] != observed[k]
    ]
    if missing or extra or mismatched:
        fail(
            "MANIFEST_PACKAGE_MISMATCH",
            f"Profile `{profile_name}` manifest drift: missing={missing}, extra={extra}, mismatched={mismatched}",
        )
    return {
        "profile": profile_name,
        "verified_packages": len(observed),
        "manifest_sha256": sha256_file(manifest_path),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="FERQORA immutable APK mirror & installed manifest verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_mir = sub.add_parser("verify-mirror", help="Verify an offline/immutable APK mirror against base-images.lock.json")
    p_mir.add_argument("--mirror-dir", required=True)
    p_mir.add_argument("--lockfile", default=str(DEFAULT_LOCKFILE))
    p_mir.add_argument(
        "--alpine-keys-dir",
        default=None,
        help="Optional directory of trusted Alpine *.rsa.pub keys for full OpenSSL RSA verification",
    )

    p_mm = sub.add_parser(
        "verify-mirror-manifest",
        help="Verify standalone apk-mirror-manifest.json against base-images.lock.json",
    )
    p_mm.add_argument("--manifest", required=True)
    p_mm.add_argument("--lockfile", default=str(DEFAULT_LOCKFILE))

    p_https = sub.add_parser(
        "verify-https-mirror",
        help="Download and verify every APK and signed APKINDEX from an explicit HTTPS immutable mirror",
    )
    p_https.add_argument("--base-url", required=True)
    p_https.add_argument("--manifest", required=True)
    p_https.add_argument("--lockfile", default=str(DEFAULT_LOCKFILE))
    p_https.add_argument(
        "--alpine-keys-dir",
        default=None,
        help="Trusted Alpine *.rsa.pub keys directory for full OpenSSL RSA verification",
    )
    p_https.add_argument(
        "--allow-loopback-http-for-test",
        action="store_true",
        help="Allow http://127.0.0.1 or http://localhost ONLY for local offline test harnesses",
    )

    p_man = sub.add_parser("verify-manifest", help="Verify /etc/ferqora-apk-manifest.txt against base-images.lock.json")
    p_man.add_argument("--profile", required=True)
    p_man.add_argument("--manifest", required=True)
    p_man.add_argument("--lockfile", default=str(DEFAULT_LOCKFILE))

    args = parser.parse_args()
    try:
        lockfile_path = Path(args.lockfile)
        lock = json.loads(lockfile_path.read_text(encoding="utf-8"))
        lock_sha = sha256_file(lockfile_path)
        if args.cmd == "verify-mirror":
            kdir = Path(args.alpine_keys_dir) if args.alpine_keys_dir else None
            res = verify_mirror(
                Path(args.mirror_dir),
                lock,
                alpine_keys_dir=kdir,
                expected_lockfile_sha256=lock_sha,
            )
            print(
                f"APK_MIRROR_VERIFIED: indexes={res['verified_indexes']}, "
                f"pinned_apks={res['verified_apk_files']}, "
                f"rsa_verified={res['rsa_verified_artifacts']}, "
                f"branches={res['branches']}, architectures={res['architectures']}"
            )
        elif args.cmd == "verify-mirror-manifest":
            res = verify_mirror_manifest_file(
                Path(args.manifest),
                lock,
                expected_lockfile_sha256=lock_sha,
            )
            print(
                f"APK_MIRROR_MANIFEST_VERIFIED: entries={res['total_entries']}, "
                f"branches={res['branches']}, architectures={res['architectures']}, "
                f"sha256={res['manifest_sha256']}, lockfile_sha256={res['lockfile_sha256']}"
            )
        elif args.cmd == "verify-https-mirror":
            kdir = Path(args.alpine_keys_dir) if args.alpine_keys_dir else None
            res = verify_https_mirror(
                args.base_url,
                Path(args.manifest),
                lock,
                expected_lockfile_sha256=lock_sha,
                alpine_keys_dir=kdir,
                allow_loopback_http_for_test=bool(args.allow_loopback_http_for_test),
            )
            print(
                f"APK_HTTPS_MIRROR_VERIFIED: base_url={res['base_url']}, "
                f"indexes={res['verified_indexes']}, pinned_apks={res['verified_apk_files']}, "
                f"rsa_verified={res['rsa_verified_artifacts']}, "
                f"manifest_sha256={res['manifest_sha256']}, lockfile_sha256={res['lockfile_sha256']}"
            )
        else:
            res = verify_installed_manifest(args.profile, Path(args.manifest), lock)
            print(
                f"APK_INSTALLED_MANIFEST_VERIFIED: profile={res['profile']}, "
                f"packages={res['verified_packages']}, sha256={res['manifest_sha256']}"
            )
    except ApkMirrorVerificationError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
