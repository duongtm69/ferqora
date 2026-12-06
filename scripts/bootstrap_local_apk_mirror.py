#!/usr/bin/env python3
"""
FERQORA Portable Self-Hosted Immutable Alpine APK Mirror Bootstrapper (G4.1).

Enables external self-hosters to build all 5 FERQORA production Dockerfiles
reproducibly with ZERO dependency on private FERQORA infrastructure while
strictly preserving:
  - Pinned package SHA-256 verification against `deploy/compose/apk-mirror-manifest.json`
  - Cryptographic Alpine RSA signature verification against official keys extracted
    from pinned base images (`scripts/extract_alpine_keys_from_base_images.sh`)
  - Fail-closed behavior on any hash, signature, path, or manifest mismatch
  - Complete blocking of unverified rolling upstream CDN inside Dockerfiles

Subcommands:
  1. `fetch-and-verify`:
     Downloads the exact locked 84 dual-arch artifacts (or selected architectures)
     from an operator-supplied upstream mirror into a local immutable snapshot
     directory, cryptographically verifies EVERY file's SHA-256 AND Alpine RSA
     signature before committing it to disk, validates full mirror consistency
     against `deploy/compose/base-images.lock.json`, and emits a JSON report.

  2. `serve`:
     Verifies every manifest-listed file on startup (fail-closed) and serves the
     verified immutable snapshot read-only over loopback HTTP (or optional TLS
     with `--tls-cert` and `--tls-key`). Only `GET`/`HEAD` requests for exact
     manifest-allowlisted relative paths are served; all other paths return 404.
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import http.server
import json
import os
import posixpath
import shutil
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import verify_apk_mirror as vam  # noqa: E402

DEFAULT_MANIFEST = ROOT / "deploy" / "compose" / "apk-mirror-manifest.json"
DEFAULT_LOCKFILE = ROOT / "deploy" / "compose" / "base-images.lock.json"
DEFAULT_KEY_EXTRACTOR = SCRIPT_DIR / "extract_alpine_keys_from_base_images.sh"
DEFAULT_UPSTREAM_BASE = "https://dl-cdn.alpinelinux.org/alpine"


class BootstrapMirrorError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


def _fail(code: str, message: str) -> None:
    raise BootstrapMirrorError(code, message)


def _validate_relpath(relpath: str) -> str:
    norm = posixpath.normpath(relpath)
    if (
        not relpath
        or relpath.startswith("/")
        or relpath.startswith("\\")
        or ".." in norm.split("/")
        or "\\" in relpath
        or norm != relpath
    ):
        _fail("INVALID_MANIFEST_RELPATH", f"Unsafe relative path in mirror manifest: {relpath!r}")
    return norm


def _download_bounded(url: str, dest: Path, timeout_s: int = 30) -> int:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("https", "http"):
        _fail("UNSUPPORTED_UPSTREAM_SCHEME", f"Unsupported URL scheme in {url!r}")
    req = urllib.request.Request(url, headers={"User-Agent": "ferqora-portable-apk-mirror/1.0"})
    total = 0
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp, dest.open("wb") as out:
            status = getattr(resp, "status", 200)
            if status != 200:
                _fail("UPSTREAM_HTTP_ERROR", f"{url} returned HTTP {status}")
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > vam.MAX_DOWNLOAD_BYTES:
                    _fail(
                        "UPSTREAM_ARTIFACT_TOO_LARGE",
                        f"{url} exceeds {vam.MAX_DOWNLOAD_BYTES} bytes ceiling",
                    )
                out.write(chunk)
    except BootstrapMirrorError:
        raise
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        _fail("UPSTREAM_FETCH_FAILED", f"Failed fetching {url}: {exc}")
    return total


def _extract_alpine_keys(target_dir: Path, lockfile: Path) -> Path:
    target_dir.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(
        ["bash", str(DEFAULT_KEY_EXTRACTOR), "--out-dir", str(target_dir), "--lockfile", str(lockfile)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        _fail(
            "ALPINE_KEY_EXTRACTION_FAILED",
            f"extract_alpine_keys_from_base_images.sh failed ({res.returncode}): {res.stderr.strip() or res.stdout.strip()}",
        )
    return target_dir


def fetch_and_verify_mirror(
    *,
    out_dir: Path,
    upstream_base: str,
    manifest_path: Path = DEFAULT_MANIFEST,
    lockfile_path: Path = DEFAULT_LOCKFILE,
    alpine_keys_dir: Path | None = None,
    arches: tuple[str, ...] = ("x86_64", "aarch64"),
    allow_http_upstream: bool = False,
    timeout_s: int = 30,
) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(upstream_base)
    if parsed.scheme == "http" and not allow_http_upstream:
        _fail("UPSTREAM_HTTPS_REQUIRED", f"Upstream mirror must use HTTPS (got {upstream_base!r})")
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        _fail("INVALID_UPSTREAM_URL", f"Invalid upstream URL: {upstream_base!r}")

    # Validate manifest schema and lockfile binding first (fail-closed)
    lock_obj = json.loads(lockfile_path.read_text(encoding="utf-8"))
    lock_sha = vam.sha256_file(lockfile_path)
    try:
        vam.verify_mirror_manifest_file(manifest_path, lock_obj, expected_lockfile_sha256=lock_sha)
    except vam.ApkMirrorVerificationError as exc:
        _fail(exc.code, exc.message)

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    files_map = manifest.get("files") or {}
    if not isinstance(files_map, dict) or not files_map:
        _fail("EMPTY_MIRROR_MANIFEST", "apk-mirror-manifest.json has no files")

    base_clean = upstream_base.rstrip("/")
    out_dir.mkdir(parents=True, exist_ok=True)

    temp_keys_ctx = None
    try:
        if alpine_keys_dir is None:
            temp_keys_ctx = tempfile.TemporaryDirectory(prefix="ferqora-alpine-keys-")
            keys_dir = _extract_alpine_keys(Path(temp_keys_ctx.name), lockfile_path)
        else:
            keys_dir = alpine_keys_dir
            if not keys_dir.is_dir():
                _fail("MIRROR_KEYS_DIR_MISSING", f"Alpine keys dir not found: {keys_dir}")

        verified_entries: dict[str, dict[str, Any]] = {}
        reused_count = 0
        fetched_count = 0

        for relpath in sorted(files_map.keys()):
            _validate_relpath(relpath)
            arch_part = relpath.split("/")[2] if len(relpath.split("/")) >= 4 else ""
            if arch_part not in arches:
                continue
            expected_sha = str(files_map[relpath])
            dest = out_dir / relpath
            dest.parent.mkdir(parents=True, exist_ok=True)

            # Reuse already-present file only if exact SHA-256 and RSA signature verify
            if dest.is_file() and not dest.is_symlink():
                existing_sha = vam.sha256_file(dest)
                if existing_sha == expected_sha:
                    try:
                        key_name, _ = vam.verify_alpine_rsa_signature(dest, keys_dir)
                        verified_entries[relpath] = {
                            "sha256": existing_sha,
                            "bytes": dest.stat().st_size,
                            "rsa_key": key_name,
                            "source": "reused_verified",
                        }
                        reused_count += 1
                        continue
                    except vam.ApkMirrorVerificationError:
                        dest.unlink(missing_ok=True)

            with tempfile.TemporaryDirectory(prefix="ferqora-apk-stage-", dir=str(dest.parent)) as stage_dir:
                staged = Path(stage_dir) / Path(relpath).name
                url = f"{base_clean}/{relpath}"
                actual_bytes = _download_bounded(url, staged, timeout_s=timeout_s)
                actual_sha = vam.sha256_file(staged)
                if actual_sha != expected_sha:
                    _fail(
                        "SHA256_MISMATCH",
                        f"{relpath}: downloaded sha256={actual_sha} != manifest sha256={expected_sha}",
                    )
                try:
                    key_name, _ = vam.verify_alpine_rsa_signature(staged, keys_dir)
                except vam.ApkMirrorVerificationError as exc:
                    _fail(exc.code, f"{relpath}: {exc.message}")
                os.replace(staged, dest)
                verified_entries[relpath] = {
                    "sha256": actual_sha,
                    "bytes": actual_bytes,
                    "rsa_key": key_name,
                    "source": "fetched_verified",
                }
                fetched_count += 1

        # Copy manifest into snapshot directory
        shutil.copyfile(manifest_path, out_dir / "apk-mirror-manifest.json")

        # When both architectures are present, execute full offline mirror verifier
        full_mirror_verified = False
        if set(arches) >= {"x86_64", "aarch64"}:
            try:
                vam.verify_mirror(out_dir, lock_obj, alpine_keys_dir=keys_dir, expected_lockfile_sha256=lock_sha)
                full_mirror_verified = True
            except vam.ApkMirrorVerificationError as exc:
                _fail(exc.code, exc.message)

        return {
            "schema_version": "ferqora.local-apk-mirror-bootstrap.v1",
            "upstream_base": base_clean,
            "manifest_sha256": vam.sha256_file(manifest_path),
            "lockfile_sha256": vam.sha256_file(lockfile_path),
            "arches": list(arches),
            "total_verified_artifacts": len(verified_entries),
            "fetched_count": fetched_count,
            "reused_count": reused_count,
            "full_dual_arch_mirror_verified": full_mirror_verified,
            "artifacts": verified_entries,
        }
    finally:
        if temp_keys_ctx is not None:
            temp_keys_ctx.cleanup()


def load_verified_allowlist(mirror_dir: Path, manifest_path: Path | None = None) -> dict[str, Path]:
    """Fail-closed pre-serve verification of all manifest-listed files present on disk."""
    mpath = manifest_path or (mirror_dir / "apk-mirror-manifest.json")
    if not mpath.is_file() or mpath.is_symlink():
        _fail("SERVE_MANIFEST_MISSING", f"Mirror manifest missing or symlink: {mpath}")
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    files_map = manifest.get("files") or {}
    if not isinstance(files_map, dict) or not files_map:
        _fail("SERVE_MANIFEST_EMPTY", "Mirror manifest has no files")

    allowlist: dict[str, Path] = {}
    root_resolved = mirror_dir.resolve()
    for relpath, expected_sha in files_map.items():
        norm = _validate_relpath(relpath)
        candidate = mirror_dir / norm
        if not candidate.exists():
            continue
        if candidate.is_symlink() or not candidate.is_file():
            _fail("SERVE_UNSAFE_FILE", f"Mirror entry is symlink or non-file: {norm}")
        resolved = candidate.resolve()
        if root_resolved not in resolved.parents:
            _fail("SERVE_PATH_ESCAPE", f"Mirror entry escapes root: {norm}")
        actual_sha = vam.sha256_file(resolved)
        if actual_sha != str(expected_sha):
            _fail(
                "SERVE_TAMPERED_ARTIFACT",
                f"Mirror file {norm} sha256={actual_sha} != manifest {expected_sha}",
            )
        allowlist["/" + norm] = resolved

    if not allowlist:
        _fail("SERVE_NO_VERIFIED_FILES", f"No verified APK mirror files found in {mirror_dir}")
    # Also allow read-only serving of apk-mirror-manifest.json itself
    allowlist["/apk-mirror-manifest.json"] = mpath.resolve()
    return allowlist


class _ImmutableMirrorHandler(http.server.BaseHTTPRequestHandler):
    allowlist: dict[str, Path] = {}

    def _serve(self, send_body: bool) -> None:
        raw_path = urllib.parse.urlsplit(self.path).path
        if ".." in raw_path.split("/") or "\\" in raw_path or "\x00" in raw_path:
            self.send_error(404, "Not Found")
            return
        file_path = self.allowlist.get(raw_path)
        if file_path is None:
            self.send_error(404, "Not Found")
            return
        data = file_path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "public, max-age=31536000, immutable")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if send_body:
            self.wfile.write(data)

    def do_GET(self) -> None:
        self._serve(send_body=True)

    def do_HEAD(self) -> None:
        self._serve(send_body=False)

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy per-request logs unless explicitly needed
        return


def create_mirror_server(
    mirror_dir: Path,
    host: str = "127.0.0.1",
    port: int = 18080,
    manifest_path: Path | None = None,
    tls_cert: Path | None = None,
    tls_key: Path | None = None,
) -> http.server.ThreadingHTTPServer:
    allowlist = load_verified_allowlist(mirror_dir, manifest_path=manifest_path)

    class BoundHandler(_ImmutableMirrorHandler):
        pass

    BoundHandler.allowlist = allowlist
    httpd = http.server.ThreadingHTTPServer((host, port), BoundHandler)
    if tls_cert or tls_key:
        if not (tls_cert and tls_key):
            httpd.server_close()
            _fail("TLS_CONFIG_INCOMPLETE", "Both --tls-cert and --tls-key are required for HTTPS")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(tls_cert), keyfile=str(tls_key))
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    return httpd


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FERQORA Portable Immutable APK Mirror Bootstrapper")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_fetch = sub.add_parser("fetch-and-verify", help="Fetch and cryptographically verify pinned APK mirror locally")
    p_fetch.add_argument("--out-dir", type=Path, required=True)
    p_fetch.add_argument("--upstream-base", default=DEFAULT_UPSTREAM_BASE)
    p_fetch.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    p_fetch.add_argument("--lockfile", type=Path, default=DEFAULT_LOCKFILE)
    p_fetch.add_argument("--alpine-keys-dir", type=Path, default=None)
    p_fetch.add_argument("--arches", default="x86_64,aarch64")
    p_fetch.add_argument("--allow-http-upstream", action="store_true")
    p_fetch.add_argument("--report-out", type=Path, default=None)

    p_serve = sub.add_parser("serve", help="Serve a verified immutable local APK mirror read-only")
    p_serve.add_argument("--mirror-dir", type=Path, required=True)
    p_serve.add_argument("--manifest", type=Path, default=None)
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=18080)
    p_serve.add_argument("--tls-cert", type=Path, default=None)
    p_serve.add_argument("--tls-key", type=Path, default=None)

    args = parser.parse_args(argv)
    try:
        if args.cmd == "fetch-and-verify":
            arches = tuple(a.strip() for a in args.arches.split(",") if a.strip())
            report = fetch_and_verify_mirror(
                out_dir=args.out_dir,
                upstream_base=args.upstream_base,
                manifest_path=args.manifest,
                lockfile_path=args.lockfile,
                alpine_keys_dir=args.alpine_keys_dir,
                arches=arches,
                allow_http_upstream=args.allow_http_upstream,
            )
            if args.report_out:
                args.report_out.parent.mkdir(parents=True, exist_ok=True)
                args.report_out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(
                f"PORTABLE_APK_MIRROR_BOOTSTRAPPED: artifacts={report['total_verified_artifacts']}, "
                f"fetched={report['fetched_count']}, reused={report['reused_count']}, "
                f"dual_arch_verified={report['full_dual_arch_mirror_verified']}"
            )
            return 0
        if args.cmd == "serve":
            httpd = create_mirror_server(
                mirror_dir=args.mirror_dir,
                host=args.host,
                port=args.port,
                manifest_path=args.manifest,
                tls_cert=args.tls_cert,
                tls_key=args.tls_key,
            )
            scheme = "https" if args.tls_cert else "http"
            bound_host, bound_port = httpd.server_address[:2]
            print(
                f"PORTABLE_APK_MIRROR_SERVING: url={scheme}://{bound_host}:{bound_port}, "
                f"allowlisted_files={len(httpd.RequestHandlerClass.allowlist)}",
                flush=True,
            )
            try:
                httpd.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                httpd.server_close()
            return 0
    except BootstrapMirrorError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
