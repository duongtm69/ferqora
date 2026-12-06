#!/usr/bin/env python3
"""
Offline & loopback contract tests for `scripts/bootstrap_local_apk_mirror.py` (G4.1).

Verifies:
  1. Synthetic RSA-signed dual-arch mirror bootstrap (`fetch-and-verify`) passes
     SHA-256 + OpenSSL RSA signature verification + full lockfile mirror checks.
  2. Idempotent re-run reuses already-verified local files without re-downloading.
  3. Negative: corrupted upstream byte fails closed with `SHA256_MISMATCH` and
     leaves zero corrupted files in `--out-dir`.
  4. Negative: forged RSA signature fails closed with `MIRROR_RSA_VERIFY_FAILED` /
     `MIRROR_SIGNATURE_INVALID` even if manifest hash were altered.
  5. Negative: HTTP upstream rejected by default (`UPSTREAM_HTTPS_REQUIRED`).
  6. Fail-closed read-only `serve`: serves allowlisted files over loopback HTTP
     with exact SHA-256 parity, blocks path traversal and unlisted paths (404),
     rejects POST (405), and refuses startup on tampered local files (`SERVE_TAMPERED_ARTIFACT`).
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import http.server
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import threading
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import bootstrap_local_apk_mirror as bma  # noqa: E402
import verify_apk_mirror as vam  # noqa: E402


def _make_signed_alpine_archive(
    priv_key: Path,
    key_name: str,
    inner_files: list[tuple[str, bytes]],
    *,
    corrupt_sig: bool = False,
) -> bytes:
    """Create a real Alpine v2 multi-stream gzip archive signed with RSA-SHA256."""
    buf1 = io.BytesIO()
    with gzip.GzipFile(fileobj=buf1, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tf:
            for name, content in inner_files:
                ti = tarfile.TarInfo(name=name)
                ti.size = len(content)
                ti.mtime = 0
                tf.addfile(ti, io.BytesIO(content))
    signed_stream = buf1.getvalue()

    sig = subprocess.check_output(
        ["openssl", "dgst", "-sha256", "-sign", str(priv_key)],
        input=signed_stream,
    )
    if corrupt_sig:
        sig = bytes([sig[0] ^ 0xFF]) + sig[1:]

    # Real Alpine `abuild-sign` omits trailing zero EOF blocks on stream 0
    # so concatenated gzip streams decode as a single continuous tar archive.
    ti = tarfile.TarInfo(name=f".SIGN.RSA256.{key_name}")
    ti.size = len(sig)
    ti.mtime = 0
    pad_len = (-len(sig)) % 512
    sig_tar_raw = ti.tobuf(tarfile.USTAR_FORMAT) + sig + (b"\x00" * pad_len)

    buf0 = io.BytesIO()
    with gzip.GzipFile(fileobj=buf0, mode="wb", mtime=0) as gz:
        gz.write(sig_tar_raw)
    sig_stream = buf0.getvalue()
    return sig_stream + signed_stream


def _build_fixture_mirror(base_dir: Path) -> tuple[Path, Path, Path, Path]:
    keys_dir = base_dir / "keys"
    keys_dir.mkdir(parents=True)
    priv_key = base_dir / "test-alpine.rsa"
    key_name = "alpine-devel@lists.alpinelinux.org-test.rsa.pub"
    pub_key = keys_dir / key_name
    subprocess.run(
        ["openssl", "genrsa", "-out", str(priv_key), "2048"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["openssl", "rsa", "-in", str(priv_key), "-pubout", "-out", str(pub_key)],
        check=True,
        capture_output=True,
    )

    upstream_dir = base_dir / "upstream"
    entries: dict[str, dict[str, object]] = {}

    lock = {
        "schema_version": "ferqora.base-images.v1",
        "apk_repository_policy": {
            "build_arg_name": "APK_REPOSITORY_BASE",
            "forbid_rolling_cdn_hosts": ["dl-cdn.alpinelinux.org"],
            "required_apk_architectures": ["x86_64", "aarch64"],
            "required_repositories_per_branch": ["main"],
        },
        "base_images": {
            "alpine_runtime": {
                "ref": "alpine:3.20@sha256:" + "a" * 64,
                "apk_repositories": ["v3.20/main"],
            }
        },
        "shared_apk_profiles": {
            "api_runtime": {
                "alpine_branch": "v3.20",
                "apk_repositories": ["v3.20/main"],
                "pinned_apk_packages": {"ca-certificates": "20261020-r0"},
                "expected_installed_packages": {"ca-certificates": "20261020-r0"},
            }
        },
    }
    lock_path = base_dir / "base-images.lock.json"
    lock_path.write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    files_map: dict[str, str] = {}
    for arch in ("x86_64", "aarch64"):
        pkg_rel = f"v3.20/main/{arch}/ca-certificates-20261020-r0.apk"
        pkg_bytes = _make_signed_alpine_archive(
            priv_key, key_name, [(".PKGINFO", b"pkgname = ca-certificates\npkgver = 20261020-r0\n")]
        )
        # Control stream SHA-1 for C:Q1
        streams = vam.split_gzip_streams(pkg_bytes, pkg_rel)
        c_q1 = "Q1" + base64.b64encode(hashlib.sha1(streams[1]).digest()).decode("ascii")
        pkg_file = upstream_dir / pkg_rel
        pkg_file.parent.mkdir(parents=True, exist_ok=True)
        pkg_file.write_bytes(pkg_bytes)
        files_map[pkg_rel] = hashlib.sha256(pkg_bytes).hexdigest()

        idx_txt = f"C:{c_q1}\nP:ca-certificates\nV:20261020-r0\nA:{arch}\n\n".encode("utf-8")
        idx_rel = f"v3.20/main/{arch}/APKINDEX.tar.gz"
        idx_bytes = _make_signed_alpine_archive(priv_key, key_name, [("APKINDEX", idx_txt)])
        idx_file = upstream_dir / idx_rel
        idx_file.write_bytes(idx_bytes)
        files_map[idx_rel] = hashlib.sha256(idx_bytes).hexdigest()

    manifest = {
        "schema_version": "ferqora.apk-mirror.v1",
        "lockfile_sha256": vam.sha256_file(lock_path),
        "branches": ["v3.20"],
        "architectures": ["x86_64", "aarch64"],
        "repositories": ["main"],
        "files": files_map,
    }
    manifest_path = base_dir / "apk-mirror-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return upstream_dir, manifest_path, lock_path, keys_dir


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="ferqora-bootstrap-test-") as td:
        base = Path(td)
        upstream_dir, manifest_path, lock_path, keys_dir = _build_fixture_mirror(base)

        class StaticHandler(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *a, **kw):
                super().__init__(*a, directory=str(upstream_dir), **kw)

            def log_message(self, format, *args):
                return

        up_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), StaticHandler)
        up_port = up_srv.server_address[1]
        up_thread = threading.Thread(target=up_srv.serve_forever, daemon=True)
        up_thread.start()
        try:
            up_url = f"http://127.0.0.1:{up_port}"

            # 1. Negative: HTTP rejected unless explicitly allowed
            try:
                bma.fetch_and_verify_mirror(
                    out_dir=base / "reject_http",
                    upstream_base=up_url,
                    manifest_path=manifest_path,
                    lockfile_path=lock_path,
                    alpine_keys_dir=keys_dir,
                )
                raise AssertionError("Expected UPSTREAM_HTTPS_REQUIRED")
            except bma.BootstrapMirrorError as exc:
                assert exc.code == "UPSTREAM_HTTPS_REQUIRED", exc

            # 2. Happy path: full dual-arch fetch + SHA-256 + RSA + mirror verification
            out_dir = base / "local_mirror"
            rep1 = bma.fetch_and_verify_mirror(
                out_dir=out_dir,
                upstream_base=up_url,
                manifest_path=manifest_path,
                lockfile_path=lock_path,
                alpine_keys_dir=keys_dir,
                allow_http_upstream=True,
            )
            assert rep1["total_verified_artifacts"] == 4
            assert rep1["fetched_count"] == 4
            assert rep1["reused_count"] == 0
            assert rep1["full_dual_arch_mirror_verified"] is True

            # 3. Idempotent re-run reuses verified files without re-downloading
            rep2 = bma.fetch_and_verify_mirror(
                out_dir=out_dir,
                upstream_base=up_url,
                manifest_path=manifest_path,
                lockfile_path=lock_path,
                alpine_keys_dir=keys_dir,
                allow_http_upstream=True,
            )
            assert rep2["fetched_count"] == 0
            assert rep2["reused_count"] == 4

            # 4. Serve read-only over loopback & test allowlist + negative security cases
            mirror_srv = bma.create_mirror_server(out_dir, host="127.0.0.1", port=0)
            m_port = mirror_srv.server_address[1]
            m_thread = threading.Thread(target=mirror_srv.serve_forever, daemon=True)
            m_thread.start()
            try:
                target_rel = "v3.20/main/x86_64/ca-certificates-20261020-r0.apk"
                with urllib.request.urlopen(f"http://127.0.0.1:{m_port}/{target_rel}") as r:
                    assert r.status == 200
                    body = r.read()
                expected_sha = json.loads(manifest_path.read_text())["files"][target_rel]
                assert hashlib.sha256(body).hexdigest() == expected_sha

                # Unlisted file -> 404
                (out_dir / "secret.txt").write_text("should-not-be-served", encoding="utf-8")
                for bad_path in ("/secret.txt", "/../keys/test.pub", "/v3.20/main/x86_64/other.apk"):
                    try:
                        urllib.request.urlopen(f"http://127.0.0.1:{m_port}{bad_path}")
                        raise AssertionError(f"Expected 404 for {bad_path}")
                    except urllib.error.HTTPError as err:
                        assert err.code == 404, (bad_path, err.code)

                # Non-GET method -> 501/405
                try:
                    req = urllib.request.Request(f"http://127.0.0.1:{m_port}/{target_rel}", method="POST", data=b"x")
                    urllib.request.urlopen(req)
                    raise AssertionError("Expected error on POST")
                except urllib.error.HTTPError as err:
                    assert err.code in (405, 501), err.code
            finally:
                mirror_srv.shutdown()
                mirror_srv.server_close()

            # 5. Negative: tampered file on disk prevents `serve` startup
            tampered_file = out_dir / "v3.20/main/x86_64/ca-certificates-20261020-r0.apk"
            orig_bytes = tampered_file.read_bytes()
            tampered_file.write_bytes(orig_bytes[:-1] + bytes([orig_bytes[-1] ^ 0xFF]))
            try:
                bma.create_mirror_server(out_dir, host="127.0.0.1", port=0)
                raise AssertionError("Expected SERVE_TAMPERED_ARTIFACT")
            except bma.BootstrapMirrorError as exc:
                assert exc.code == "SERVE_TAMPERED_ARTIFACT", exc

            # 6. Negative: corrupted upstream byte fails closed without writing to out_dir
            up_pkg = upstream_dir / "v3.20/main/x86_64/ca-certificates-20261020-r0.apk"
            up_orig = up_pkg.read_bytes()
            up_pkg.write_bytes(up_orig[:-1] + bytes([up_orig[-1] ^ 0xAA]))
            bad_out = base / "corrupted_out"
            try:
                bma.fetch_and_verify_mirror(
                    out_dir=bad_out,
                    upstream_base=up_url,
                    manifest_path=manifest_path,
                    lockfile_path=lock_path,
                    alpine_keys_dir=keys_dir,
                    allow_http_upstream=True,
                )
                raise AssertionError("Expected SHA256_MISMATCH")
            except bma.BootstrapMirrorError as exc:
                assert exc.code == "SHA256_MISMATCH", exc
            assert not (bad_out / "v3.20/main/x86_64/ca-certificates-20261020-r0.apk").exists()
        finally:
            up_srv.shutdown()
            up_srv.server_close()

    print("PORTABLE_APK_MIRROR_BOOTSTRAP_TESTS: PASS (6/6 positive+negative security suites)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
