#!/usr/bin/env python3
"""
FERQORA APK Reproducibility Remediation & Immutable Mirror Contract Suite (P5-14-R5).

Verifies (100% offline, zero Docker pulls, zero external APK downloads, zero Trivy DB downloads):
1. `validate_container_reproducibility.py` passes on the real repository with all 5
   production Dockerfiles pinned to exact base digests, exact APK versions
   (`libcrypto3=3.5.10-r0`, `libssl3=3.5.10-r0`, `libxml2=2.13.9-r5`),
   bare `ARG APK_REPOSITORY_BASE` (no rolling CDN default), explicit non-empty guard,
   `--repositories-file /dev/null`, and exact branch repos.
2. Negative Dockerfile policy mutations fail closed:
   - Removing `--repositories-file /dev/null` -> `APK_REPOSITORIES_FILE_ISOLATION_REQUIRED`
   - Wrong Alpine branch (`v3.20` inside `v3.24` `nginx_runtime`) -> `APK_REPOSITORY_BRANCH_MISMATCH`
   - Injecting `--allow-untrusted` -> `UNTRUSTED_APK_FORBIDDEN`
   - Removing `ARG APK_REPOSITORY_BASE` -> `MISSING_APK_REPOSITORY_BASE_ARG`
   - Embedding rolling CDN default `ARG APK_REPOSITORY_BASE=https://dl-cdn.alpinelinux.org/alpine` -> `APK_REPOSITORY_DEFAULT_FORBIDDEN`
   - Removing `test -n "${APK_REPOSITORY_BASE}"` guard -> `MISSING_APK_REPOSITORY_NONEMPTY_GUARD`
   - Silently downgrading `libcrypto3=3.5.10-r0` to `3.5.9-r1` -> `APK_LOCK_MISMATCH`
   - Unpinned `apk add` -> `UNPINNED_APK_PACKAGE_FORBIDDEN`
3. `scripts/verify_apk_mirror.py verify-mirror` on synthetic offline dual-arch
   (`x86_64` + `aarch64`) immutable APK mirrors:
   - Valid mirror matching all `base-images.lock.json` pinned packages -> `PASS`
   - Upstream drift (`3.5.9-r0`/`2.13.9-r2`) -> `MIRROR_PACKAGE_VERSION_MISMATCH`
   - Single-architecture mirror missing `aarch64` -> `MIRROR_MISSING_INDEX`
   - Unsigned `APKINDEX.tar.gz` (missing `.SIGN.RSA.*`) -> `MIRROR_UNSIGNED_INDEX`
   - Corrupted `.apk` payload checksum -> `MIRROR_APK_CHECKSUM_MISMATCH`
4. `scripts/verify_apk_mirror.py verify-mirror-manifest`:
   - Tracked `deploy/compose/apk-mirror-manifest.json` matches all 84 dual-arch entries & exact `lockfile_sha256` -> `PASS`
   - Missing pinned package entry -> `MIRROR_MISSING_MANIFEST_ENTRY`
   - Tampered `lockfile_sha256` -> `MIRROR_LOCKFILE_HASH_MISMATCH`
5. `scripts/verify_apk_mirror.py verify-https-mirror`:
   - Empty URL -> `MIRROR_URL_REQUIRED`
   - Non-HTTPS URL without test loopback flag -> `MIRROR_HTTPS_REQUIRED`
   - Rolling `https://dl-cdn.alpinelinux.org/alpine` -> `MIRROR_ROLLING_CDN_FORBIDDEN`
   - Loopback round-trip fetch of valid synthetic mirror -> `PASS`
   - Overwritten remote `apk-mirror-manifest.json` -> `MIRROR_REMOTE_MANIFEST_MISMATCH`
   - Overwritten remote `.apk` artifact -> `MIRROR_APK_CHECKSUM_MISMATCH`
6. `scripts/verify_apk_mirror.py verify-manifest`:
   - Exact `nginx_runtime` 72-package manifest matches `expected_installed_packages` -> `PASS`
   - Downgraded manifest (`libcrypto3=3.5.9-r1`) -> `MANIFEST_PACKAGE_MISMATCH`
   - If historical local `ferqora-proxy:p513a-r2` (`3.5.9-r1`/`2.13.9-r3`) exists (`--pull=never --network=none`),
     verifies fail-closed rejection (`MANIFEST_PACKAGE_MISMATCH`).
"""

from __future__ import annotations

import base64
import functools
import hashlib
import http.server
import io
import json
import os
import re
import shutil
import socketserver
import subprocess
import sys
import tarfile
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOCK_PATH = ROOT / "deploy/compose/base-images.lock.json"
MIRROR_MANIFEST_PATH = ROOT / "deploy/compose/apk-mirror-manifest.json"
VERIFIER = ROOT / "scripts/verify_apk_mirror.py"
sys.path.insert(0, str(ROOT / "tests/contract"))
import validate_container_reproducibility as vcr  # noqa: E402


class _SilentHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True)


def expect_vcr_fail(root: Path, expected_code: str, label: str) -> None:
    try:
        vcr.validate_all(root)
    except vcr.ReproducibilityValidationError as exc:
        assert exc.code == expected_code, f"{label}: expected {expected_code}, got {exc.code}: {exc.message}"
        return
    raise AssertionError(f"{label}: expected ReproducibilityValidationError({expected_code}), but passed!")


def expect_cli_fail(cmd: list[str], expected_code: str, label: str) -> None:
    res = run(cmd)
    out = res.stdout + "\n" + res.stderr
    assert res.returncode != 0, f"{label}: expected failure [{expected_code}], got rc=0: {out}"
    assert expected_code in out, f"{label}: expected [{expected_code}] in output, got: {out}"


def copy_minimal_repo_for_vcr(dst: Path) -> None:
    for rel in (
        "deploy/compose/base-images.lock.json",
        "deploy/compose/apk-mirror-manifest.json",
        "deploy/compose/Dockerfile.api",
        "deploy/compose/Dockerfile.worker",
        "deploy/compose/Dockerfile.admin",
        "deploy/compose/Dockerfile.storefront",
        "deploy/compose/Dockerfile.proxy",
        "deploy/compose/docker-compose.yml",
        "deploy/compose/docker-compose.dev.yml",
        "deploy/pilot/docker-compose.pilot.yml",
        "scripts/generate_release_artifacts.py",
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
    ):
        src = ROOT / rel
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)


def build_synthetic_mirror(
    mirror_dir: Path,
    lock: dict,
    lock_sha256: str,
    *,
    version_overrides: dict[str, str] | None = None,
    omit_arch: str | None = None,
    include_sig: bool = True,
) -> None:
    version_overrides = version_overrides or {}
    manifest_files: dict[str, str] = {}
    branches = sorted({p["alpine_branch"] for p in lock["shared_apk_profiles"].values()})
    archs = [a for a in ("x86_64", "aarch64") if a != omit_arch]

    branch_pkgs: dict[str, dict[str, str]] = {b: {} for b in branches}
    for prof in lock["shared_apk_profiles"].values():
        b = prof["alpine_branch"]
        for pkg, ver in prof["pinned_apk_packages"].items():
            branch_pkgs[b][pkg] = version_overrides.get(pkg, ver)

    for branch in branches:
        for arch in archs:
            for repo in ("main", "community"):
                repo_dir = mirror_dir / branch / repo / arch
                repo_dir.mkdir(parents=True, exist_ok=True)
                idx_lines: list[str] = []
                if repo == "main":
                    for pkg, ver in sorted(branch_pkgs[branch].items()):
                        apk_bytes = f"SYNTHETIC-APK-{branch}-{arch}-{pkg}-{ver}\n".encode("utf-8")
                        apk_path = repo_dir / f"{pkg}-{ver}.apk"
                        apk_path.write_bytes(apk_bytes)
                        apk_sha = hashlib.sha256(apk_bytes).hexdigest()
                        manifest_files[f"{branch}/{repo}/{arch}/{pkg}-{ver}.apk"] = apk_sha
                        q2 = "Q2" + base64.b64encode(bytes.fromhex(apk_sha)).decode("ascii")
                        idx_lines.extend([f"C:{q2}", f"P:{pkg}", f"V:{ver}", f"A:{arch}", ""])

                idx_payload = ("\n".join(idx_lines) + "\n").encode("utf-8")
                idx_path = repo_dir / "APKINDEX.tar.gz"
                with tarfile.open(idx_path, "w:gz") as tf:
                    if include_sig:
                        sig_bytes = b"SYNTHETIC_OFFLINE_RSA_SIG_FIXTURE_ONLY"
                        ti_sig = tarfile.TarInfo(name=".SIGN.RSA.alpine-devel@lists.alpinelinux.org-synthetic.rsa.pub")
                        ti_sig.size = len(sig_bytes)
                        tf.addfile(ti_sig, io.BytesIO(sig_bytes))
                    ti_idx = tarfile.TarInfo(name="APKINDEX")
                    ti_idx.size = len(idx_payload)
                    tf.addfile(ti_idx, io.BytesIO(idx_payload))
                manifest_files[f"{branch}/{repo}/{arch}/APKINDEX.tar.gz"] = hashlib.sha256(
                    idx_path.read_bytes()
                ).hexdigest()

    (mirror_dir / "apk-mirror-manifest.json").write_text(
        json.dumps(
            {
                "schema_version": "ferqora.apk-mirror.v1",
                "lockfile_sha256": lock_sha256,
                "files": manifest_files,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )


def main() -> int:
    lock_bytes = LOCK_PATH.read_bytes()
    lock_sha = hashlib.sha256(lock_bytes).hexdigest()
    lock = json.loads(lock_bytes.decode("utf-8"))
    nginx_pins = lock["shared_apk_profiles"]["nginx_runtime"]["pinned_apk_packages"]
    cur_libcrypto = nginx_pins["libcrypto3"]
    assert cur_libcrypto == "3.5.10-r0", f"Unexpected libcrypto3 pin: {cur_libcrypto}"
    assert nginx_pins["libssl3"] == "3.5.10-r0"
    assert nginx_pins["libxml2"] == "2.13.9-r5"
    assert nginx_pins["libexpat"] == "2.11.0-r0"
    assert nginx_pins["zlib"] == "1.4-r0"
    assert nginx_pins["zstd-libs"] == "1.6.0-r1"
    assert nginx_pins["busybox"] == "1.37.0-r32"
    assert nginx_pins["busybox-binsh"] == "1.37.0-r32"
    assert nginx_pins["ssl_client"] == "1.37.0-r32"

    tmp = Path(tempfile.mkdtemp(prefix="ferqora_apk_repro_test_"))
    checks = 0
    try:
        # 1. Real repository passes upgraded validator
        vcr.validate_all(ROOT)
        checks += 1

        # 2. Negative Dockerfile policy mutations (8 checks)
        def mutated_repo(tag: str) -> Path:
            d = tmp / f"vcr_{tag}"
            copy_minimal_repo_for_vcr(d)
            return d

        r1 = mutated_repo("no_repo_file_isolation")
        p_admin = r1 / "deploy/compose/Dockerfile.admin"
        p_admin.write_text(p_admin.read_text().replace("    --repositories-file /dev/null \\\n", ""), encoding="utf-8")
        expect_vcr_fail(r1, "APK_REPOSITORIES_FILE_ISOLATION_REQUIRED", "APK-02a:missing_repositories_file_dev_null")

        r2 = mutated_repo("wrong_branch")
        p_proxy = r2 / "deploy/compose/Dockerfile.proxy"
        p_proxy.write_text(p_proxy.read_text().replace("/v3.24/", "/v3.20/"), encoding="utf-8")
        expect_vcr_fail(r2, "APK_REPOSITORY_BRANCH_MISMATCH", "APK-02b:wrong_alpine_branch")

        r3 = mutated_repo("allow_untrusted")
        p_sf = r3 / "deploy/compose/Dockerfile.storefront"
        p_sf.write_text(p_sf.read_text().replace("--no-cache", "--no-cache --allow-untrusted"), encoding="utf-8")
        expect_vcr_fail(r3, "UNTRUSTED_APK_FORBIDDEN", "APK-02c:allow_untrusted_forbidden")

        r4 = mutated_repo("missing_arg")
        p_api = r4 / "deploy/compose/Dockerfile.api"
        p_api.write_text(p_api.read_text().replace("ARG APK_REPOSITORY_BASE\n", "", 1), encoding="utf-8")
        expect_vcr_fail(r4, "MISSING_APK_REPOSITORY_BASE_ARG", "APK-02d:missing_apk_repo_arg")

        r4b = mutated_repo("default_cdn_arg")
        p_api2 = r4b / "deploy/compose/Dockerfile.api"
        p_api2.write_text(
            p_api2.read_text().replace(
                "ARG APK_REPOSITORY_BASE\n",
                "ARG APK_REPOSITORY_BASE=https://dl-cdn.alpinelinux.org/alpine\n",
                1,
            ),
            encoding="utf-8",
        )
        expect_vcr_fail(r4b, "APK_REPOSITORY_DEFAULT_FORBIDDEN", "APK-02e:default_cdn_arg_forbidden")

        r4c = mutated_repo("missing_nonempty_guard")
        p_wk = r4c / "deploy/compose/Dockerfile.worker"
        p_wk.write_text(
            p_wk.read_text().replace(
                'RUN test -n "${APK_REPOSITORY_BASE}" || { echo "FAIL: explicit APK_REPOSITORY_BASE build-arg is required (no rolling Alpine CDN fallback)" >&2; exit 1; } && \\\n    apk add',
                "RUN apk add",
                1,
            ),
            encoding="utf-8",
        )
        expect_vcr_fail(r4c, "MISSING_APK_REPOSITORY_NONEMPTY_GUARD", "APK-02f:missing_nonempty_guard_rejected")

        r5 = mutated_repo("silent_downgrade")
        p_adm5 = r5 / "deploy/compose/Dockerfile.admin"
        p_adm5.write_text(
            p_adm5.read_text().replace(f"libcrypto3={cur_libcrypto}", "libcrypto3=3.5.9-r1"),
            encoding="utf-8",
        )
        expect_vcr_fail(r5, "APK_LOCK_MISMATCH", "APK-02g:silent_downgrade_rejected")

        r6 = mutated_repo("unpinned_pkg")
        p_adm6 = r6 / "deploy/compose/Dockerfile.admin"
        p_adm6.write_text(
            p_adm6.read_text().replace(f"libcrypto3={cur_libcrypto}", "libcrypto3"),
            encoding="utf-8",
        )
        expect_vcr_fail(r6, "UNPINNED_APK_PACKAGE_FORBIDDEN", "APK-02h:unpinned_apk_rejected")
        checks += 8

        # 3. Valid dual-arch immutable mirror passes verify-mirror
        m_ok = tmp / "mirror_ok"
        build_synthetic_mirror(m_ok, lock, lock_sha)
        res_ok = run(["python3", str(VERIFIER), "verify-mirror", "--mirror-dir", str(m_ok)])
        assert res_ok.returncode == 0 and "APK_MIRROR_VERIFIED" in res_ok.stdout, res_ok.stderr
        checks += 1

        # 4. Upstream drift rejected fail-closed
        m_ci = tmp / "mirror_ci_drift"
        build_synthetic_mirror(
            m_ci,
            lock,
            lock_sha,
            version_overrides={"libcrypto3": "3.5.9-r0", "libssl3": "3.5.9-r0", "libxml2": "2.13.9-r2"},
        )
        expect_cli_fail(
            ["python3", str(VERIFIER), "verify-mirror", "--mirror-dir", str(m_ci)],
            "MIRROR_PACKAGE_VERSION_MISMATCH",
            "APK-04:upstream_drift_rejected",
        )
        checks += 1

        # 5. Single-arch mirror missing aarch64 rejected fail-closed
        m_no_arm = tmp / "mirror_no_arm64"
        build_synthetic_mirror(m_no_arm, lock, lock_sha, omit_arch="aarch64")
        expect_cli_fail(
            ["python3", str(VERIFIER), "verify-mirror", "--mirror-dir", str(m_no_arm)],
            "MIRROR_MISSING_INDEX",
            "APK-05:missing_arm64_rejected",
        )
        checks += 1

        # 6. Unsigned APKINDEX rejected fail-closed
        m_unsig = tmp / "mirror_unsigned"
        build_synthetic_mirror(m_unsig, lock, lock_sha, include_sig=False)
        expect_cli_fail(
            ["python3", str(VERIFIER), "verify-mirror", "--mirror-dir", str(m_unsig)],
            "MIRROR_UNSIGNED_INDEX",
            "APK-06:unsigned_index_rejected",
        )
        checks += 1

        # 7. Corrupted .apk payload checksum rejected fail-closed
        m_corrupt = tmp / "mirror_corrupt_apk"
        shutil.copytree(m_ok, m_corrupt)
        apk_t = m_corrupt / f"v3.24/main/x86_64/libcrypto3-{cur_libcrypto}.apk"
        apk_t.write_bytes(apk_t.read_bytes() + b"TAMPERED")
        expect_cli_fail(
            ["python3", str(VERIFIER), "verify-mirror", "--mirror-dir", str(m_corrupt)],
            "MIRROR_APK_CHECKSUM_MISMATCH",
            "APK-07:corrupted_apk_rejected",
        )
        checks += 1

        # 8. Tracked deploy/compose/apk-mirror-manifest.json validation (positive + missing entry + lockfile hash mismatch)
        res_mm = run(["python3", str(VERIFIER), "verify-mirror-manifest", "--manifest", str(MIRROR_MANIFEST_PATH)])
        assert res_mm.returncode == 0 and "APK_MIRROR_MANIFEST_VERIFIED: entries=84" in res_mm.stdout, res_mm.stderr
        mm_bad = tmp / "bad-mirror-manifest.json"
        mm_obj_bad = json.loads(MIRROR_MANIFEST_PATH.read_text(encoding="utf-8"))
        mm_obj_bad["files"].pop(f"v3.24/main/aarch64/libcrypto3-{cur_libcrypto}.apk")
        mm_bad.write_text(json.dumps(mm_obj_bad, indent=2), encoding="utf-8")
        expect_cli_fail(
            ["python3", str(VERIFIER), "verify-mirror-manifest", "--manifest", str(mm_bad)],
            "MIRROR_MISSING_MANIFEST_ENTRY",
            "APK-08b:incomplete_mirror_manifest_rejected",
        )
        mm_bad_lock = tmp / "bad-lock-manifest.json"
        mm_obj_lock = json.loads(MIRROR_MANIFEST_PATH.read_text(encoding="utf-8"))
        mm_obj_lock["lockfile_sha256"] = "0" * 64
        mm_bad_lock.write_text(json.dumps(mm_obj_lock, indent=2), encoding="utf-8")
        expect_cli_fail(
            ["python3", str(VERIFIER), "verify-mirror-manifest", "--manifest", str(mm_bad_lock)],
            "MIRROR_LOCKFILE_HASH_MISMATCH",
            "APK-08c:lockfile_sha256_mismatch_rejected",
        )
        checks += 3

        # 9. verify-https-mirror round-trip & policy enforcement (6 checks, strictly loopback 127.0.0.1)
        expect_cli_fail(
            ["python3", str(VERIFIER), "verify-https-mirror", "--base-url", "", "--manifest", str(m_ok / "apk-mirror-manifest.json")],
            "MIRROR_URL_REQUIRED",
            "APK-09a:empty_mirror_url_rejected",
        )
        expect_cli_fail(
            ["python3", str(VERIFIER), "verify-https-mirror", "--base-url", "http://127.0.0.1:9999", "--manifest", str(m_ok / "apk-mirror-manifest.json")],
            "MIRROR_HTTPS_REQUIRED",
            "APK-09b:plain_http_rejected_without_test_flag",
        )
        expect_cli_fail(
            ["python3", str(VERIFIER), "verify-https-mirror", "--base-url", "https://dl-cdn.alpinelinux.org/alpine", "--manifest", str(m_ok / "apk-mirror-manifest.json")],
            "MIRROR_ROLLING_CDN_FORBIDDEN",
            "APK-09c:rolling_cdn_rejected",
        )

        # Serve m_ok over 127.0.0.1 loopback for full round-trip + tamper tests
        m_serve = tmp / "mirror_serve"
        shutil.copytree(m_ok, m_serve)
        tracked_m = tmp / "tracked-mirror-manifest.json"
        shutil.copy2(m_ok / "apk-mirror-manifest.json", tracked_m)
        httpd = socketserver.TCPServer(("127.0.0.1", 0), functools.partial(_SilentHandler, directory=str(m_serve)))
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            loop_url = f"http://127.0.0.1:{port}"
            res_rt = run([
                "python3", str(VERIFIER), "verify-https-mirror",
                "--base-url", loop_url,
                "--manifest", str(tracked_m),
                "--allow-loopback-http-for-test",
            ])
            assert res_rt.returncode == 0 and "APK_HTTPS_MIRROR_VERIFIED" in res_rt.stdout, res_rt.stderr

            # Tamper remote .apk -> rejected
            remote_apk = m_serve / f"v3.24/main/x86_64/libcrypto3-{cur_libcrypto}.apk"
            orig_apk = remote_apk.read_bytes()
            remote_apk.write_bytes(orig_apk + b"OVERWRITTEN")
            expect_cli_fail(
                [
                    "python3", str(VERIFIER), "verify-https-mirror",
                    "--base-url", loop_url,
                    "--manifest", str(tracked_m),
                    "--allow-loopback-http-for-test",
                ],
                "MIRROR_APK_CHECKSUM_MISMATCH",
                "APK-09e:overwritten_remote_apk_rejected",
            )
            remote_apk.write_bytes(orig_apk)

            # Tamper remote apk-mirror-manifest.json -> rejected
            remote_man = m_serve / "apk-mirror-manifest.json"
            remote_man.write_text(remote_man.read_text(encoding="utf-8") + "\n", encoding="utf-8")
            expect_cli_fail(
                [
                    "python3", str(VERIFIER), "verify-https-mirror",
                    "--base-url", loop_url,
                    "--manifest", str(tracked_m),
                    "--allow-loopback-http-for-test",
                ],
                "MIRROR_REMOTE_MANIFEST_MISMATCH",
                "APK-09f:overwritten_remote_manifest_rejected",
            )
        finally:
            httpd.shutdown()
            httpd.server_close()
        checks += 6

        # 10. Installed manifest verification (positive + downgraded + stale cached p513a-r2 fails closed)
        expected_nginx = lock["shared_apk_profiles"]["nginx_runtime"]["expected_installed_packages"]
        man_ok = tmp / "nginx-ok.txt"
        man_ok.write_text(
            "\n".join(f"{k}-{v} - desc" for k, v in sorted(expected_nginx.items())) + "\n",
            encoding="utf-8",
        )
        res_man_ok = run(["python3", str(VERIFIER), "verify-manifest", "--profile", "nginx_runtime", "--manifest", str(man_ok)])
        assert res_man_ok.returncode == 0 and "APK_INSTALLED_MANIFEST_VERIFIED" in res_man_ok.stdout, res_man_ok.stderr

        man_bad = tmp / "nginx-bad.txt"
        man_bad.write_text(
            man_ok.read_text().replace(f"libcrypto3-{cur_libcrypto}", "libcrypto3-3.5.9-r1"),
            encoding="utf-8",
        )
        expect_cli_fail(
            ["python3", str(VERIFIER), "verify-manifest", "--profile", "nginx_runtime", "--manifest", str(man_bad)],
            "MANIFEST_PACKAGE_MISMATCH",
            "APK-10b:downgraded_manifest_rejected",
        )

        # CVE-2026-140044 regression guard: stale busybox 1.37.0-r31 in nginx_runtime MUST fail closed
        man_bad_busybox = tmp / "nginx-bad-busybox.txt"
        man_bad_busybox.write_text(
            man_ok.read_text()
            .replace("busybox-1.37.0-r32", "busybox-1.37.0-r31")
            .replace("busybox-binsh-1.37.0-r32", "busybox-binsh-1.37.0-r31")
            .replace("ssl_client-1.37.0-r32", "ssl_client-1.37.0-r31"),
            encoding="utf-8",
        )
        expect_cli_fail(
            ["python3", str(VERIFIER), "verify-manifest", "--profile", "nginx_runtime", "--manifest", str(man_bad_busybox)],
            "MANIFEST_PACKAGE_MISMATCH",
            "APK-10d:cve_2026_140044_vulnerable_busybox_rejected",
        )

        stale_rejected = False
        if shutil.which("docker"):
            insp = run(["docker", "image", "inspect", "ferqora-proxy:p513a-r2"])
            if insp.returncode == 0:
                ext = run([
                    "docker", "run", "--rm", "--pull=never", "--network=none",
                    "--entrypoint", "/bin/cat", "ferqora-proxy:p513a-r2", "/etc/ferqora-apk-manifest.txt",
                ])
                assert ext.returncode == 0, ext.stderr
                stale_man = tmp / "stale-p513a-proxy-manifest.txt"
                stale_man.write_text(ext.stdout, encoding="utf-8")
                expect_cli_fail(
                    ["python3", str(VERIFIER), "verify-manifest", "--profile", "nginx_runtime", "--manifest", str(stale_man)],
                    "MANIFEST_PACKAGE_MISMATCH",
                    "APK-10c:stale_p513a_manifest_rejected",
                )
                stale_rejected = True
        checks += 1

        # 11. P5-14-R7 CI-1 static ARM64 key extraction checks (3 checks)
        extractor_path = ROOT / "scripts/extract_alpine_keys_from_base_images.sh"
        assert extractor_path.is_file(), "Missing scripts/extract_alpine_keys_from_base_images.sh"
        ext_txt = extractor_path.read_text(encoding="utf-8")
        assert "docker create --platform" in ext_txt, "CI-1a: must use docker create --platform"
        assert "docker cp " in ext_txt, "CI-1a: must use docker cp"
        assert "trap cleanup EXIT" in ext_txt and "docker rm -f" in ext_txt, "CI-1a: must guarantee container cleanup"
        assert not re.search(r"(?m)^[^#]*\bdocker\s+run\b", ext_txt), "CI-1a: static key extractor must NEVER call docker run"
        syn_sh = run(["bash", "-n", str(extractor_path)])
        assert syn_sh.returncode == 0, syn_sh.stderr
        checks += 1

        # CI-1b: Exercise the extractor with a mocked Docker CLI and prove each platform
        # uses its own locked child-manifest digest (never the shared index digest), plus
        # comprehensive negative cases covering lockfile tampering, Docker failures, OpenSSL
        # validation failures, and guaranteed cleanup on every path.
        mock_bin = tmp / "mock_docker_bin"
        mock_bin.mkdir()
        mock_docker = mock_bin / "docker"
        mock_docker.write_text(
            """#!/usr/bin/env python3
import json
import os
import shutil
import sys
from pathlib import Path

args = sys.argv[1:]
with open(os.environ["MOCK_DOCKER_LOG"], "a", encoding="utf-8") as handle:
    handle.write(json.dumps(args) + "\\n")

if not args:
    raise SystemExit("mock docker received no command")
cmd = args[0]
fail_cmd = os.environ.get("MOCK_DOCKER_FAIL_CMD", "")
fail_on_call = int(os.environ.get("MOCK_DOCKER_FAIL_ON_CALL", "1"))
counter_path = Path(os.environ["MOCK_DOCKER_LOG"] + f".{cmd}.count")
call_num = int(counter_path.read_text(encoding="utf-8")) + 1 if counter_path.exists() else 1
counter_path.write_text(str(call_num), encoding="utf-8")

if fail_cmd == cmd and call_num == fail_on_call:
    sys.stderr.write(f"simulated docker {cmd} failure on call {call_num}\\n")
    raise SystemExit(1)

if cmd == "pull":
    raise SystemExit(0)
if cmd == "create":
    print(f"mock-container-{call_num}")
    raise SystemExit(0)
if cmd == "cp":
    destination = Path(args[2])
    destination.mkdir(parents=True, exist_ok=True)
    if os.environ.get("MOCK_DOCKER_CORRUPT_PEM") == "1":
        (destination / "alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub").write_text(
            "NOT A VALID PEM PUBLIC KEY\\n", encoding="utf-8"
        )
    else:
        source = Path(os.environ["MOCK_DOCKER_KEY_SOURCE"])
        shutil.copyfile(source, destination / "alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub")
        shutil.copyfile(source, destination / "alpine-devel@lists.alpinelinux.org-616ae350.rsa.pub")
    raise SystemExit(0)
if cmd == "rm":
    raise SystemExit(0)
raise SystemExit("unexpected mocked docker command: " + " ".join(args))
""",
            encoding="utf-8",
        )
        mock_docker.chmod(0o755)

        private_key = tmp / "mock-alpine-test-private.pem"
        public_key = tmp / "mock-alpine-test-public.pem"
        gen_key = run([
            "openssl", "genpkey", "-algorithm", "RSA",
            "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(private_key),
        ])
        assert gen_key.returncode == 0, gen_key.stderr
        pub_key = run([
            "openssl", "pkey", "-in", str(private_key), "-pubout", "-out", str(public_key),
        ])
        assert pub_key.returncode == 0, pub_key.stderr

        mock_lock = tmp / "base-images-mock-lock.json"
        mock_lock.write_text(json.dumps(lock), encoding="utf-8")
        mock_log = tmp / "mock-docker-commands.jsonl"
        mock_out = tmp / "mock-extracted-keys"
        mock_tmpdir = tmp / "mock-stage-tmpdir"
        mock_tmpdir.mkdir()
        mock_env = {
            **os.environ,
            "PATH": str(mock_bin) + os.pathsep + os.environ.get("PATH", ""),
            "TMPDIR": str(mock_tmpdir),
            "MOCK_DOCKER_LOG": str(mock_log),
            "MOCK_DOCKER_KEY_SOURCE": str(public_key),
        }
        mock_result = subprocess.run(
            ["bash", str(extractor_path), "--lockfile", str(mock_lock), "--out-dir", str(mock_out)],
            env=mock_env, capture_output=True, text=True,
        )
        assert mock_result.returncode == 0, (
            f"CI-1b: mocked platform-specific extraction failed: {mock_result.stdout}\\n{mock_result.stderr}"
        )
        assert "ALPINE_KEYS_EXTRACTED_STATIC: count=2" in mock_result.stdout, mock_result.stdout
        commands = [json.loads(line) for line in mock_log.read_text(encoding="utf-8").splitlines()]
        assert all(args[0] != "run" for args in commands), f"CI-1b: docker run was issued: {commands}"

        expected_refs = [
            f'{lock["base_images"][image_key]["image"]}@{lock["base_images"][image_key]["platforms"][platform]["digest"]}'
            for image_key, platform in (
                ("alpine:3.20", "linux/amd64"),
                ("alpine:3.20", "linux/arm64"),
                ("nginx:alpine", "linux/amd64"),
                ("nginx:alpine", "linux/arm64"),
            )
        ]
        pull_commands = [args for args in commands if args[0] == "pull"]
        create_commands = [args for args in commands if args[0] == "create"]
        assert [args[-1] for args in pull_commands] == expected_refs, (
            f"CI-1b: pull refs were not platform-specific: {pull_commands}"
        )
        assert [args[-1] for args in create_commands] == expected_refs, (
            f"CI-1b: create refs were not platform-specific: {create_commands}"
        )
        for args, expected_platform in zip(pull_commands, ("linux/amd64", "linux/arm64", "linux/amd64", "linux/arm64")):
            assert args[args.index("--platform") + 1] == expected_platform, args
        for args, expected_platform in zip(create_commands, ("linux/amd64", "linux/arm64", "linux/amd64", "linux/arm64")):
            assert args[args.index("--platform") + 1] == expected_platform, args
        for image_key in ("alpine:3.20", "nginx:alpine"):
            index_digest = lock["base_images"][image_key]["index_digest"]
            assert all(index_digest not in ref for ref in expected_refs), (
                f"CI-1b: shared index digest was used for {image_key}"
            )
        rm_targets = [args[-1] for args in commands if args[0] == "rm"]
        for expected_cid in ("mock-container-1", "mock-container-2", "mock-container-3", "mock-container-4"):
            assert rm_targets.count(expected_cid) == 2, (
                f"CI-1b: expected explicit + EXIT-trap rm for {expected_cid}, got {rm_targets}"
            )
        assert not list(mock_tmpdir.glob("ferqora-apk-keys-stage.*")), "CI-1b: stage temp directory leaked"
        out_entries = sorted(p for p in mock_out.iterdir())
        assert [p.name for p in out_entries] == [
            "alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub",
            "alpine-devel@lists.alpinelinux.org-616ae350.rsa.pub",
        ], f"CI-1b: unexpected output directory contents: {[p.name for p in out_entries]}"
        for kp in out_entries:
            assert kp.is_file() and not kp.is_symlink(), f"CI-1b: non-regular key file {kp}"
            chk_pem = run(["openssl", "pkey", "-pubin", "-in", str(kp), "-noout"])
            assert chk_pem.returncode == 0, f"CI-1b: output key failed OpenSSL PEM check: {kp}"
        checks += 1

        # CI-1b-negative: comprehensive fail-closed lockfile & runtime failure cases + cleanup verification
        def run_neg_lockfile(case_name: str, mutator: Any, expected_msg: str, extra_args: list[str] | None = None) -> None:
            case_obj = json.loads(mock_lock.read_text(encoding="utf-8"))
            mutator(case_obj)
            case_lock = tmp / f"neg-lock-{case_name}.json"
            case_lock.write_text(json.dumps(case_obj), encoding="utf-8")
            case_log = tmp / f"neg-docker-{case_name}.jsonl"
            case_tmp = tmp / f"neg-tmp-{case_name}"
            case_tmp.mkdir()
            case_env = {**mock_env, "TMPDIR": str(case_tmp), "MOCK_DOCKER_LOG": str(case_log)}
            cmd = ["bash", str(extractor_path), "--lockfile", str(case_lock), "--out-dir", str(tmp / f"neg-out-{case_name}")]
            if extra_args:
                cmd.extend(extra_args)
            res = subprocess.run(cmd, env=case_env, capture_output=True, text=True)
            assert res.returncode != 0, f"CI-1b-neg({case_name}): unexpectedly succeeded"
            combined = res.stdout + "\n" + res.stderr
            assert expected_msg in combined, f"CI-1b-neg({case_name}): expected `{expected_msg}`, got:\n{combined}"
            assert not case_log.exists(), f"CI-1b-neg({case_name}): Docker invoked before lockfile rejection"
            assert not list(case_tmp.glob("ferqora-apk-keys-stage.*")), f"CI-1b-neg({case_name}): leaked temp stage dir"

        # 1. Missing platforms entry
        run_neg_lockfile(
            "missing-platforms",
            lambda o: o["base_images"]["alpine:3.20"].pop("platforms", None),
            "missing platforms entry",
        )
        # 2. Missing child digest
        run_neg_lockfile(
            "missing-child-digest",
            lambda o: o["base_images"]["alpine:3.20"]["platforms"]["linux/arm64"].pop("digest", None),
            "invalid or missing platform digest",
        )
        # 3. Malformed digest
        run_neg_lockfile(
            "malformed-digest",
            lambda o: o["base_images"]["nginx:alpine"]["platforms"]["linux/amd64"].update({"digest": "sha256:INVALIDHEX"}),
            "invalid or missing platform digest",
        )
        # 4. Wrong OS metadata
        run_neg_lockfile(
            "wrong-os",
            lambda o: o["base_images"]["alpine:3.20"]["platforms"]["linux/amd64"].update({"os": "windows"}),
            "platform OS mismatch",
        )
        # 5. Wrong architecture metadata
        run_neg_lockfile(
            "wrong-arch",
            lambda o: o["base_images"]["nginx:alpine"]["platforms"]["linux/arm64"].update({"architecture": "amd64"}),
            "platform architecture mismatch",
        )
        # 6. Child digest equal to index digest
        run_neg_lockfile(
            "child-eq-index",
            lambda o: o["base_images"]["alpine:3.20"]["platforms"]["linux/amd64"].update(
                {"digest": o["base_images"]["alpine:3.20"]["index_digest"]}
            ),
            "expected a platform child digest",
        )
        # 7. Duplicate child digest across platforms
        run_neg_lockfile(
            "duplicate-child-digest",
            lambda o: o["base_images"]["alpine:3.20"]["platforms"]["linux/arm64"].update(
                {"digest": o["base_images"]["alpine:3.20"]["platforms"]["linux/amd64"]["digest"]}
            ),
            "duplicate platform child digest",
        )
        # 8. Unsupported platform (both via CLI --platforms and via lockfile required_platforms)
        run_neg_lockfile(
            "unsupported-platform-cli",
            lambda _o: None,
            "unsupported platform",
            extra_args=["--platforms", "linux/s390x"],
        )
        run_neg_lockfile(
            "unsupported-platform-lock",
            lambda o: o["required_platforms"].append("linux/ppc64le"),
            "unsupported platform",
        )

        # Runtime Docker & OpenSSL failure paths + guaranteed trap cleanup
        def run_neg_runtime(case_name: str, extra_env: dict[str, str], expected_created_cids: list[str]) -> None:
            case_log = tmp / f"neg-rt-{case_name}.jsonl"
            case_tmp = tmp / f"neg-rt-tmp-{case_name}"
            case_tmp.mkdir()
            case_env = {**mock_env, "TMPDIR": str(case_tmp), "MOCK_DOCKER_LOG": str(case_log), **extra_env}
            res = subprocess.run(
                ["bash", str(extractor_path), "--lockfile", str(mock_lock), "--out-dir", str(tmp / f"neg-rt-out-{case_name}")],
                env=case_env, capture_output=True, text=True,
            )
            assert res.returncode != 0, f"CI-1b-rt({case_name}): unexpectedly succeeded"
            assert not list(case_tmp.glob("ferqora-apk-keys-stage.*")), f"CI-1b-rt({case_name}): leaked stage dir"
            rt_cmds = [json.loads(line) for line in case_log.read_text(encoding="utf-8").splitlines()]
            assert all(c[0] != "run" for c in rt_cmds), f"CI-1b-rt({case_name}): docker run invoked"
            rt_rm_targets = [c[-1] for c in rt_cmds if c[0] == "rm"]
            for cid in expected_created_cids:
                assert cid in rt_rm_targets, f"CI-1b-rt({case_name}): container {cid} not cleaned up on failure ({rt_rm_targets})"

        # 9. Docker pull failure (2nd pull fails after 1st container created)
        run_neg_runtime("pull-fail", {"MOCK_DOCKER_FAIL_CMD": "pull", "MOCK_DOCKER_FAIL_ON_CALL": "2"}, ["mock-container-1"])
        # 10. Docker create failure (2nd create fails after 1st container created)
        run_neg_runtime("create-fail", {"MOCK_DOCKER_FAIL_CMD": "create", "MOCK_DOCKER_FAIL_ON_CALL": "2"}, ["mock-container-1"])
        # 11. Docker cp failure (1st cp fails AFTER 1st container created -> trap must rm mock-container-1!)
        run_neg_runtime("cp-fail", {"MOCK_DOCKER_FAIL_CMD": "cp", "MOCK_DOCKER_FAIL_ON_CALL": "1"}, ["mock-container-1"])
        # 12. OpenSSL validation failure -> trap cleans up container & stage dir
        run_neg_runtime("openssl-fail", {"MOCK_DOCKER_CORRUPT_PEM": "1"}, ["mock-container-1"])
        checks += 2

        # CI-1b-real: Offline execution only when all four platform child images are cached.
        static_extract_verified = False
        if shutil.which("docker"):
            required_child_refs = [
                f'{lock["base_images"][image_key]["image"]}@{lock["base_images"][image_key]["platforms"][platform]["digest"]}'
                for image_key, platform in (
                    ("alpine:3.20", "linux/amd64"),
                    ("alpine:3.20", "linux/arm64"),
                    ("nginx:alpine", "linux/amd64"),
                    ("nginx:alpine", "linux/arm64"),
                )
            ]
            all_children_cached = all(
                run(["docker", "image", "inspect", ref]).returncode == 0
                for ref in required_child_refs
            )
            if all_children_cached:
                before_c = len([line for line in run(["docker", "ps", "-a", "-q"]).stdout.splitlines() if line.strip()])
                k_out = tmp / "extracted_keys_r7"
                r_ext = run(["bash", str(extractor_path), "--no-pull", "--out-dir", str(k_out)])
                assert r_ext.returncode == 0 and "ALPINE_KEYS_EXTRACTED_STATIC: count=11" in r_ext.stdout, r_ext.stderr
                after_c = len([line for line in run(["docker", "ps", "-a", "-q"]).stdout.splitlines() if line.strip()])
                assert before_c == after_c, f"CI-1b-real: temporary container leaked ({before_c} -> {after_c})"
                assert (k_out / "alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub").is_file()
                assert (k_out / "alpine-devel@lists.alpinelinux.org-616ae350.rsa.pub").is_file()
                static_extract_verified = True
        checks += 1

        # CI-1c: Workflow validator rejects `docker run --platform linux/arm64` without prior QEMU setup
        wf_tmp = tmp / "wf_ci1_neg"
        shutil.copytree(ROOT / ".github/workflows", wf_tmp)
        ci_mut = wf_tmp / "ci.yml"
        ci_mut.write_text(
            ci_mut.read_text(encoding="utf-8").replace(
                "bash scripts/extract_alpine_keys_from_base_images.sh --out-dir /tmp/ferqora-ci-alpine-keys",
                "docker run --rm --platform linux/arm64 alpine:3.20 /bin/sh -c true",
            ),
            encoding="utf-8",
        )
        res_ci1_neg = run(["python3", str(ROOT / "scripts/validate_workflows.py"), "--workflows-dir", str(wf_tmp)])
        assert res_ci1_neg.returncode != 0, "CI-1c: expected validate_workflows.py to reject ARM64 docker run without QEMU"
        checks += 1

        # 12. P5-14-R7 CI-2 APK_REPOSITORY_BASE propagation & fail-closed checks (4 checks)
        # CI-2a: Negative docker-compose.yml mutation allowing empty fallback rejected by validate_container_reproducibility.py
        r_comp = mutated_repo("compose_empty_fallback")
        dc_mut = r_comp / "deploy/compose/docker-compose.yml"
        dc_mut.write_text(
            dc_mut.read_text(encoding="utf-8").replace(
                "${APK_REPOSITORY_BASE:?APK_REPOSITORY_BASE is required}",
                "${APK_REPOSITORY_BASE:-}",
                1,
            ),
            encoding="utf-8",
        )
        expect_vcr_fail(r_comp, "COMPOSE_APK_REPOSITORY_BASE_REQUIRED", "CI-2a:compose_empty_fallback_rejected")
        checks += 1

        # CI-2b: Negative ci.yml mutation dropping APK_REPOSITORY_BASE from an E2E job rejected by validate_workflows.py
        wf_tmp2 = tmp / "wf_ci2_neg"
        shutil.copytree(ROOT / ".github/workflows", wf_tmp2)
        ci_mut2 = wf_tmp2 / "ci.yml"
        ci_mut2.write_text(
            ci_mut2.read_text(encoding="utf-8").replace(
                "    env:\n      APK_REPOSITORY_BASE: ${{ vars.FERQORA_APK_REPOSITORY_BASE }}\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n        with:\n          persist-credentials: false\n      - name: Validate Explicit HTTPS APK_REPOSITORY_BASE (Fail-Closed)\n        run: |\n          set -euo pipefail\n          if [ -z \"${APK_REPOSITORY_BASE}\" ]; then\n            echo \"FAIL: vars.FERQORA_APK_REPOSITORY_BASE is required for P5-01 Docker Compose builds\" >&2",
                "    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n        with:\n          persist-credentials: false\n      - name: Noop\n        run: echo noop",
            ),
            encoding="utf-8",
        )
        res_ci2_neg = run(["python3", str(ROOT / "scripts/validate_workflows.py"), "--workflows-dir", str(wf_tmp2)])
        assert res_ci2_neg.returncode != 0, "CI-2b: expected validate_workflows.py to reject missing E2E APK_REPOSITORY_BASE"
        checks += 1

        # CI-2c & CI-2d: Real `docker compose config` propagation (synthetic HTTPS positive + unset/empty negative)
        compose_verified = False
        if shutil.which("docker"):
            synth_url = "https://apk-mirror.example.invalid/snapshots/synthetic-r7"
            base_env = {
                **os.environ,
                "POSTGRES_PASSWORD": "ci_pg_pass_16chars",
                "POSTGRES_RUNTIME_USER": "ferqora_app",
                "POSTGRES_RUNTIME_PASSWORD": "ci_rt_pass_16chars",
                "FERQORA_MASTER_KEY": "ci_master_key_32_characters_min_000",
                "FERQORA_SESSION_SECRET": "ci_session_sec_32_characters_min_000",
                "FERQORA_STRIPE_WEBHOOK_SECRET": "whsec_ci_placeholder_32_chars_00",
                "APK_REPOSITORY_BASE": synth_url,
            }
            for overlays in (
                ["deploy/compose/docker-compose.yml"],
                ["deploy/compose/docker-compose.yml", "deploy/compose/docker-compose.dev.yml"],
                ["deploy/compose/docker-compose.yml", "deploy/pilot/docker-compose.pilot.yml"],
            ):
                cmd = ["docker", "compose"]
                for ov in overlays:
                    cmd.extend(["-f", str(ROOT / ov)])
                cmd.extend(["config", "--format", "json"])
                r_cfg = subprocess.run(cmd, env=base_env, capture_output=True, text=True)
                assert r_cfg.returncode == 0, f"CI-2c compose config failed for {overlays}: {r_cfg.stderr}"
                cfg_obj = json.loads(r_cfg.stdout)
                for bsvc in ("migrate", "ferqora-api", "ferqora-worker", "admin", "storefront", "proxy"):
                    got_arg = cfg_obj["services"][bsvc]["build"]["args"]["APK_REPOSITORY_BASE"]
                    assert got_arg == synth_url, f"CI-2c {overlays} {bsvc}: got {got_arg} != {synth_url}"

            # Unset APK_REPOSITORY_BASE MUST fail closed
            env_unset = dict(base_env)
            env_unset.pop("APK_REPOSITORY_BASE", None)
            r_unset = subprocess.run(
                ["docker", "compose", "-f", str(ROOT / "deploy/compose/docker-compose.yml"), "config", "--quiet"],
                env=env_unset, capture_output=True, text=True,
            )
            assert r_unset.returncode != 0, "CI-2d: compose config unexpectedly passed with unset APK_REPOSITORY_BASE"

            # Empty APK_REPOSITORY_BASE="" MUST fail closed
            env_empty = {**base_env, "APK_REPOSITORY_BASE": ""}
            r_empty = subprocess.run(
                ["docker", "compose", "-f", str(ROOT / "deploy/compose/docker-compose.yml"), "config", "--quiet"],
                env=env_empty, capture_output=True, text=True,
            )
            assert r_empty.returncode != 0, "CI-2d: compose config unexpectedly passed with empty APK_REPOSITORY_BASE"
            compose_verified = True
        checks += 2

        print(
            f"APK_REPRODUCIBILITY_REMEDIATION_PASSED: checks={checks}/34, "
            f"mirror_manifest_entries=84, stale_p513a_rejected={stale_rejected}, "
            f"ci1_static_extract={static_extract_verified}, ci2_compose_prop={compose_verified}, mode=OFFLINE_LOCAL_ONLY"
        )
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
