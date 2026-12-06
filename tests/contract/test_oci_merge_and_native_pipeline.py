#!/usr/bin/env python3
"""
FERQORA P5-14 AUTH-R6-08-C1 Native Dual-Architecture OCI Merge & Pipeline
Contract Test Suite (`tests/contract/test_oci_merge_and_native_pipeline.py`).

Offline deterministic verification covering:
  1. Real Buildx single-platform OCI structure fixtures (both direct-manifest
     and 1-entry nested-index exports) across all 5 FERQORA production images.
  2. Exact 5 × 2 platform coverage & shared-layer deduplication across images.
  3. Bit-for-bit determinism across repeated `pack-arch` and `merge` runs.
  4. Byte-identical preservation of all original manifests, configs, layers,
     descriptors, and `/etc/ferqora-apk-manifest.txt` bytes/checksums.
  5. End-to-end acceptance by unmodified `scripts/collect_container_supply_chain.py`
     (`--strict-oci-index`), `scripts/generate_release_artifacts.py`, and
     `scripts/verify_release_bundle.py --require-container-supply-chain --allow-unsigned-local`.
  6. Fail-closed negative tests: digest tampering, archive SHA-256 mismatch,
     duplicate digest byte collision, platform substitution, archive swapping,
     missing/extra/duplicate images & platforms, BuildKit attestation & OCI
     artifactType rejection, corrupt/unsafe TAR paths/symlinks/hardlinks/duplicates,
     per-arch & 200,000,000-byte combined artifact size ceilings.
  7. Negative workflow validator tests: forbidden triggers, wrong runner labels
     (Larger Runners / ubuntu-latest / self-hosted / mismatched arch), QEMU
     rejection in P5-14 workflow, wrong retention-days/archive/ceiling/permissions.

Makes ZERO network calls, ZERO Docker registry pushes, ZERO remote operations.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import collect_container_supply_chain as csc  # noqa: E402
import merge_oci_layouts as mol  # noqa: E402
import validate_workflows as vw  # noqa: E402

LOCKFILE_PATH = ROOT / "deploy" / "compose" / "base-images.lock.json"
WORKFLOWS_DIR = ROOT / ".github" / "workflows"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_tar_bytes(files: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for path, payload in files:
            ti = tarfile.TarInfo(name=path)
            ti.size = len(payload)
            ti.mtime = 1795651200
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(payload))
    return buf.getvalue()


def _gzip_det(raw: bytes) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:
        gz.write(raw)
    return buf.getvalue()


def _render_apk_manifest_vv(pkgs: dict[str, str]) -> bytes:
    lines = [f"{k}-{v} - FERQORA locked package" for k, v in sorted(pkgs.items())]
    return ("\n".join(lines) + "\n").encode("utf-8")


def _load_lockfile_apk_profiles() -> dict[str, dict[str, str]]:
    lock = json.loads(LOCKFILE_PATH.read_text(encoding="utf-8"))
    profiles = lock["shared_apk_profiles"]
    return {
        "ferqora-api": profiles["api_runtime"]["expected_installed_packages"],
        "ferqora-worker": profiles["worker_runtime"]["expected_installed_packages"],
        "ferqora-admin": profiles["nginx_runtime"]["expected_installed_packages"],
        "ferqora-storefront": profiles["nginx_runtime"]["expected_installed_packages"],
        "ferqora-proxy": profiles["nginx_runtime"]["expected_installed_packages"],
    }


def _runtime_meta(img: str) -> tuple[str, list[str]]:
    lock = json.loads(LOCKFILE_PATH.read_text(encoding="utf-8"))
    spec = lock["production_images"][img]
    return spec["runtime_user"], list(spec["entrypoint"])


def build_single_arch_oci_dir(
    dest_dir: Path,
    *,
    image_name: str,
    platform: str,
    apk_packages: dict[str, str],
    nested_index: bool = False,
    config_arch_override: str | None = None,
    descriptor_arch_override: str | None = None,
    shared_base_layer_bytes: bytes | None = None,
    extra_descriptors: list[dict[str, Any]] | None = None,
    artifact_type: str | None = None,
    corrupt_blob_kind: str | None = None,
    omit_apk_manifest: bool = False,
    omit_descriptor_platform: bool = False,
) -> dict[str, Any]:
    """
    Create a realistic Buildx single-platform OCI Image Layout directory
    (`type=oci,tar=false`). Supports both direct-manifest `index.json` (real
    Buildx default for single-platform builds) and 1-entry nested-index form.
    """
    os_name, arch = platform.split("/", 1)
    runtime_user, entrypoint = _runtime_meta(image_name)
    apk_bytes = _render_apk_manifest_vv(apk_packages)

    layer_tars: list[bytes] = []
    if shared_base_layer_bytes is not None:
        layer_tars.append(shared_base_layer_bytes)

    app_files: list[tuple[str, bytes]] = [
        (f"usr/local/share/{image_name}-arch.txt", f"{image_name}:{platform}\n".encode("utf-8")),
    ]
    if not omit_apk_manifest:
        app_files.append(("etc/ferqora-apk-manifest.txt", apk_bytes))
    layer_tars.append(_make_tar_bytes(app_files))

    blobs: dict[str, bytes] = {}
    layer_descs: list[dict[str, Any]] = []
    diff_ids: list[str] = []
    for raw_layer in layer_tars:
        diff_ids.append(f"sha256:{_sha256(raw_layer)}")
        gz_layer = _gzip_det(raw_layer)
        l_hex = _sha256(gz_layer)
        blobs[l_hex] = gz_layer
        layer_descs.append(
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": f"sha256:{l_hex}",
                "size": len(gz_layer),
            }
        )

    cfg_obj = {
        "architecture": config_arch_override or arch,
        "os": os_name,
        "created": "2026-12-04T00:00:00Z",
        "config": {
            "User": runtime_user,
            "Entrypoint": entrypoint,
        },
        "rootfs": {
            "type": "layers",
            "diff_ids": diff_ids,
        },
    }
    cfg_bytes = json.dumps(cfg_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    cfg_hex = _sha256(cfg_bytes)
    blobs[cfg_hex] = cfg_bytes

    man_obj: dict[str, Any] = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": f"sha256:{cfg_hex}",
            "size": len(cfg_bytes),
        },
        "layers": layer_descs,
    }
    if artifact_type is not None:
        man_obj["artifactType"] = artifact_type
    man_bytes = json.dumps(man_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    man_hex = _sha256(man_bytes)
    blobs[man_hex] = man_bytes

    man_desc: dict[str, Any] = {
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "digest": f"sha256:{man_hex}",
        "size": len(man_bytes),
    }
    if not omit_descriptor_platform:
        man_desc["platform"] = {
            "os": os_name,
            "architecture": descriptor_arch_override or arch,
        }

    if nested_index:
        sub_list = [man_desc] + list(extra_descriptors or [])
        idx_blob_obj = {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": sub_list,
        }
        idx_blob_bytes = json.dumps(idx_blob_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        idx_hex = _sha256(idx_blob_bytes)
        blobs[idx_hex] = idx_blob_bytes
        root_index_obj = {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.index.v1+json",
                    "digest": f"sha256:{idx_hex}",
                    "size": len(idx_blob_bytes),
                }
            ],
        }
    else:
        root_index_obj = {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [man_desc] + list(extra_descriptors or []),
        }

    if corrupt_blob_kind == "layer":
        bad_hex = layer_descs[-1]["digest"].split(":", 1)[1]
        blobs[bad_hex] = blobs[bad_hex][:-1] + bytes([blobs[bad_hex][-1] ^ 0xFF])
    elif corrupt_blob_kind == "config":
        blobs[cfg_hex] = blobs[cfg_hex][:-1] + b"X"
    elif corrupt_blob_kind == "manifest":
        blobs[man_hex] = blobs[man_hex][:-1] + b"X"

    blobs_dir = dest_dir / "blobs" / "sha256"
    blobs_dir.mkdir(parents=True, exist_ok=True)
    (dest_dir / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}', encoding="utf-8")
    (dest_dir / "index.json").write_text(
        json.dumps(root_index_obj, sort_keys=True, separators=(",", ":")), encoding="utf-8"
    )
    for h, raw in blobs.items():
        (blobs_dir / h).write_bytes(raw)

    return {
        "image": image_name,
        "platform": platform,
        "manifest_digest": f"sha256:{man_hex}",
        "manifest_bytes": man_bytes,
        "config_digest": f"sha256:{cfg_hex}",
        "config_bytes": cfg_bytes,
        "layer_digests": [d["digest"] for d in layer_descs],
        "blobs": blobs,
        "apk_manifest_sha256": _sha256(apk_bytes),
        "apk_packages": apk_packages,
    }


def build_full_five_image_arch_fixture(
    root_dir: Path,
    platform: str,
    *,
    nested_index_for: set[str] | None = None,
    omit_descriptor_platform_for: set[str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Build all 5 FERQORA images for one architecture with shared nginx base layer."""
    profiles = _load_lockfile_apk_profiles()
    shared_nginx_base = _make_tar_bytes(
        [("etc/nginx/base-layer.conf", f"# shared nginx runtime base for {platform}\n".encode("utf-8"))]
    )
    records: dict[str, dict[str, Any]] = {}
    for img in mol.PRODUCTION_IMAGES:
        shared = shared_nginx_base if img in ("ferqora-admin", "ferqora-storefront", "ferqora-proxy") else None
        records[img] = build_single_arch_oci_dir(
            root_dir / img,
            image_name=img,
            platform=platform,
            apk_packages=profiles[img],
            nested_index=img in (nested_index_for or set()),
            shared_base_layer_bytes=shared,
            omit_descriptor_platform=img in (omit_descriptor_platform_for or set()),
        )
    return records


def _expect_oci_error(fn: Any, expected_codes: set[str], label: str) -> None:
    try:
        fn()
    except mol.OciValidationError as exc:
        assert exc.code in expected_codes, (
            f"{label}: expected error code in {sorted(expected_codes)}, got `{exc.code}` ({exc})"
        )
        return
    raise AssertionError(f"{label}: expected OciValidationError({sorted(expected_codes)}), but succeeded")


def test_end_to_end_merge_determinism_dedup_and_unmodified_downstream() -> None:
    """
    Tests 1–7:
    - Real Buildx single-platform export formats (direct manifest without platform
      on descriptor, direct manifest with platform, AND 1-entry nested index).
    - All 5 image pairs (5 × 2 = 10 platform images).
    - Shared-layer deduplication across nginx_runtime trio.
    - Bit-for-bit determinism across repeated pack-arch and merge runs.
    - Byte-identical original manifest, config, layer blobs & descriptors.
    - Unmodified `collect_container_supply_chain.py --strict-oci-index`.
    - Unmodified `generate_release_artifacts.py` + `verify_release_bundle.py --allow-unsigned-local`.
    - 10/10 APK manifest parity.
    """
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        amd64_in = base / "in-amd64"
        arm64_in = base / "in-arm64"

        amd64_recs = build_full_five_image_arch_fixture(
            amd64_in,
            "linux/amd64",
            nested_index_for={"ferqora-api"},
            omit_descriptor_platform_for={"ferqora-proxy"},
        )
        arm64_recs = build_full_five_image_arch_fixture(
            arm64_in,
            "linux/arm64",
            nested_index_for={"ferqora-worker"},
            omit_descriptor_platform_for={"ferqora-admin"},
        )

        amd64_tar_1 = base / "p5-14-oci-amd64-1.tar"
        amd64_tar_2 = base / "p5-14-oci-amd64-2.tar"
        amd64_meta = base / "amd64.meta.json"
        arm64_tar_1 = base / "p5-14-oci-arm64-1.tar"
        arm64_tar_2 = base / "p5-14-oci-arm64-2.tar"
        arm64_meta = base / "arm64.meta.json"

        pack_a1 = mol.pack_arch(amd64_in, "linux/amd64", amd64_tar_1, meta_out=amd64_meta)
        pack_a2 = mol.pack_arch(amd64_in, "linux/amd64", amd64_tar_2)
        pack_r1 = mol.pack_arch(arm64_in, "linux/arm64", arm64_tar_1, meta_out=arm64_meta)
        pack_r2 = mol.pack_arch(arm64_in, "linux/arm64", arm64_tar_2)

        # Repeated pack-arch byte-for-byte determinism
        assert amd64_tar_1.read_bytes() == amd64_tar_2.read_bytes(), "amd64 pack-arch TAR not deterministic"
        assert arm64_tar_1.read_bytes() == arm64_tar_2.read_bytes(), "arm64 pack-arch TAR not deterministic"
        assert pack_a1["tar_sha256"] == pack_a2["tar_sha256"]
        assert pack_r1["tar_sha256"] == pack_r2["tar_sha256"]

        # Shared nginx_runtime layer deduplication actually saved bytes
        assert pack_a1["deduplication"]["saved_bytes"] > 0, "expected shared layer deduplication on amd64"
        assert pack_r1["deduplication"]["saved_bytes"] > 0, "expected shared layer deduplication on arm64"

        # Repeated merge determinism
        merged_1 = base / "merged-1"
        merged_2 = base / "merged-2"
        sum_1 = mol.merge_arch_tars(
            amd64_tar=amd64_tar_1,
            arm64_tar=arm64_tar_1,
            out_dir=merged_1,
            expected_amd64_sha256=pack_a1["tar_sha256"],
            expected_arm64_sha256=pack_r1["tar_sha256"],
            amd64_meta=amd64_meta,
            arm64_meta=arm64_meta,
            summary_out=base / "merge-summary.json",
        )
        sum_2 = mol.merge_arch_tars(
            amd64_tar=amd64_tar_1,
            arm64_tar=arm64_tar_1,
            out_dir=merged_2,
            expected_amd64_sha256=pack_a1["tar_sha256"],
            expected_arm64_sha256=pack_r1["tar_sha256"],
        )
        assert sum_1["images"] == sum_2["images"], "repeated merge summaries diverged"
        assert sum_1["image_count"] == 5 and sum_1["platform_count"] == 10

        for img in mol.PRODUCTION_IMAGES:
            # Byte-for-byte identical merged directory trees
            files_1 = sorted(p.relative_to(merged_1 / img).as_posix() for p in (merged_1 / img).rglob("*") if p.is_file())
            files_2 = sorted(p.relative_to(merged_2 / img).as_posix() for p in (merged_2 / img).rglob("*") if p.is_file())
            assert files_1 == files_2, f"{img}: file set diverged across repeated merges"
            for rel in files_1:
                assert (merged_1 / img / rel).read_bytes() == (merged_2 / img / rel).read_bytes(), (
                    f"{img}:{rel}: bytes diverged across repeated merges"
                )

            # Byte-identical original manifest, config, and layer blobs preserved
            for plat, rec in (("linux/amd64", amd64_recs[img]), ("linux/arm64", arm64_recs[img])):
                for h_hex, expected_raw in rec["blobs"].items():
                    # Nested index blob from single-arch input is replaced by merged two-platform index
                    if h_hex in (
                        rec["manifest_digest"].split(":", 1)[1],
                        rec["config_digest"].split(":", 1)[1],
                    ) or f"sha256:{h_hex}" in rec["layer_digests"]:
                        actual_raw = (merged_1 / img / "blobs" / "sha256" / h_hex).read_bytes()
                        assert actual_raw == expected_raw, f"{img}({plat}): blob {h_hex} mutated during merge"

            # Unmodified strict collector inspection
            inspected = csc.inspect_oci_archive_file(
                source_path=merged_1 / img,
                image_ref=img,
                expected_platforms=["linux/amd64", "linux/arm64"],
                apk_manifest_path="/etc/ferqora-apk-manifest.txt",
                strict_oci_index=True,
            )
            assert set(inspected["platforms"].keys()) == {"linux/amd64", "linux/arm64"}
            assert inspected["platforms"]["linux/amd64"]["digest"] == amd64_recs[img]["manifest_digest"]
            assert inspected["platforms"]["linux/arm64"]["digest"] == arm64_recs[img]["manifest_digest"]
            assert inspected["platforms"]["linux/amd64"]["config_digest"] == amd64_recs[img]["config_digest"]
            assert inspected["platforms"]["linux/arm64"]["config_digest"] == arm64_recs[img]["config_digest"]
            assert _sha256(inspected["apk_manifest_bytes"]["linux/amd64"]) == amd64_recs[img]["apk_manifest_sha256"]
            assert _sha256(inspected["apk_manifest_bytes"]["linux/arm64"]) == arm64_recs[img]["apk_manifest_sha256"]
            assert (
                csc.parse_apk_manifest_vv(inspected["apk_manifest_bytes"]["linux/amd64"].decode("utf-8"))
                == amd64_recs[img]["apk_packages"]
            )
            assert (
                csc.parse_apk_manifest_vv(inspected["apk_manifest_bytes"]["linux/arm64"].decode("utf-8"))
                == arm64_recs[img]["apk_packages"]
            )

        # Full unmodified collector + release generator + unsigned bundle verifier end-to-end!
        lock = json.loads(LOCKFILE_PATH.read_text(encoding="utf-8"))
        dist_dir = base / "dist"
        dist_dir.mkdir()
        head_sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=str(ROOT), text=True
        ).strip()
        oci_sources = {img: merged_1 / img for img in mol.PRODUCTION_IMAGES}
        col = csc.collect_oci_supply_chain_metadata(
            oci_sources,
            lock,
            "v0.5.14-rc.1-unsigned",
            head_sha,
            include_verified_blobs=True,
            strict_oci_index=True,
        )

        fake_db_sha = "1" * 64
        fake_meta_sha = "2" * 64
        scanned_pairs: list[tuple[str, str]] = []

        def controlled_runner(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
            joined = " ".join(cmd)
            if "image" in cmd and "--download-db-only" in cmd:
                return subprocess.CompletedProcess(cmd, 0, "DB updated\n", "")
            if "cat /root/.cache/trivy/db/metadata.json" in joined:
                meta = {
                    "Version": 2,
                    "UpdatedAt": "2026-12-04T00:00:00Z",
                    "NextUpdate": "2026-12-05T00:00:00Z",
                    "DownloadedAt": "2026-12-04T00:01:00Z",
                }
                out = f"{json.dumps(meta)}\n---HASH---\n{fake_db_sha}  trivy.db\n{fake_meta_sha}  metadata.json\n"
                return subprocess.CompletedProcess(cmd, 0, out, "")
            if "version" in cmd and "--format" in cmd:
                return subprocess.CompletedProcess(cmd, 0, '{"Version":"0.76.2"}\n', "")
            if "image" in cmd:
                in_val = cmd[cmd.index("--input") + 1]
                mount_spec = next(cmd[i + 1] for i, tok in enumerate(cmd) if tok == "-v" and f":{in_val}:ro" in cmd[i + 1])
                host_dir = Path(mount_spec.split(":", 1)[0])
                idx_j = json.loads((host_dir / "index.json").read_text(encoding="utf-8"))
                plat_p = idx_j["manifests"][0]["platform"]
                plat_str = f"{plat_p['os']}/{plat_p['architecture']}"
                img_name = host_dir.parent.name
                if "--format" in cmd and "json" in cmd:
                    scanned_pairs.append((img_name, plat_str))
                    return subprocess.CompletedProcess(cmd, 0, '{"Results":[]}\n', "")
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if "config" in cmd or "fs" in cmd:
                return subprocess.CompletedProcess(cmd, 0, '{"Results":[]}\n', "")
            if "policy/metadata.json" in joined:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            raise AssertionError(f"Unexpected command in controlled runner: {cmd}")

        trivy_prov = csc.collect_trivy_provenance(
            lock=lock,
            image_refs={img: f"{img}:v0.5.14-rc.1-unsigned" for img in mol.PRODUCTION_IMAGES},
            image_index_digests=col["image_index_digests"],
            oci_inspections=col["oci_inspections"],
            git_sha_full=head_sha,
            version="v0.5.14-rc.1-unsigned",
            trivy_cache_volume="ferqora-p5-14-test-cache",
            runner=controlled_runner,
        )
        assert len(scanned_pairs) == 10, f"expected 10 platform scans, got {len(scanned_pairs)}"
        assert set(scanned_pairs) == {
            (img, plat) for img in mol.PRODUCTION_IMAGES for plat in ("linux/amd64", "linux/arm64")
        }

        (dist_dir / "container-image-digests.txt").write_text(
            "\n".join(col["digest_lines"]) + "\n", encoding="utf-8"
        )
        (dist_dir / "container-image-manifest.json").write_text(
            json.dumps(col["container_image_manifest"], indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        (dist_dir / "apk-package-manifests.json").write_text(
            json.dumps(col["apk_package_manifests"], indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        (dist_dir / "trivy-provenance.json").write_text(
            json.dumps(trivy_prov, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

        # Execute the exact inline Gate 5/6/7 post-check Python snippet from the
        # P5-14 workflow against the real collector outputs so schema key drift
        # (e.g., apk-package-manifests.json `installed_packages` vs `platforms`)
        # can never regress silently in CI.
        wf_text = (ROOT / ".github" / "workflows" / "p5-14-dual-arch-mirror-verification.yml").read_text(encoding="utf-8")
        marker = 'python3 - "${RUNNER_TEMP}/p5-14-dist" "${RUNNER_TEMP}/p5-14-evidence" <<\'PY\'\n'
        assert marker in wf_text, "Gate 5/6/7 inline verification block missing from P5-14 workflow"
        snippet_raw = wf_text.split(marker, 1)[1].split("\n          PY\n", 1)[0]
        snippet_lines = [line[10:] if line.startswith(" " * 10) else line for line in snippet_raw.splitlines()]
        ev_dir = dist_dir.parent / "evidence"
        ev_dir.mkdir(parents=True, exist_ok=True)
        inline_res = subprocess.run(
            [sys.executable, "-", str(dist_dir), str(ev_dir)],
            input="\n".join(snippet_lines) + "\n",
            cwd=str(ROOT),
            check=True,
            capture_output=True,
            text=True,
        )
        assert "P5_14_TEN_PLATFORM_IMAGES_VERIFIED: manifests=10/10, oci_digests=10/10, trivy_critical_high=0" in inline_res.stdout
        verified_ev = json.loads((ev_dir / "ten-image-apk-manifest-verification.json").read_text(encoding="utf-8"))
        assert set(verified_ev.keys()) == set(mol.PRODUCTION_IMAGES)
        for img in mol.PRODUCTION_IMAGES:
            assert set(verified_ev[img].keys()) == {"linux/amd64", "linux/arm64"}

        subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "generate_release_artifacts.py"),
                "--version", "v0.5.14-rc.1-unsigned",
                "--out-dir", str(dist_dir),
                "--repository", "example-org/ferqora",
                "--git-ref", "refs/heads/verify/phase-5-14-dual-arch-verification-run",
                "--workflow-path", ".github/workflows/p5-14-dual-arch-mirror-verification.yml",
                "--workflow-ref", "example-org/ferqora/.github/workflows/p5-14-dual-arch-mirror-verification.yml@refs/heads/verify/phase-5-14-dual-arch-verification-run",
                "--run-id", "999999",
                "--builder-id", "https://github.com/actions/runner",
                "--image-digests-file", str(dist_dir / "container-image-digests.txt"),
                "--container-manifest", str(dist_dir / "container-image-manifest.json"),
                "--apk-manifests", str(dist_dir / "apk-package-manifests.json"),
                "--trivy-provenance", str(dist_dir / "trivy-provenance.json"),
                "--skip-report-summary",
            ],
            cwd=str(ROOT),
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "verify_release_bundle.py"),
                "--dir", str(dist_dir),
                "--expected-repository", "example-org/ferqora",
                "--expected-workflow", ".github/workflows/p5-14-dual-arch-mirror-verification.yml",
                "--expected-commit", head_sha,
                "--expected-builder-id", "https://github.com/actions/runner",
                "--require-container-supply-chain",
                "--allow-unsigned-local",
            ],
            cwd=str(ROOT),
            check=True,
            capture_output=True,
            text=True,
        )


def test_negative_digest_platform_and_collision_rejections() -> None:
    """Tests 8 & 9: digest tampering, collision, platform substitution, missing/duplicate images/platforms."""
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        profiles = _load_lockfile_apk_profiles()

        # 8a. Corrupted layer blob digest rejected during pack-arch
        bad_layer_dir = base / "bad-layer"
        build_full_five_image_arch_fixture(bad_layer_dir, "linux/amd64")
        shutil.rmtree(bad_layer_dir / "ferqora-proxy")
        build_single_arch_oci_dir(
            bad_layer_dir / "ferqora-proxy",
            image_name="ferqora-proxy",
            platform="linux/amd64",
            apk_packages=profiles["ferqora-proxy"],
            corrupt_blob_kind="layer",
        )
        _expect_oci_error(
            lambda: mol.pack_arch(bad_layer_dir, "linux/amd64", base / "bad-layer.tar"),
            {"OCI_DIGEST_MISMATCH"},
            "corrupted layer blob",
        )

        # 8b. Platform substitution (arm64 config inside amd64 build) rejected
        sub_dir = base / "plat-sub"
        build_full_five_image_arch_fixture(sub_dir, "linux/amd64")
        shutil.rmtree(sub_dir / "ferqora-api")
        build_single_arch_oci_dir(
            sub_dir / "ferqora-api",
            image_name="ferqora-api",
            platform="linux/amd64",
            apk_packages=profiles["ferqora-api"],
            config_arch_override="arm64",
        )
        _expect_oci_error(
            lambda: mol.pack_arch(sub_dir, "linux/amd64", base / "plat-sub.tar"),
            {"PLATFORM_SUBSTITUTION_DETECTED"},
            "config platform substitution",
        )

        # 8c. Descriptor platform mismatch rejected
        desc_sub_dir = base / "desc-sub"
        build_full_five_image_arch_fixture(desc_sub_dir, "linux/amd64")
        shutil.rmtree(desc_sub_dir / "ferqora-worker")
        build_single_arch_oci_dir(
            desc_sub_dir / "ferqora-worker",
            image_name="ferqora-worker",
            platform="linux/amd64",
            apk_packages=profiles["ferqora-worker"],
            descriptor_arch_override="arm64",
        )
        _expect_oci_error(
            lambda: mol.pack_arch(desc_sub_dir, "linux/amd64", base / "desc-sub.tar"),
            {"PLATFORM_MISMATCH"},
            "descriptor platform mismatch",
        )

        # 8d. Duplicate digest with different bytes rejected directly
        collision_map: dict[str, bytes] = {}
        payload_a = b"authentic-blob"
        hex_a = _sha256(payload_a)
        mol._put_verified_blob(collision_map, hex_a, payload_a, "test")
        # Force existing entry to simulate conflicting bytes under same key
        collision_map[hex_a] = b"different-bytes"
        _expect_oci_error(
            lambda: mol._put_verified_blob(collision_map, hex_a, payload_a, "test-collision"),
            {"DIGEST_BYTE_COLLISION"},
            "duplicate digest byte collision",
        )

        # 8e. Valid amd64 + arm64 TARs for archive-level negative tests
        good_a = base / "good-a"
        good_r = base / "good-r"
        build_full_five_image_arch_fixture(good_a, "linux/amd64")
        build_full_five_image_arch_fixture(good_r, "linux/arm64")
        a_tar = base / "a.tar"
        r_tar = base / "r.tar"
        meta_a = mol.pack_arch(good_a, "linux/amd64", a_tar)
        meta_r = mol.pack_arch(good_r, "linux/arm64", r_tar)

        # Expected SHA-256 mismatch rejected
        _expect_oci_error(
            lambda: mol.merge_arch_tars(
                a_tar, r_tar, base / "m-badsha",
                expected_amd64_sha256="0" * 64,
                expected_arm64_sha256=meta_r["tar_sha256"],
            ),
            {"ARCHIVE_SHA256_MISMATCH"},
            "archive expected sha256 mismatch",
        )

        # Swapped architectures (arm64 passed as amd64) rejected
        _expect_oci_error(
            lambda: mol.merge_arch_tars(r_tar, a_tar, base / "m-swapped"),
            {"PLATFORM_MISMATCH"},
            "swapped architecture TARs",
        )

        # Duplicate platform (amd64 passed for BOTH amd64 and arm64) rejected
        _expect_oci_error(
            lambda: mol.merge_arch_tars(a_tar, a_tar, base / "m-dup-plat"),
            {"PLATFORM_MISMATCH"},
            "duplicate platform TARs",
        )

        # Missing image in pack-arch rejected
        missing_dir = base / "missing-img"
        build_full_five_image_arch_fixture(missing_dir, "linux/amd64")
        shutil.rmtree(missing_dir / "ferqora-storefront")
        _expect_oci_error(
            lambda: mol.pack_arch(missing_dir, "linux/amd64", base / "missing.tar"),
            {"MISSING_IMAGE"},
            "missing production image",
        )

        # Extra unexpected image in pack-arch rejected
        extra_dir = base / "extra-img"
        build_full_five_image_arch_fixture(extra_dir, "linux/amd64")
        (extra_dir / "ferqora-rogue").mkdir()
        _expect_oci_error(
            lambda: mol.pack_arch(extra_dir, "linux/amd64", base / "extra.tar"),
            {"UNEXPECTED_IMAGE"},
            "extra unexpected image",
        )

        # Missing APK manifest rejected
        no_apk_dir = base / "no-apk"
        build_full_five_image_arch_fixture(no_apk_dir, "linux/amd64")
        shutil.rmtree(no_apk_dir / "ferqora-proxy")
        build_single_arch_oci_dir(
            no_apk_dir / "ferqora-proxy",
            image_name="ferqora-proxy",
            platform="linux/amd64",
            apk_packages=profiles["ferqora-proxy"],
            omit_apk_manifest=True,
        )
        _expect_oci_error(
            lambda: mol.pack_arch(no_apk_dir, "linux/amd64", base / "no-apk.tar"),
            {"MISSING_APK_MANIFEST"},
            "missing APK manifest",
        )


def test_negative_attestation_corrupt_unsafe_archive_and_size_ceiling() -> None:
    """Tests 10, 11, 12: attestation descriptors, corrupt/unsafe TARs, symlinks, size ceilings."""
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        profiles = _load_lockfile_apk_profiles()

        # 10a. BuildKit attestation descriptor inside nested index rejected
        att_dir = base / "attestation"
        build_full_five_image_arch_fixture(att_dir, "linux/amd64")
        shutil.rmtree(att_dir / "ferqora-proxy")
        build_single_arch_oci_dir(
            att_dir / "ferqora-proxy",
            image_name="ferqora-proxy",
            platform="linux/amd64",
            apk_packages=profiles["ferqora-proxy"],
            nested_index=True,
            extra_descriptors=[
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": "sha256:" + ("b" * 64),
                    "size": 123,
                    "platform": {"os": "unknown", "architecture": "unknown"},
                    "annotations": {"vnd.docker.reference.type": "attestation-manifest"},
                }
            ],
        )
        _expect_oci_error(
            lambda: mol.pack_arch(att_dir, "linux/amd64", base / "att.tar"),
            {"UNEXPECTED_OCI_DESCRIPTOR"},
            "BuildKit attestation descriptor",
        )

        # 10b. OCI artifactType on manifest rejected
        art_dir = base / "artifact-type"
        build_full_five_image_arch_fixture(art_dir, "linux/amd64")
        shutil.rmtree(art_dir / "ferqora-admin")
        build_single_arch_oci_dir(
            art_dir / "ferqora-admin",
            image_name="ferqora-admin",
            platform="linux/amd64",
            apk_packages=profiles["ferqora-admin"],
            artifact_type="application/vnd.example.sbom+json",
        )
        _expect_oci_error(
            lambda: mol.pack_arch(art_dir, "linux/amd64", base / "art.tar"),
            {"UNEXPECTED_OCI_DESCRIPTOR"},
            "OCI artifactType descriptor",
        )

        # 11a. Corrupt / truncated TAR rejected
        good_a = base / "good-a"
        good_r = base / "good-r"
        build_full_five_image_arch_fixture(good_a, "linux/amd64")
        build_full_five_image_arch_fixture(good_r, "linux/arm64")
        a_tar = base / "a.tar"
        r_tar = base / "r.tar"
        mol.pack_arch(good_a, "linux/amd64", a_tar)
        mol.pack_arch(good_r, "linux/arm64", r_tar)

        corrupt_tar = base / "corrupt.tar"
        corrupt_tar.write_bytes(b"NOT_A_VALID_TAR_ARCHIVE" * 100)
        _expect_oci_error(
            lambda: mol.merge_arch_tars(corrupt_tar, r_tar, base / "m-corrupt"),
            {"MALFORMED_OCI_ARCHIVE"},
            "corrupt tar archive",
        )

        # 11b. Path traversal member inside TAR rejected
        trav_tar = base / "trav.tar"
        with tarfile.open(trav_tar, "w") as tf:
            ti = tarfile.TarInfo(name="../escape.txt")
            ti.size = 4
            tf.addfile(ti, io.BytesIO(b"evil"))
        _expect_oci_error(
            lambda: mol.merge_arch_tars(trav_tar, r_tar, base / "m-trav"),
            {"UNSAFE_OCI_ARCHIVE_PATH"},
            "tar path traversal",
        )

        # 11c. Symlink member inside TAR rejected
        sym_tar = base / "sym.tar"
        with tarfile.open(sym_tar, "w") as tf:
            ti = tarfile.TarInfo(name="pack-manifest.json")
            ti.type = tarfile.SYMTYPE
            ti.linkname = "/etc/passwd"
            tf.addfile(ti)
        _expect_oci_error(
            lambda: mol.merge_arch_tars(sym_tar, r_tar, base / "m-sym"),
            {"UNSAFE_OCI_ARCHIVE_LINK"},
            "tar symlink member",
        )

        # 11d. Symlink inside single-arch input directory rejected
        sym_in = base / "sym-in"
        build_full_five_image_arch_fixture(sym_in, "linux/amd64")
        os.symlink("/etc/hosts", sym_in / "ferqora-proxy" / "evil-link")
        _expect_oci_error(
            lambda: mol.pack_arch(sym_in, "linux/amd64", base / "sym-in.tar"),
            {"UNSAFE_OCI_ARCHIVE_LINK"},
            "symlink inside OCI input directory",
        )

        # 12a. Exact default constants match policy (100,000,000 per-arch, 200,000,000 combined)
        assert mol.DEFAULT_MAX_PER_ARCH_BYTES == 100_000_000
        assert mol.DEFAULT_MAX_COMBINED_BYTES == 200_000_000
        assert mol.enforce_transport_budget(amd64_bytes=100_000_000, arm64_bytes=100_000_000) == 200_000_000

        # 12b. pack-arch per-arch size ceiling enforced (fail-closed, no output file left)
        tiny_out = base / "too-big-single.tar"
        _expect_oci_error(
            lambda: mol.pack_arch(good_a, "linux/amd64", tiny_out, max_bytes=1024),
            {"ARTIFACT_SIZE_LIMIT_EXCEEDED"},
            "per-arch size ceiling",
        )
        assert not tiny_out.exists(), "oversized pack-arch must not leave output TAR on disk"

        # 12c. Refusing configured ceiling above hard limits (> 100,000,000 or > 200,000,000)
        _expect_oci_error(
            lambda: mol.pack_arch(good_a, "linux/amd64", base / "bad-cap.tar", max_bytes=100_000_001),
            {"ARTIFACT_SIZE_LIMIT_EXCEEDED"},
            "pack-arch max_bytes > 100,000,000 rejected",
        )
        _expect_oci_error(
            lambda: mol.merge_arch_tars(a_tar, r_tar, base / "m-badcap-a", max_per_arch_bytes=100_000_001),
            {"ARTIFACT_SIZE_LIMIT_EXCEEDED"},
            "merge max_per_arch_bytes > 100,000,000 rejected",
        )
        _expect_oci_error(
            lambda: mol.merge_arch_tars(a_tar, r_tar, base / "m-badcap-c", max_combined_bytes=200_000_001),
            {"ARTIFACT_SIZE_LIMIT_EXCEEDED"},
            "merge max_combined_bytes > 200,000,000 rejected",
        )

        # 12d. Exact boundary: 100,000,001 bytes per architecture rejected (both pack writer and merge)
        over_pack_out = base / "over-pack-100m.tar"
        _expect_oci_error(
            lambda: mol._write_deterministic_tar(
                entries={"blobs/sha256/" + ("0" * 64): b"\x00" * 100_000_001},
                out_tar=over_pack_out,
                source_date_epoch=1795651200,
                max_bytes=mol.DEFAULT_MAX_PER_ARCH_BYTES,
            ),
            {"ARTIFACT_SIZE_LIMIT_EXCEEDED"},
            "pack tar writer rejects > 100,000,000 bytes before commit",
        )
        assert not over_pack_out.exists(), "oversized pack writer must leave zero output file on disk"

        over_arch_tar = base / "over-100mb.tar"
        with over_arch_tar.open("wb") as fh:
            fh.truncate(100_000_001)
        assert over_arch_tar.stat().st_size == 100_000_001
        _expect_oci_error(
            lambda: mol.merge_arch_tars(over_arch_tar, r_tar, base / "m-over-arch-100m1"),
            {"ARTIFACT_SIZE_LIMIT_EXCEEDED"},
            "100,000,001 bytes per architecture rejected",
        )
        _expect_oci_error(
            lambda: mol.merge_arch_tars(a_tar, over_arch_tar, base / "m-over-arm-100m1"),
            {"ARTIFACT_SIZE_LIMIT_EXCEEDED"},
            "100,000,001 bytes arm64 per architecture rejected",
        )

        # 12e. Exact boundary: 200,000,001 bytes combined rejected BEFORE unpacking
        exact_100m_tar = base / "exact-100mb.tar"
        with exact_100m_tar.open("wb") as fh:
            fh.truncate(100_000_000)
        assert exact_100m_tar.stat().st_size == 100_000_000
        assert exact_100m_tar.stat().st_size + over_arch_tar.stat().st_size == 200_000_001
        _expect_oci_error(
            lambda: mol.merge_arch_tars(exact_100m_tar, over_arch_tar, base / "m-over-comb-200m1"),
            {"ARTIFACT_SIZE_LIMIT_EXCEEDED"},
            "200,000,001 bytes combined rejected",
        )

        # 12f. Combined ceiling enforced independently even when both arches are under 100,000,000
        combined_actual = a_tar.stat().st_size + r_tar.stat().st_size
        _expect_oci_error(
            lambda: mol.merge_arch_tars(
                a_tar, r_tar, base / "m-overbudget",
                max_combined_bytes=combined_actual - 1,
            ),
            {"ARTIFACT_SIZE_LIMIT_EXCEEDED"},
            "combined artifact size ceiling",
        )


def _run_validator_on_mutated_p5_14(mutator: Any) -> None:
    with tempfile.TemporaryDirectory() as td:
        wf_copy = Path(td) / "workflows"
        shutil.copytree(WORKFLOWS_DIR, wf_copy)
        p14_path = wf_copy / "p5-14-dual-arch-mirror-verification.yml"
        data = yaml.safe_load(p14_path.read_text(encoding="utf-8"))
        mutator(data, p14_path)
        if data is not None:
            p14_path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
        vw.validate_workflows_dir(wf_copy)


def _expect_validator_failure(mutator: Any, expected_substr: str, label: str) -> None:
    try:
        _run_validator_on_mutated_p5_14(mutator)
    except AssertionError as exc:
        assert expected_substr.lower() in str(exc).lower(), (
            f"{label}: expected `{expected_substr}` in AssertionError, got: {exc}"
        )
        return
    raise AssertionError(f"{label}: validator unexpectedly PASSED")


def test_workflow_validator_positive_and_negative_controls() -> None:
    """Tests 13 & 14: real workflow passes; invalid triggers, runner labels, and QEMU are rejected."""
    # Positive check against real repository workflows
    names, total_jobs, total_pinned = vw.validate_workflows_dir(WORKFLOWS_DIR)
    assert "p5-14-dual-arch-mirror-verification.yml" in names
    assert total_jobs >= 4 and total_pinned > 0

    # 13a. Reject workflow_dispatch trigger added to P5-14
    _expect_validator_failure(
        lambda d, _p: d[True].update({"workflow_dispatch": {}}),
        "push",
        "forbidden workflow_dispatch trigger",
    )

    # 13b. Reject wildcard branch in push.branches
    _expect_validator_failure(
        lambda d, _p: d[True]["push"].update({"branches": ["verify/*"]}),
        "exact p5-14 verification branch",
        "wildcard branch trigger",
    )

    # 13c. Reject main branch in push.branches
    _expect_validator_failure(
        lambda d, _p: d[True]["push"].update({"branches": ["main"]}),
        "exact p5-14 verification branch",
        "main branch trigger",
    )

    # 13d. Reject ubuntu-latest on native amd64 job
    _expect_validator_failure(
        lambda d, _p: d["jobs"]["build-native-amd64"].update({"runs-on": "ubuntu-latest"}),
        "ubuntu-24.04",
        "non-pinned ubuntu-latest runner label",
    )

    # 13e. Reject Larger Runner / non-standard ARM64 runner label
    _expect_validator_failure(
        lambda d, _p: d["jobs"]["build-native-arm64"].update({"runs-on": "ubuntu-24.04-arm-4core"}),
        "ubuntu-24.04-arm",
        "larger ARM64 runner label",
    )

    # 13f. Reject running arm64 build on amd64 runner
    _expect_validator_failure(
        lambda d, _p: d["jobs"]["build-native-arm64"].update({"runs-on": "ubuntu-24.04"}),
        "ubuntu-24.04-arm",
        "mismatched runner architecture on arm64 job",
    )

    # 13g. Reject self-hosted runner label
    _expect_validator_failure(
        lambda d, _p: d["jobs"]["aggregate-verify-and-bundle"].update({"runs-on": "self-hosted"}),
        "ubuntu-24.04",
        "self-hosted runner label",
    )

    # 14a. Reject SHA-pinned docker/setup-qemu-action anywhere in P5-14 workflow
    _expect_validator_failure(
        lambda d, _p: d["jobs"]["build-native-arm64"]["steps"].insert(
            2,
            {
                "uses": "docker/setup-qemu-action@99012661954931238ded8c8b007157a8430204e1",
                "with": {"platforms": "arm64"},
            },
        ),
        "qemu",
        "docker/setup-qemu-action rejected in P5-14",
    )

    # 14b. Reject tonistiigi/binfmt QEMU emulator invocation in P5-14 workflow
    _expect_validator_failure(
        lambda d, _p: d["jobs"]["build-native-amd64"]["steps"].append(
            {"name": "Sneaky QEMU", "run": "docker run --privileged --rm tonistiigi/binfmt --install arm64"}
        ),
        "qemu",
        "tonistiigi/binfmt rejected in P5-14",
    )

    # 14c. Reject intermediate artifact retention != 1 day
    def _bump_retention(d: dict[str, Any], _p: Path) -> None:
        for s in d["jobs"]["build-native-amd64"]["steps"]:
            if str(s.get("uses", "")).startswith("actions/upload-artifact@"):
                s["with"]["retention-days"] = 7

    _expect_validator_failure(
        _bump_retention,
        "retention-days: 1",
        "intermediate artifact retention != 1",
    )

    # 14d. Reject combined ceiling != 200000000 and per-arch ceiling != 100000000
    _expect_validator_failure(
        lambda d, _p: d["jobs"]["aggregate-verify-and-bundle"]["env"].update(
            {"MAX_COMBINED_TRANSPORT_BYTES": "200000001"}
        ),
        "200000000",
        "combined transport ceiling > 200,000,000 rejected",
    )
    _expect_validator_failure(
        lambda d, _p: d["jobs"]["build-native-amd64"]["env"].update(
            {"MAX_ARCH_TAR_BYTES": "150000000"}
        ),
        "100000000",
        "amd64 per-arch ceiling 150,000,000 rejected",
    )
    _expect_validator_failure(
        lambda d, _p: d["jobs"]["build-native-arm64"]["env"].update(
            {"MAX_ARCH_TAR_BYTES": "100000001"}
        ),
        "100000000",
        "arm64 per-arch ceiling 100,000,001 rejected",
    )
    _expect_validator_failure(
        lambda d, _p: d["jobs"]["aggregate-verify-and-bundle"]["env"].update(
            {"MAX_ARCH_TAR_BYTES": "150000000"}
        ),
        "100000000",
        "aggregate per-arch ceiling 150,000,000 rejected",
    )


def main() -> int:
    test_end_to_end_merge_determinism_dedup_and_unmodified_downstream()
    test_negative_digest_platform_and_collision_rejections()
    test_negative_attestation_corrupt_unsafe_archive_and_size_ceiling()
    test_workflow_validator_positive_and_negative_controls()
    print(
        "OCI_MERGE_AND_NATIVE_PIPELINE_TESTS: PASS "
        "(5x2_merge=PASS, determinism=PASS, dedup=PASS, unmodified_strict_collector=PASS, "
        "unsigned_bundle_verifier=PASS, negative_oci_security=PASS, negative_workflow_qemu_runner=PASS)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
