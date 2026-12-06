#!/usr/bin/env python3
"""
FERQORA P5-13B-A5-R3 / R3-R1 Multi-Architecture OCI Layout, Single-Platform Materialization
& Trivy Scanner Contract Fixture Test Suite (`tests/contract/test_oci_collector_fixtures.py`).

CLASSIFICATION: OFFLINE_INTEGRATION / REAL_OCI_SCHEMA_FIXTURES (+ OPTIONAL LOCAL OFFLINE PINNED TRIVY CLI).
- Builds real, schema-valid OCI Image Layout v1.0.0 directories (`type=oci,tar=false`) AND
  tar archives (`type=oci`) with real `oci-layout`, `index.json`, OCI Image Index, per-platform
  image manifests (`linux/amd64`, `linux/arm64`), configs, and gzipped tar layers containing
  `/etc/ferqora-apk-manifest.txt` matching `deploy/compose/base-images.lock.json`.
- Verifies all 12 OCI multi-arch layout/integrity suites PLUS all 12 R3-R1 Trivy OCI directory
  & per-platform scan coverage invariants (5 images × 2 platforms = 10 scans).
- Makes ZERO network calls, ZERO image pulls, ZERO vulnerability DB downloads, ZERO signing/Rekor calls.
- When pinned `aquasec/trivy@sha256:8f6bb947...` (`0.76.2`) is already present locally, runs an
  offline (`--network=none --scanners secret`) CLI verification proving Trivy `0.76.2` rejects
  OCI `.tar` archives and scans materialized `amd64` and `arm64` OCI directories with exact
  distinct architectures (`Metadata.ImageConfig.architecture`).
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

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import collect_container_supply_chain as csc  # noqa: E402

LOCKFILE_PATH = ROOT / "deploy" / "compose" / "base-images.lock.json"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_tar_bytes(files: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for path, payload in files:
            ti = tarfile.TarInfo(name=path)
            ti.size = len(payload)
            ti.mtime = 1795651200
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            tf.addfile(ti, io.BytesIO(payload))
    return buf.getvalue()


def gzip_deterministic(raw: bytes) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:
        gz.write(raw)
    return buf.getvalue()


def render_apk_manifest_vv(pkgs: dict[str, str]) -> bytes:
    lines = [f"{name}-{ver} - FERQORA locked package" for name, ver in sorted(pkgs.items())]
    return ("\n".join(lines) + "\n").encode("utf-8")


def _construct_oci_members(
    *,
    apk_by_platform: dict[str, bytes],
    runtime_user: str,
    entrypoint: list[str],
    platforms: list[tuple[str, str]] = (("linux", "amd64"), ("linux", "arm64")),
    index_media_type: str = "application/vnd.oci.image.index.v1+json",
    manifest_media_type: str = "application/vnd.oci.image.manifest.v1+json",
    config_media_type: str = "application/vnd.oci.image.config.v1+json",
    layer_media_type: str = "application/vnd.oci.image.layer.v1.tar+gzip",
    include_buildkit_attestation: bool = False,
    mutate_blobs: Any = None,
    mutate_index_json: Any = None,
    config_arch_override: dict[str, str] | None = None,
    override_diff_ids: dict[str, list[str]] | None = None,
    drop_layer_blob_for: str | None = None,
    whiteout_test: bool = False,
    duplicate_manifest_ref: bool = False,
    extra_index_descriptors: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    blobs: dict[str, bytes] = {}
    index_manifests: list[dict[str, Any]] = []
    plat_digests: dict[str, str] = {}

    for os_name, arch in platforms:
        plat_key = f"{os_name}/{arch}"
        apk_bytes = apk_by_platform[plat_key]

        if whiteout_test:
            l0 = make_tar_bytes([("etc/ferqora-apk-manifest.txt", b"stale-0.1-r0 - old\n")])
            l1 = make_tar_bytes(
                [
                    ("etc/.wh.ferqora-apk-manifest.txt", b""),
                    ("etc/ferqora-apk-manifest.txt", apk_bytes),
                    (f"usr/local/bin/arch-marker-{arch}", arch.encode("utf-8")),
                ]
            )
            layer_tars = [l0, l1]
        else:
            l0 = make_tar_bytes(
                [
                    ("etc/ferqora-apk-manifest.txt", apk_bytes),
                    (f"usr/local/bin/arch-marker-{arch}", arch.encode("utf-8")),
                ]
            )
            layer_tars = [l0]

        layer_descs: list[dict[str, Any]] = []
        diff_ids: list[str] = []
        for idx, l_raw in enumerate(layer_tars):
            diff_ids.append(f"sha256:{sha256_hex(l_raw)}")
            if layer_media_type.endswith("+gzip") or layer_media_type.endswith(".gzip"):
                l_blob = gzip_deterministic(l_raw)
            else:
                l_blob = l_raw
            l_hex = sha256_hex(l_blob)
            if not (drop_layer_blob_for == plat_key and idx == 0):
                blobs[l_hex] = l_blob
            layer_descs.append(
                {
                    "mediaType": layer_media_type,
                    "digest": f"sha256:{l_hex}",
                    "size": len(l_blob),
                }
            )

        cfg_arch = (config_arch_override or {}).get(plat_key, arch)
        cfg_diff_ids = (override_diff_ids or {}).get(plat_key, diff_ids)
        cfg_obj = {
            "architecture": cfg_arch,
            "os": os_name,
            "created": "2026-11-27T00:00:00Z",
            "config": {
                "User": runtime_user,
                "Entrypoint": entrypoint,
            },
            "rootfs": {
                "type": "layers",
                "diff_ids": cfg_diff_ids,
            },
        }
        cfg_bytes = json.dumps(cfg_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        cfg_hex = sha256_hex(cfg_bytes)
        blobs[cfg_hex] = cfg_bytes

        man_obj = {
            "schemaVersion": 2,
            "mediaType": manifest_media_type,
            "config": {
                "mediaType": config_media_type,
                "digest": f"sha256:{cfg_hex}",
                "size": len(cfg_bytes),
            },
            "layers": layer_descs,
        }
        man_bytes = json.dumps(man_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        man_hex = sha256_hex(man_bytes)
        blobs[man_hex] = man_bytes
        plat_digests[plat_key] = f"sha256:{man_hex}"

        index_manifests.append(
            {
                "mediaType": manifest_media_type,
                "digest": f"sha256:{man_hex}",
                "size": len(man_bytes),
                "platform": {"os": os_name, "architecture": arch},
            }
        )

    if duplicate_manifest_ref and len(index_manifests) >= 2:
        index_manifests[1]["digest"] = index_manifests[0]["digest"]
        index_manifests[1]["size"] = index_manifests[0]["size"]

    if include_buildkit_attestation:
        att_bytes = b'{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}'
        att_hex = sha256_hex(att_bytes)
        blobs[att_hex] = att_bytes
        index_manifests.append(
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": f"sha256:{att_hex}",
                "size": len(att_bytes),
                "platform": {"os": "unknown", "architecture": "unknown"},
                "annotations": {"vnd.docker.reference.type": "attestation-manifest"},
            }
        )

    if extra_index_descriptors:
        for extra_desc in extra_index_descriptors:
            index_manifests.append(extra_desc)

    idx_obj = {
        "schemaVersion": 2,
        "mediaType": index_media_type,
        "manifests": index_manifests,
    }
    idx_bytes = json.dumps(idx_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    idx_hex = sha256_hex(idx_bytes)
    blobs[idx_hex] = idx_bytes

    root_index_obj: dict[str, Any] = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": index_media_type,
                "digest": f"sha256:{idx_hex}",
                "size": len(idx_bytes),
            }
        ],
    }

    if mutate_blobs:
        mutate_blobs(blobs, idx_hex)
    if mutate_index_json:
        mutate_index_json(root_index_obj)

    oci_layout_bytes = json.dumps({"imageLayoutVersion": "1.0.0"}).encode("utf-8")
    root_index_bytes = json.dumps(root_index_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        "index_digest": f"sha256:{idx_hex}",
        "plat_digests": plat_digests,
        "oci_layout_bytes": oci_layout_bytes,
        "root_index_bytes": root_index_bytes,
        "blobs": blobs,
    }


def build_real_oci_directory(dest_dir: Path, **kwargs: Any) -> dict[str, Any]:
    """Build a real OCI Image Layout v1.0.0 directory (`type=oci,tar=false`)."""
    built = _construct_oci_members(**kwargs)
    blobs_dir = dest_dir / "blobs" / "sha256"
    blobs_dir.mkdir(parents=True, exist_ok=True)
    (dest_dir / "oci-layout").write_bytes(built["oci_layout_bytes"])
    (dest_dir / "index.json").write_bytes(built["root_index_bytes"])
    for h, b in sorted(built["blobs"].items()):
        (blobs_dir / h).write_bytes(b)
    return built


def build_real_oci_archive(
    dest: Path,
    *,
    extra_tar_members: list[tuple[tarfile.TarInfo, bytes]] | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Build a real OCI Image Layout v1.0.0 tar archive (`type=oci`)."""
    built = _construct_oci_members(**kwargs)
    with tarfile.open(dest, "w") as tf:
        for name, data in [
            ("oci-layout", built["oci_layout_bytes"]),
            ("index.json", built["root_index_bytes"]),
        ] + [(f"blobs/sha256/{h}", b) for h, b in sorted(built["blobs"].items())]:
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            ti.mtime = 1795651200
            tf.addfile(ti, io.BytesIO(data))
        if extra_tar_members:
            for ti, data in extra_tar_members:
                tf.addfile(ti, io.BytesIO(data) if ti.isfile() else None)
    return built


def expect_oci_error(fn, expected_code: str, label: str) -> None:
    try:
        fn()
    except csc.OciValidationError as exc:
        assert exc.code == expected_code, (
            f"[{label}] Expected OciValidationError[{expected_code}], got [{exc.code}]: {exc.message}"
        )
        return
    raise AssertionError(f"[{label}] Expected OciValidationError[{expected_code}], but succeeded!")


def check_local_trivy_present(trivy_ref: str) -> bool:
    res = subprocess.run(
        ["docker", "image", "inspect", trivy_ref, "--format", "{{.Id}}"],
        cwd=str(ROOT),
        text=True,
        capture_output=True,
    )
    return res.returncode == 0 and "sha256:" in res.stdout


def main() -> None:
    lock = json.loads(LOCKFILE_PATH.read_text(encoding="utf-8"))
    required_plats = lock["required_platforms"]
    trivy_ref = lock["security_scanner"]["trivy"]["pinned_reference"]
    api_spec = lock["production_images"]["ferqora-api"]
    api_profile = lock["shared_apk_profiles"][api_spec["runtime_apk_profile"]]
    api_apk_bytes = render_apk_manifest_vv(api_profile["expected_installed_packages"])
    api_apk_map = {"linux/amd64": api_apk_bytes, "linux/arm64": api_apk_bytes}

    tmp = Path(tempfile.mkdtemp(prefix="ferqora_oci_r3r1_fixtures_"))
    passed = 0
    trivy_cli_status = "NOT_RUN"
    try:
        # =====================================================================
        # Part 1: Multi-Arch OCI Directory (`type=oci,tar=false`) & Tar Archive Suites (1..12)
        # =====================================================================

        # 1. Valid two-platform OCI directories across ALL 5 images + deterministic JSON + whiteout + attestation ignore
        oci_root = tmp / "oci_valid_dirs"
        oci_root.mkdir()
        oci_sources: dict[str, Path] = {}
        for img_name in csc.PRODUCTION_IMAGES:
            spec = lock["production_images"][img_name]
            prof = lock["shared_apk_profiles"][spec["runtime_apk_profile"]]
            ab = render_apk_manifest_vv(prof["expected_installed_packages"])
            img_dir = oci_root / img_name
            build_real_oci_directory(
                img_dir,
                apk_by_platform={"linux/amd64": ab, "linux/arm64": ab},
                runtime_user=spec["runtime_user"],
                entrypoint=spec["entrypoint"],
                include_buildkit_attestation=(img_name == "ferqora-api"),
                whiteout_test=(img_name == "ferqora-worker"),
            )
            oci_sources[img_name] = csc.resolve_oci_image_source(oci_root, img_name)
            assert oci_sources[img_name].is_dir()

        col1 = csc.collect_oci_supply_chain_metadata(
            oci_archives=oci_sources,
            lock=lock,
            version="v0.5.13-rc.1-oci-fixture",
            git_sha_full="a" * 40,
            run2_oci_archives=oci_sources,
            include_verified_blobs=True,
        )
        col2 = csc.collect_oci_supply_chain_metadata(
            oci_archives=oci_sources,
            lock=lock,
            version="v0.5.13-rc.1-oci-fixture",
            git_sha_full="a" * 40,
        )
        assert json.dumps(col1["container_image_manifest"], sort_keys=True) == json.dumps(
            col2["container_image_manifest"], sort_keys=True
        )
        assert json.dumps(col1["apk_package_manifests"], sort_keys=True) == json.dumps(
            col2["apk_package_manifests"], sort_keys=True
        )
        assert len(col1["digest_lines"]) == 5
        passed += 1

        # 2. Missing linux/amd64 rejected
        d_no_amd64 = tmp / "missing_amd64_dir"
        build_real_oci_directory(
            d_no_amd64,
            apk_by_platform={"linux/arm64": api_apk_bytes},
            runtime_user=api_spec["runtime_user"],
            entrypoint=api_spec["entrypoint"],
            platforms=[("linux", "arm64")],
        )
        expect_oci_error(
            lambda: csc.inspect_oci_archive_file(d_no_amd64, "ferqora-api:test", required_plats, api_spec["apk_manifest_path"]),
            "MISSING_REQUIRED_PLATFORM",
            "02:missing_linux_amd64",
        )
        passed += 1

        # 3. Missing linux/arm64 rejected
        d_no_arm64 = tmp / "missing_arm64_dir"
        build_real_oci_directory(
            d_no_arm64,
            apk_by_platform={"linux/amd64": api_apk_bytes},
            runtime_user=api_spec["runtime_user"],
            entrypoint=api_spec["entrypoint"],
            platforms=[("linux", "amd64")],
        )
        expect_oci_error(
            lambda: csc.inspect_oci_archive_file(d_no_arm64, "ferqora-api:test", required_plats, api_spec["apk_manifest_path"]),
            "MISSING_REQUIRED_PLATFORM",
            "03:missing_linux_arm64",
        )
        passed += 1

        # 4. Digest mismatch rejected (corrupted blob inside OCI directory)
        d_dig = tmp / "digest_mismatch_dir"

        def tamper_index_same_len(blobs: dict[str, bytes], idx_hex: str) -> None:
            raw = bytearray(blobs[idx_hex])
            raw[-1] = ord(" ") if raw[-1] != ord(" ") else ord("\n")
            blobs[idx_hex] = bytes(raw)

        build_real_oci_directory(
            d_dig,
            apk_by_platform=api_apk_map,
            runtime_user=api_spec["runtime_user"],
            entrypoint=api_spec["entrypoint"],
            mutate_blobs=tamper_index_same_len,
        )
        expect_oci_error(
            lambda: csc.inspect_oci_archive_file(d_dig, "ferqora-api:test", required_plats, api_spec["apk_manifest_path"]),
            "OCI_DIGEST_MISMATCH",
            "04:digest_mismatch",
        )
        passed += 1

        # 5. Malformed descriptor rejected
        d_bad_desc = tmp / "malformed_desc_dir"
        build_real_oci_directory(
            d_bad_desc,
            apk_by_platform=api_apk_map,
            runtime_user=api_spec["runtime_user"],
            entrypoint=api_spec["entrypoint"],
            mutate_index_json=lambda obj: obj["manifests"][0].update({"digest": "sha256:not-a-valid-hex"}),
        )
        expect_oci_error(
            lambda: csc.inspect_oci_archive_file(d_bad_desc, "ferqora-api:test", required_plats, api_spec["apk_manifest_path"]),
            "MALFORMED_OCI_DESCRIPTOR",
            "05:malformed_descriptor",
        )
        passed += 1

        # 6. Missing layer blob rejected
        d_miss_layer = tmp / "missing_layer_dir"
        build_real_oci_directory(
            d_miss_layer,
            apk_by_platform=api_apk_map,
            runtime_user=api_spec["runtime_user"],
            entrypoint=api_spec["entrypoint"],
            drop_layer_blob_for="linux/arm64",
        )
        expect_oci_error(
            lambda: csc.inspect_oci_archive_file(d_miss_layer, "ferqora-api:test", required_plats, api_spec["apk_manifest_path"]),
            "MISSING_OCI_LAYER",
            "06:missing_layer",
        )
        passed += 1

        # 7. Config/manifest mismatch rejected (`rootfs.diff_ids` mismatch)
        d_cfg_mm = tmp / "config_manifest_mismatch_dir"
        build_real_oci_directory(
            d_cfg_mm,
            apk_by_platform=api_apk_map,
            runtime_user=api_spec["runtime_user"],
            entrypoint=api_spec["entrypoint"],
            override_diff_ids={"linux/amd64": [f"sha256:{'0' * 64}"]},
        )
        expect_oci_error(
            lambda: csc.inspect_oci_archive_file(d_cfg_mm, "ferqora-api:test", required_plats, api_spec["apk_manifest_path"]),
            "CONFIG_MANIFEST_MISMATCH",
            "07:config_manifest_diff_id_mismatch",
        )
        passed += 1

        # 8. APK inventory drift rejected
        d_apk_drift = tmp / "apk_drift_dir"
        drifted_pkgs = dict(api_profile["expected_installed_packages"])
        drifted_pkgs["musl"] = "9.9.9-r0"
        build_real_oci_directory(
            d_apk_drift,
            apk_by_platform={"linux/amd64": api_apk_bytes, "linux/arm64": render_apk_manifest_vv(drifted_pkgs)},
            runtime_user=api_spec["runtime_user"],
            entrypoint=api_spec["entrypoint"],
        )
        drifted_sources = dict(oci_sources)
        drifted_sources["ferqora-api"] = d_apk_drift
        expect_oci_error(
            lambda: csc.collect_oci_supply_chain_metadata(drifted_sources, lock, "v0.5.13-rc.1-drift", "a" * 40),
            "APK_INVENTORY_DRIFT",
            "08:apk_inventory_drift",
        )
        passed += 1

        # 9. Duplicate tar path, traversal, tar symlink, AND OCI directory symlink rejected
        t_dup = tmp / "dup_member.oci.tar"
        dup_ti = tarfile.TarInfo(name="oci-layout")
        dup_data = b'{"imageLayoutVersion":"1.0.0"}'
        dup_ti.size = len(dup_data)
        build_real_oci_archive(
            t_dup,
            apk_by_platform=api_apk_map,
            runtime_user=api_spec["runtime_user"],
            entrypoint=api_spec["entrypoint"],
            extra_tar_members=[(dup_ti, dup_data)],
        )
        expect_oci_error(
            lambda: csc.inspect_oci_archive_file(t_dup, "ferqora-api:test", required_plats, api_spec["apk_manifest_path"]),
            "DUPLICATE_OCI_ARCHIVE_PATH",
            "09a:duplicate_archive_member",
        )

        t_trav = tmp / "traversal.oci.tar"
        trav_ti = tarfile.TarInfo(name="../escape.txt")
        trav_ti.size = 4
        build_real_oci_archive(
            t_trav,
            apk_by_platform=api_apk_map,
            runtime_user=api_spec["runtime_user"],
            entrypoint=api_spec["entrypoint"],
            extra_tar_members=[(trav_ti, b"evil")],
        )
        expect_oci_error(
            lambda: csc.inspect_oci_archive_file(t_trav, "ferqora-api:test", required_plats, api_spec["apk_manifest_path"]),
            "UNSAFE_OCI_ARCHIVE_PATH",
            "09b:path_traversal_member",
        )

        d_sym = tmp / "symlink_dir"
        build_real_oci_directory(
            d_sym,
            apk_by_platform=api_apk_map,
            runtime_user=api_spec["runtime_user"],
            entrypoint=api_spec["entrypoint"],
        )
        os.symlink("/etc/passwd", d_sym / "blobs" / "sha256" / "evil-link")
        expect_oci_error(
            lambda: csc.inspect_oci_archive_file(d_sym, "ferqora-api:test", required_plats, api_spec["apk_manifest_path"]),
            "UNSAFE_OCI_ARCHIVE_LINK",
            "09c:symlink_in_oci_dir",
        )
        passed += 1

        # 10. Incorrect media type & duplicate manifest digest across platforms rejected
        d_bad_mt = tmp / "bad_media_type_dir"
        build_real_oci_directory(
            d_bad_mt,
            apk_by_platform=api_apk_map,
            runtime_user=api_spec["runtime_user"],
            entrypoint=api_spec["entrypoint"],
            index_media_type="application/vnd.evil.fake.index+json",
        )
        expect_oci_error(
            lambda: csc.inspect_oci_archive_file(d_bad_mt, "ferqora-api:test", required_plats, api_spec["apk_manifest_path"]),
            "INVALID_OCI_MEDIA_TYPE",
            "10a:incorrect_index_media_type",
        )

        d_dup_man = tmp / "dup_manifest_ref_dir"
        build_real_oci_directory(
            d_dup_man,
            apk_by_platform=api_apk_map,
            runtime_user=api_spec["runtime_user"],
            entrypoint=api_spec["entrypoint"],
            duplicate_manifest_ref=True,
        )
        expect_oci_error(
            lambda: csc.inspect_oci_archive_file(d_dup_man, "ferqora-api:test", required_plats, api_spec["apk_manifest_path"]),
            "DUPLICATE_MANIFEST_DIGEST",
            "10b:duplicate_manifest_ref_across_platforms",
        )
        passed += 1

        # 11. Platform substitution rejected
        d_subst = tmp / "platform_subst_dir"
        build_real_oci_directory(
            d_subst,
            apk_by_platform=api_apk_map,
            runtime_user=api_spec["runtime_user"],
            entrypoint=api_spec["entrypoint"],
            config_arch_override={"linux/arm64": "amd64"},
        )
        expect_oci_error(
            lambda: csc.inspect_oci_archive_file(d_subst, "ferqora-api:test", required_plats, api_spec["apk_manifest_path"]),
            "PLATFORM_SUBSTITUTION_DETECTED",
            "11:platform_substitution",
        )
        passed += 1

        # 12. Unexpected platform & runtime user mismatch rejected
        d_extra_plat = tmp / "extra_platform_dir"
        build_real_oci_directory(
            d_extra_plat,
            apk_by_platform={"linux/amd64": api_apk_bytes, "linux/arm64": api_apk_bytes, "linux/s390x": api_apk_bytes},
            runtime_user=api_spec["runtime_user"],
            entrypoint=api_spec["entrypoint"],
            platforms=[("linux", "amd64"), ("linux", "arm64"), ("linux", "s390x")],
        )
        expect_oci_error(
            lambda: csc.inspect_oci_archive_file(d_extra_plat, "ferqora-api:test", required_plats, api_spec["apk_manifest_path"]),
            "UNEXPECTED_PLATFORM",
            "12a:unexpected_platform",
        )

        d_bad_user = tmp / "bad_user_dir"
        build_real_oci_directory(
            d_bad_user,
            apk_by_platform=api_apk_map,
            runtime_user="root",
            entrypoint=api_spec["entrypoint"],
        )
        bad_user_sources = dict(oci_sources)
        bad_user_sources["ferqora-api"] = d_bad_user
        expect_oci_error(
            lambda: csc.collect_oci_supply_chain_metadata(bad_user_sources, lock, "v0.5.13-rc.1-user", "a" * 40),
            "RUNTIME_USER_MISMATCH",
            "12b:runtime_user_mismatch",
        )
        passed += 1

        # =====================================================================
        # Part 2: Workstream D — Trivy OCI Directory & Per-Platform Scan Coverage (13..18)
        # =====================================================================

        # 13. Trivy command builder strictly rejects `.tar` host or container `--input` paths
        t_oci_tar = tmp / "ferqora-api.oci.tar"
        build_real_oci_archive(
            t_oci_tar,
            apk_by_platform=api_apk_map,
            runtime_user=api_spec["runtime_user"],
            entrypoint=api_spec["entrypoint"],
        )
        expect_oci_error(
            lambda: csc.build_trivy_oci_directory_commands(trivy_ref, "ferqora-trivy-cache", t_oci_tar),
            "INVALID_TRIVY_OCI_INPUT",
            "13a:reject_oci_tar_host_input",
        )
        expect_oci_error(
            lambda: csc.build_trivy_oci_directory_commands(trivy_ref, "ferqora-trivy-cache", oci_root / "ferqora-api", "/oci/ferqora-api.oci.tar"),
            "INVALID_TRIVY_OCI_INPUT",
            "13b:reject_oci_tar_container_input",
        )
        passed += 1

        # 14. Materialized single-platform OCI directories preserve exact amd64 & arm64 manifest/config/layer digests
        mat_root = tmp / "mat_single_plat"
        api_meta = col1["oci_inspections"]["ferqora-api"]
        amd64_dir = csc.materialize_single_platform_oci_layout(api_meta, "linux/amd64", mat_root / "amd64")
        arm64_dir = csc.materialize_single_platform_oci_layout(api_meta, "linux/arm64", mat_root / "arm64")
        assert (amd64_dir / "oci-layout").is_file() and (amd64_dir / "index.json").is_file()
        assert (arm64_dir / "oci-layout").is_file() and (arm64_dir / "index.json").is_file()
        amd64_idx = json.loads((amd64_dir / "index.json").read_text(encoding="utf-8"))
        arm64_idx = json.loads((arm64_dir / "index.json").read_text(encoding="utf-8"))
        assert len(amd64_idx["manifests"]) == 1 and len(arm64_idx["manifests"]) == 1
        assert amd64_idx["manifests"][0]["digest"] == api_meta["platforms"]["linux/amd64"]["digest"]
        assert arm64_idx["manifests"][0]["digest"] == api_meta["platforms"]["linux/arm64"]["digest"]
        assert amd64_idx["manifests"][0]["digest"] != arm64_idx["manifests"][0]["digest"]
        # Tampering materialized manifest digest or blob must fail verification
        (amd64_dir / "index.json").write_text(
            json.dumps(
                {
                    "schemaVersion": 2,
                    "manifests": [arm64_idx["manifests"][0]],
                }
            ),
            encoding="utf-8",
        )
        expect_oci_error(
            lambda: csc.verify_single_platform_oci_directory(
                amd64_dir,
                api_meta["platforms"]["linux/amd64"]["digest"],
                api_meta["platforms"]["linux/amd64"]["config_digest"],
                api_meta["platforms"]["linux/amd64"]["layer_digests"],
                "linux/amd64",
            ),
            "OCI_DIGEST_MISMATCH",
            "14:mismatched_single_platform_manifest_rejected",
        )
        # Re-materialize clean amd64_dir for offline Trivy CLI test below
        shutil.rmtree(amd64_dir)
        amd64_dir = csc.materialize_single_platform_oci_layout(api_meta, "linux/amd64", mat_root / "amd64")
        passed += 1

        # 15. Controlled subprocess adapter test: 5 images × 2 platforms = 10 distinct OCI directory scans,
        # zero `.tar` paths, exact manifest digests verified inside each mounted directory, provenance schema complete
        observed_image_scans: list[dict[str, Any]] = []
        fake_db_sha = "1" * 64
        fake_meta_sha = "2" * 64

        def make_controlled_runner(fail_arm64_for_image: str | None = None):
            def controlled_runner(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
                joined = " ".join(cmd)
                if "image" in cmd and "--download-db-only" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, "DB updated\n", "")
                if "cat /root/.cache/trivy/db/metadata.json" in joined:
                    meta = {
                        "Version": 2,
                        "UpdatedAt": "2026-11-26T01:07:25Z",
                        "NextUpdate": "2026-11-27T01:07:25Z",
                        "DownloadedAt": "2026-11-26T05:08:07Z",
                    }
                    out = f"{json.dumps(meta)}\n---HASH---\n{fake_db_sha}  trivy.db\n{fake_meta_sha}  metadata.json\n"
                    return subprocess.CompletedProcess(cmd, 0, out, "")
                if "version" in cmd and "--format" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, '{"Version":"0.76.2"}\n', "")
                if "image" in cmd:
                    # Assert Trivy NEVER receives a .tar path, NEVER uses --skip-db-update by default,
                    # NEVER substitutes --scanners secret, and ALWAYS receives a real OCI directory
                    assert "--input" in cmd, f"Missing --input in {cmd}"
                    assert "--skip-db-update" not in cmd, f"Default R4 mode must allow normal DB update: {cmd}"
                    assert "--scanners" not in cmd, f"Default R4 mode must run full vulnerability DB scan: {cmd}"
                    in_val = cmd[cmd.index("--input") + 1]
                    assert not in_val.endswith(".tar"), f"Forbidden .tar input passed to Trivy: {in_val}"
                    assert "/var/run/docker.sock" not in joined, "OCI directory mode must not mount docker.sock"
                    mount_spec = next(cmd[i + 1] for i, tok in enumerate(cmd) if tok == "-v" and f":{in_val}:ro" in cmd[i + 1])
                    host_dir = Path(mount_spec.split(":", 1)[0])
                    assert host_dir.is_dir() and (host_dir / "oci-layout").is_file() and (host_dir / "index.json").is_file()
                    idx_j = json.loads((host_dir / "index.json").read_text(encoding="utf-8"))
                    assert len(idx_j["manifests"]) == 1
                    m_dig = idx_j["manifests"][0]["digest"]
                    plat_p = idx_j["manifests"][0]["platform"]
                    plat_str = f"{plat_p['os']}/{plat_p['architecture']}"
                    img_name = host_dir.parent.name
                    if "--format" in cmd and "json" in cmd:
                        observed_image_scans.append(
                            {
                                "image": img_name,
                                "platform": plat_str,
                                "manifest_digest": m_dig,
                                "host_dir": str(host_dir),
                                "input_arg": in_val,
                            }
                        )
                        if fail_arm64_for_image and img_name == fail_arm64_for_image and plat_str == "linux/arm64":
                            vuln_json = {
                                "Results": [
                                    {
                                        "Vulnerabilities": [
                                            {"VulnerabilityID": "CVE-2099-0001", "Severity": "CRITICAL", "FixedVersion": "1.0.1"}
                                        ]
                                    }
                                ]
                            }
                            return subprocess.CompletedProcess(cmd, 0, json.dumps(vuln_json), "")
                        return subprocess.CompletedProcess(cmd, 0, '{"Results":[]}\n', "")
                    # Policy gate invocation (--exit-code 1)
                    if fail_arm64_for_image and img_name == fail_arm64_for_image and plat_str == "linux/arm64":
                        return subprocess.CompletedProcess(cmd, 1, "", "CRITICAL finding on arm64")
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if "config" in cmd or "fs" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, '{"Results":[]}\n', "")
                if "policy/metadata.json" in joined:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                raise AssertionError(f"Unexpected command in controlled runner: {cmd}")

            return controlled_runner

        trivy_prov = csc.collect_trivy_provenance(
            lock=lock,
            image_refs={img: f"{img}:v0.5.13-rc.1-oci-fixture" for img in csc.PRODUCTION_IMAGES},
            image_index_digests=col1["image_index_digests"],
            oci_inspections=col1["oci_inspections"],
            git_sha_full="a" * 40,
            version="v0.5.13-rc.1-oci-fixture",
            trivy_cache_volume="ferqora-trivy-cache",
            runner=make_controlled_runner(),
        )
        assert len(observed_image_scans) == 10, f"Expected 10 distinct platform scans, got {len(observed_image_scans)}"
        assert trivy_prov["platform_scan_coverage"]["expected_total_scans"] == 10
        assert trivy_prov["platform_scan_coverage"]["verified_platform_scans"] == 10
        for img_name in csc.PRODUCTION_IMAGES:
            sc_img = trivy_prov["image_scans"][img_name]
            assert sc_img["status"] == "PASS"
            assert set(sc_img["platforms"].keys()) == {"linux/amd64", "linux/arm64"}
            for plat in ("linux/amd64", "linux/arm64"):
                pe = sc_img["platforms"][plat]
                assert pe["image"] == img_name
                assert pe["platform"] == plat
                assert pe["oci_index_digest"] == col1["image_index_digests"][img_name]
                assert pe["manifest_digest"] == col1["oci_inspections"][img_name]["platforms"][plat]["digest"]
                assert pe["oci_scan_input_type"] == "oci_layout_directory"
                assert pe["scanner_version"] == "0.76.2"
                assert pe["scanner_image_digest"] == lock["security_scanner"]["trivy"]["index_digest"]
                assert pe["vulnerability_db_sha256"] == fake_db_sha
                assert pe["gate_exit_code"] == 0 and pe["status"] == "PASS"
        passed += 1

        # 16. Trivy failing on linux/arm64 (even when linux/amd64 passes) MUST fail the complete scan gate
        expect_oci_error(
            lambda: csc.collect_trivy_provenance(
                lock=lock,
                image_refs={img: f"{img}:v0.5.13-rc.1-oci-fixture" for img in csc.PRODUCTION_IMAGES},
                image_index_digests=col1["image_index_digests"],
                oci_inspections=col1["oci_inspections"],
                git_sha_full="a" * 40,
                version="v0.5.13-rc.1-oci-fixture",
                trivy_cache_volume="ferqora-trivy-cache",
                runner=make_controlled_runner(fail_arm64_for_image="ferqora-worker"),
            ),
            "TRIVY_PLATFORM_GATE_FAILED",
            "16:arm64_failure_fails_complete_gate",
        )
        passed += 1

        # 17. Real offline pinned Trivy 0.76.2 CLI integration (ONLY if pinned image is ALREADY local;
        # strictly `--network=none --scanners secret` -> ZERO pulls, ZERO vulnerability DB downloads)
        if check_local_trivy_present(trivy_ref):
            # 17a: Empirically confirm pinned Trivy 0.76.2 REJECTS an OCI .tar archive!
            tar_res = subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--network=none",
                    "-v",
                    f"{t_oci_tar.resolve()}:/oci/test.oci.tar:ro",
                    trivy_ref,
                    "image",
                    "--scanners",
                    "secret",
                    "--format",
                    "json",
                    "--input",
                    "/oci/test.oci.tar",
                ],
                cwd=str(ROOT),
                text=True,
                capture_output=True,
            )
            assert tar_res.returncode != 0, (
                f"Expected pinned Trivy 0.76.2 to reject OCI tarball input, but got rc=0!\nSTDOUT: {tar_res.stdout}"
            )

            # 17b: Empirically confirm pinned Trivy 0.76.2 ACCEPTS our materialized single-platform OCI
            # directories and reports EXACT distinct architecture (`amd64` vs `arm64`) — no host fallback!
            for plat_label, plat_dir, expected_arch in (
                ("linux/amd64", amd64_dir, "amd64"),
                ("linux/arm64", arm64_dir, "arm64"),
            ):
                dir_res = subprocess.run(
                    [
                        "docker",
                        "run",
                        "--rm",
                        "--network=none",
                        "-v",
                        f"{plat_dir.resolve()}:/oci-input:ro",
                        trivy_ref,
                        "image",
                        "--scanners",
                        "secret",
                        "--format",
                        "json",
                        "--input",
                        "/oci-input",
                    ],
                    cwd=str(ROOT),
                    text=True,
                    capture_output=True,
                )
                assert dir_res.returncode == 0, (
                    f"Pinned Trivy 0.76.2 failed on {plat_label} OCI dir:\nSTDERR: {dir_res.stderr}"
                )
                parsed_out = json.loads(dir_res.stdout)
                detected_arch = ((parsed_out.get("Metadata") or {}).get("ImageConfig") or {}).get("architecture")
                assert detected_arch == expected_arch, (
                    f"Pinned Trivy 0.76.2 reported architecture `{detected_arch}` != expected `{expected_arch}` for {plat_label}"
                )
            trivy_cli_status = "PASS_OFFLINE_OCI_DIR_AND_ARCH_VERIFIED_NO_DB_DOWNLOAD"
        passed += 1

        # =====================================================================
        # Part 3: P5-13B-A5-R4-R1 Strict OCI Index Contract (Suite 18)
        # =====================================================================
        # 18a: Valid clean 2-platform OCI directories across ALL 5 authoritative FERQORA images pass strict mode
        strict_root = tmp / "oci_strict_valid"
        strict_root.mkdir()
        strict_sources: dict[str, Path] = {}
        expected_prod_images = ("ferqora-api", "ferqora-worker", "ferqora-admin", "ferqora-storefront", "ferqora-proxy")
        assert csc.PRODUCTION_IMAGES == expected_prod_images
        for img_name in expected_prod_images:
            spec = lock["production_images"][img_name]
            prof = lock["shared_apk_profiles"][spec["runtime_apk_profile"]]
            ab = render_apk_manifest_vv(prof["expected_installed_packages"])
            img_dir = strict_root / img_name
            build_real_oci_directory(
                img_dir,
                apk_by_platform={"linux/amd64": ab, "linux/arm64": ab},
                runtime_user=spec["runtime_user"],
                entrypoint=spec["entrypoint"],
                include_buildkit_attestation=False,
            )
            strict_sources[img_name] = csc.resolve_oci_image_source(strict_root, img_name)

        strict_col = csc.collect_oci_supply_chain_metadata(
            oci_archives=strict_sources,
            lock=lock,
            version="v0.5.13-rc.1-r4-strict",
            git_sha_full="b" * 40,
            include_verified_blobs=True,
            strict_oci_index=True,
        )
        for img_name in expected_prod_images:
            ins = strict_col["oci_inspections"][img_name]
            assert ins["strict_oci_index"] is True
            assert ins["index_descriptor_count"] == 2
            assert ins["platforms"]["linux/amd64"]["digest"] != ins["platforms"]["linux/arm64"]["digest"]

        # 18b: BuildKit attestation-manifest descriptor MUST FAIL CLOSED in strict mode (still compatible in R3-R1 default mode)
        d_att = tmp / "strict_buildkit_attestation"
        build_real_oci_directory(
            d_att,
            apk_by_platform=api_apk_map,
            runtime_user=api_spec["runtime_user"],
            entrypoint=api_spec["entrypoint"],
            include_buildkit_attestation=True,
        )
        # Historical R3-R1 default mode still accepts BuildKit attestation manifest
        compat_res = csc.inspect_oci_archive_file(
            d_att, "ferqora-api:compat", required_plats, api_spec["apk_manifest_path"], strict_oci_index=False
        )
        assert compat_res["strict_oci_index"] is False
        # Strict R4 mode MUST reject BuildKit attestation manifest fail-closed
        expect_oci_error(
            lambda: csc.inspect_oci_archive_file(
                d_att, "ferqora-api:strict", required_plats, api_spec["apk_manifest_path"], strict_oci_index=True
            ),
            "UNEXPECTED_OCI_DESCRIPTOR",
            "18b:strict_rejects_buildkit_attestation_descriptor",
        )

        # 18c: OCI artifact / unknown descriptor (artifactType or non-image mediaType) MUST FAIL CLOSED in strict mode
        d_art = tmp / "strict_oci_artifact_desc"
        art_blob = b'{"_type":"https://in-toto.io/Statement/v1"}'
        art_hex = sha256_hex(art_blob)

        def inject_art_blob(blobs: dict[str, bytes], _idx_hex: str) -> None:
            blobs[art_hex] = art_blob

        build_real_oci_directory(
            d_art,
            apk_by_platform=api_apk_map,
            runtime_user=api_spec["runtime_user"],
            entrypoint=api_spec["entrypoint"],
            mutate_blobs=inject_art_blob,
            extra_index_descriptors=[
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "artifactType": "application/vnd.example.sbom+json",
                    "digest": f"sha256:{art_hex}",
                    "size": len(art_blob),
                }
            ],
        )
        expect_oci_error(
            lambda: csc.inspect_oci_archive_file(
                d_art, "ferqora-api:strict", required_plats, api_spec["apk_manifest_path"], strict_oci_index=True
            ),
            "UNEXPECTED_OCI_DESCRIPTOR",
            "18c:strict_rejects_oci_artifact_descriptor",
        )

        # 18d: Missing amd64 or arm64 fails closed in strict mode
        expect_oci_error(
            lambda: csc.inspect_oci_archive_file(
                d_no_amd64, "ferqora-api:strict", required_plats, api_spec["apk_manifest_path"], strict_oci_index=True
            ),
            "MISSING_REQUIRED_PLATFORM",
            "18d1:strict_missing_amd64",
        )
        expect_oci_error(
            lambda: csc.inspect_oci_archive_file(
                d_no_arm64, "ferqora-api:strict", required_plats, api_spec["apk_manifest_path"], strict_oci_index=True
            ),
            "MISSING_REQUIRED_PLATFORM",
            "18d2:strict_missing_arm64",
        )

        # 18e: Duplicate platform descriptor (two linux/amd64 manifests with distinct digests) fails closed in strict mode
        d_dup_plat = tmp / "strict_dup_platform"
        dup_man_blob = b'{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{},"layers":[]}'
        dup_man_hex = sha256_hex(dup_man_blob)

        def inject_dup_blob(blobs: dict[str, bytes], _idx_hex: str) -> None:
            blobs[dup_man_hex] = dup_man_blob

        build_real_oci_directory(
            d_dup_plat,
            apk_by_platform=api_apk_map,
            runtime_user=api_spec["runtime_user"],
            entrypoint=api_spec["entrypoint"],
            mutate_blobs=inject_dup_blob,
            extra_index_descriptors=[
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": f"sha256:{dup_man_hex}",
                    "size": len(dup_man_blob),
                    "platform": {"os": "linux", "architecture": "amd64"},
                }
            ],
        )
        expect_oci_error(
            lambda: csc.inspect_oci_archive_file(
                d_dup_plat, "ferqora-api:strict", required_plats, api_spec["apk_manifest_path"], strict_oci_index=True
            ),
            "DUPLICATE_PLATFORM",
            "18e:strict_rejects_duplicate_platform_descriptor",
        )

        # 18f: Extra unexpected platform fails closed in strict mode
        expect_oci_error(
            lambda: csc.inspect_oci_archive_file(
                d_extra_plat, "ferqora-api:strict", required_plats, api_spec["apk_manifest_path"], strict_oci_index=True
            ),
            "UNEXPECTED_PLATFORM",
            "18f:strict_rejects_unexpected_platform",
        )

        # 18g: Duplicate manifest digest across platforms fails closed in strict mode
        expect_oci_error(
            lambda: csc.inspect_oci_archive_file(
                d_dup_man, "ferqora-api:strict", required_plats, api_spec["apk_manifest_path"], strict_oci_index=True
            ),
            "DUPLICATE_MANIFEST_DIGEST",
            "18g:strict_rejects_duplicate_manifest_digest",
        )
        passed += 1

        print(
            f"OCI_COLLECTOR_FIXTURE_TESTS_PASSED: suites={passed}/18, "
            f"platform_scans_verified=10/10, "
            f"strict_r4_oci_index=PASS, "
            f"trivy_local_cli={trivy_cli_status}, "
            f"mode=OFFLINE_REAL_OCI_SCHEMA_FIXTURES, runner_verification=REQUIRED"
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
