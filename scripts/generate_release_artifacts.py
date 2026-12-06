#!/usr/bin/env python3
"""
FERQORA Verifiable Release Candidate Artifact, Multi-Image CycloneDX 1.5 SBOM,
Release Manifest, SLSA v1.0 Provenance Predicate, Unsigned Build Provenance &
SHA-256 Checksum Generator (P5-13A hardened).

Outputs verifiable artifacts under `--out-dir` (default `dist-release/`) and updates
`reports/phase-5/sbom-license-summary.json`. Does NOT publish externally or sign locally.

Acyclic cryptographic binding order (DAG):
  Core 6-file mode (default when no full container supply-chain flags are given):
    Level 0: ferqora-<version>-community.tar.gz + license-inventory.json
    Level 1: sbom-cyclonedx-1.5.json (bound to archive SHA-256 + git commit + schema + pinned base images)
    Level 2: release-manifest.json (hashes archive, SBOM, license inventory + metadata)
    Level 3: slsa-provenance.v1.json (in-toto v1 / SLSA v1.0 over Level 0..2 artifacts)
    Level 4: SHA256SUMS.txt (canonical SHA-256 checksums for all 5 files above)

  Full Container Supply-Chain mode (`--container-manifest` or `--synthetic-container-supply-chain`):
    Level 0: ferqora-<version>-community.tar.gz + container-image-digests.txt +
             container-image-manifest.json + apk-package-manifests.json + trivy-provenance.json
    Level 1: 5 per-image SBOMs (sbom-ferqora-{api,worker,admin,storefront,proxy}-cyclonedx-1.5.json) +
             master sbom-cyclonedx-1.5.json + license-inventory.json
    Level 2: release-manifest.json (hashes all Level 0 + Level 1 artifacts + binds image/SBOM/Trivy)
    Level 3: slsa-provenance.v1.json + unsigned-build-provenance.json
    Level 4: SHA256SUMS.txt (canonical SHA-256 checksums for all 15 files across Levels 0..3)
"""
from __future__ import annotations

import argparse
import datetime
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT_DIR = ROOT / "dist-release"
REPORT_SUMMARY = ROOT / "reports" / "phase-5" / "sbom-license-summary.json"
LOCKFILE_PATH = ROOT / "deploy" / "compose" / "base-images.lock.json"
VERSION_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$")
MIGRATION_NUM_RE = re.compile(r"^(\d+)_.*\.up\.sql$")

BASE_IMAGE_ORDER = [
    "rust:1-alpine",
    "alpine:3.20",
    "node:22-alpine",
    "nginx:alpine",
    "postgres:16-alpine",
]

PRODUCTION_IMAGE_ORDER = [
    "ferqora-api",
    "ferqora-worker",
    "ferqora-admin",
    "ferqora-storefront",
    "ferqora-proxy",
]

ARCHIVE_INCLUDE_PATHS = [
    "LICENSE",
    "NOTICE",
    "SECURITY.md",
    ".env.example",
    "specs/openapi-v1.yaml",
    "db/migrations",
    "deploy/compose",
    "deploy/pilot",
    "scripts/install-self-hosted.sh",
    "scripts/verify-release-artifacts.sh",
    "scripts/verify_release_bundle.py",
    "themes/starter",
    "templates/theme-starter",
    "templates/extension-starter",
]

ARCHIVE_EXCLUDED_NAMES = {".env", ".DS_Store", "node_modules", "dist", "target", "__pycache__"}
ARCHIVE_EXCLUDED_EXTS = {".dump", ".sha256", ".pem", ".key", ".tgz", ".pyc"}

LOCKFILE_MATERIALS = [
    "Cargo.lock",
    "apps/admin/package-lock.json",
    "apps/storefront/package-lock.json",
    "deploy/compose/base-images.lock.json",
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_pinned_base_images_from_lock(root: Path = ROOT) -> tuple[dict[str, Any], list[tuple[str, str]]]:
    """Load canonical base-image digests from deploy/compose/base-images.lock.json and verify parity."""
    lock_path = root / "deploy" / "compose" / "base-images.lock.json"
    if not lock_path.is_file():
        raise RuntimeError(f"Missing canonical base-images lockfile: {lock_path}")
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    sys.path.insert(0, str(root / "tests" / "contract"))
    import validate_container_reproducibility as vcr

    vcr.validate_lockfile_structure(lock)
    vcr.validate_dockerfiles(root, lock)
    vcr.validate_compose_files(root, lock)
    pinned = [(name, lock["base_images"][name]["index_digest"]) for name in BASE_IMAGE_ORDER]
    return lock, pinned


def detect_latest_schema_version() -> int:
    mig_dir = ROOT / "db" / "migrations"
    versions = []
    if mig_dir.is_dir():
        for p in mig_dir.iterdir():
            m = MIGRATION_NUM_RE.match(p.name)
            if m:
                versions.append(int(m.group(1)))
    if not versions:
        raise RuntimeError("No SQL migrations found under db/migrations/")
    return max(versions)


def collect_rust_components():
    env = os.environ.copy()
    env["PATH"] = f"{Path.home() / '.cargo/bin'}:{env.get('PATH', '')}"
    raw = subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--locked"],
        cwd=ROOT,
        env=env,
        text=True,
    )
    meta = json.loads(raw)
    comps = []
    deps = []
    pkg_id_to_purl = {}
    for pkg in meta["packages"]:
        purl = f"pkg:cargo/{pkg['name']}@{pkg['version']}"
        pkg_id_to_purl[pkg["id"]] = purl
        comps.append(
            {
                "type": "library",
                "bom-ref": purl,
                "name": pkg["name"],
                "version": pkg["version"],
                "purl": purl,
                "licenses": [{"license": {"id": pkg.get("license") or "UNKNOWN"}}],
                "ecosystem": "cargo",
            }
        )
    for node in (meta.get("resolve") or {}).get("nodes", []):
        ref = pkg_id_to_purl.get(node["id"])
        if not ref:
            continue
        depends_on = sorted(
            {pkg_id_to_purl[d] for d in node.get("dependencies", []) if d in pkg_id_to_purl}
        )
        deps.append({"ref": ref, "dependsOn": depends_on})
    return comps, deps


def collect_npm_components(lock_files: list[str] | None = None):
    comps = {}
    rels = lock_files or ["apps/admin/package-lock.json", "apps/storefront/package-lock.json"]
    for lock_rel in rels:
        lock_path = ROOT / lock_rel
        if not lock_path.is_file():
            continue
        data = json.loads(lock_path.read_text(encoding="utf-8"))
        for pkg_path, info in sorted(data.get("packages", {}).items()):
            if not pkg_path or not info.get("version"):
                continue
            name = info.get("name") or pkg_path.split("node_modules/")[-1]
            ver = info["version"]
            key = f"{name}@{ver}"
            if key in comps:
                continue
            lic = info.get("license") or "UNKNOWN"
            purl = f"pkg:npm/{name}@{ver}"
            comps[key] = {
                "type": "library",
                "bom-ref": purl,
                "name": name,
                "version": ver,
                "purl": purl,
                "licenses": [{"license": {"id": lic}}],
                "ecosystem": "npm",
            }
    return list(comps.values())


def collect_container_base_components(pinned_base_images: list[tuple[str, str]]):
    comps = []
    for name, digest in pinned_base_images:
        purl = f"pkg:oci/{name.split(':')[0]}@{digest}"
        comps.append(
            {
                "type": "container",
                "bom-ref": purl,
                "name": name,
                "version": digest,
                "purl": purl,
                "hashes": [{"alg": "SHA-256", "content": digest.split(":", 1)[1]}],
                "licenses": [{"license": {"id": "NOASSERTION"}}],
                "ecosystem": "container",
            }
        )
    return comps


def build_deterministic_community_archive(archive_path: Path, version: str) -> list[str]:
    """Builds a reproducible gzipped tar archive (mtime=0, uid=0, gid=0, sorted paths)."""
    files: list[Path] = []
    for rel in ARCHIVE_INCLUDE_PATHS:
        target = ROOT / rel
        if target.is_file():
            files.append(target)
        elif target.is_dir():
            for p in sorted(target.rglob("*")):
                if not p.is_file():
                    continue
                if any(part in ARCHIVE_EXCLUDED_NAMES for part in p.parts):
                    continue
                if p.suffix in ARCHIVE_EXCLUDED_EXTS:
                    continue
                if p.name.startswith(".env.") and p.name != ".env.example":
                    continue
                files.append(p)

    files = sorted(set(files), key=lambda p: p.relative_to(ROOT).as_posix())
    included_rels = []

    raw_buf = io.BytesIO()
    with tarfile.open(fileobj=raw_buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        for fpath in files:
            rel_posix = fpath.relative_to(ROOT).as_posix()
            included_rels.append(rel_posix)
            data = fpath.read_bytes()
            ti = tarfile.TarInfo(name=f"ferqora-{version}/{rel_posix}")
            ti.size = len(data)
            ti.mtime = 0
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            ti.mode = 0o755 if os.access(fpath, os.X_OK) else 0o644
            tf.addfile(ti, io.BytesIO(data))

    with archive_path.open("wb") as out_f:
        with gzip.GzipFile(filename="", mode="wb", fileobj=out_f, mtime=0) as gz:
            gz.write(raw_buf.getvalue())

    return included_rels


def detect_toolchain_versions():
    env = os.environ.copy()
    env["PATH"] = f"{Path.home() / '.cargo/bin'}:{env.get('PATH', '')}"
    try:
        rustc_v = subprocess.check_output(["rustc", "--version"], env=env, text=True).strip()
    except Exception:
        rustc_v = "unknown"
    try:
        node_v = subprocess.check_output(["node", "--version"], env=env, text=True).strip()
    except Exception:
        node_v = "unknown"
    return {"rustc": rustc_v, "msrv": "1.89.0", "node": node_v}


def parse_container_digests_file(path: Path) -> dict[str, str]:
    digests: dict[str, str] = {}
    if not path.is_file():
        return digests
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s:
            continue
        if "@" in s:
            img, dig = s.split("@", 1)
            digests[img.strip().split("/")[-1].split(":")[0]] = dig.strip()
        elif "=" in s:
            img, dig = s.split("=", 1)
            digests[img.strip().split("/")[-1].split(":")[0]] = dig.strip()
    return digests


def synthesize_container_supply_chain(
    out_dir: Path,
    version: str,
    git_sha_full: str,
    lock: dict[str, Any],
    now_iso: str,
    custom_digests: dict[str, str] | None = None,
) -> tuple[Path, Path, Path, Path]:
    """Deterministically materialize synthetic container supply-chain metadata for offline tests."""
    images_manifest: dict[str, Any] = {}
    digest_lines: list[str] = []
    apk_manifests: dict[str, Any] = {}

    for image_name in PRODUCTION_IMAGE_ORDER:
        spec = lock["production_images"][image_name]
        r_base = spec["runtime_base_image"]
        r_digest = lock["base_images"][r_base]["index_digest"]
        b_base = spec["builder_base_image"]
        b_digest = lock["base_images"][b_base]["index_digest"] if b_base else None

        index_digest = (custom_digests or {}).get(image_name) or (
            f"sha256:{sha256_bytes(f'ferqora:p5-13a:index:{image_name}:{version}:{git_sha_full}:{r_digest}'.encode())}"
        )
        amd64_digest = f"sha256:{sha256_bytes(f'ferqora:p5-13a:linux/amd64:{image_name}:{version}:{git_sha_full}'.encode())}"
        arm64_digest = f"sha256:{sha256_bytes(f'ferqora:p5-13a:linux/arm64:{image_name}:{version}:{git_sha_full}'.encode())}"
        amd64_cfg = f"sha256:{sha256_bytes(f'ferqora:p5-13a:cfg:amd64:{image_name}:{version}'.encode())}"
        arm64_cfg = f"sha256:{sha256_bytes(f'ferqora:p5-13a:cfg:arm64:{image_name}:{version}'.encode())}"

        digest_lines.append(f"{image_name}@{index_digest}")
        profile_name = spec["runtime_apk_profile"]
        profile = lock["shared_apk_profiles"][profile_name]
        installed = profile["expected_installed_packages"]
        apk_txt_sha = sha256_bytes(
            ("\n".join(f"{k}-{v}" for k, v in sorted(installed.items())) + "\n").encode("utf-8")
        )

        images_manifest[image_name] = {
            "image": image_name,
            "service": spec["service"],
            "dockerfile": spec["dockerfile"],
            "index_digest": index_digest,
            "media_type": "application/vnd.oci.image.index.v1+json",
            "runtime_base_image": f"{r_base}@{r_digest}",
            "builder_base_image": f"{b_base}@{b_digest}" if b_base else None,
            "runtime_user": spec["runtime_user"],
            "entrypoint": spec["entrypoint"],
            "apk_manifest_path": spec["apk_manifest_path"],
            "apk_manifest_sha256": apk_txt_sha,
            "platforms": {
                "linux/amd64": {
                    "digest": amd64_digest,
                    "config_digest": amd64_cfg,
                    "os": "linux",
                    "architecture": "amd64",
                    "base_platform_digest": lock["base_images"][r_base]["platforms"]["linux/amd64"]["digest"],
                    "package_count": len(installed),
                    "apk_manifest_sha256": apk_txt_sha,
                },
                "linux/arm64": {
                    "digest": arm64_digest,
                    "config_digest": arm64_cfg,
                    "os": "linux",
                    "architecture": "arm64",
                    "base_platform_digest": lock["base_images"][r_base]["platforms"]["linux/arm64"]["digest"],
                    "package_count": len(installed),
                    "apk_manifest_sha256": apk_txt_sha,
                },
            },
        }

        apk_manifests[image_name] = {
            "image": image_name,
            "dockerfile": spec["dockerfile"],
            "runtime_base_image": f"{r_base}@{r_digest}",
            "alpine_branch": profile["alpine_branch"],
            "apk_repositories": lock["base_images"][r_base]["apk_repositories"],
            "pinned_apk_packages": profile["pinned_apk_packages"],
            "installed_packages": installed,
            "package_count": len(installed),
            "platforms": {
                "linux/amd64": {
                    "apk_arch": "x86_64",
                    "package_count": len(installed),
                    "apk_manifest_sha256": apk_txt_sha,
                },
                "linux/arm64": {
                    "apk_arch": "aarch64",
                    "package_count": len(installed),
                    "apk_manifest_sha256": apk_txt_sha,
                },
            },
        }

    digests_path = out_dir / "container-image-digests.txt"
    digests_path.write_text("\n".join(digest_lines) + "\n", encoding="utf-8")

    manifest_path = out_dir / "container-image-manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "schema_version": "ferqora.container-image-manifest.v1",
                "synthetic_test_only": True,
                "version": version,
                "source_commit": git_sha_full,
                "source_date_epoch": lock["source_date_epoch"],
                "required_platforms": lock["required_platforms"],
                "images": images_manifest,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    apk_path = out_dir / "apk-package-manifests.json"
    apk_path.write_text(
        json.dumps(
            {
                "schema_version": "ferqora.apk-package-manifests.v1",
                "synthetic_test_only": True,
                "version": version,
                "source_commit": git_sha_full,
                "images": apk_manifests,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    scanner_lock = lock["security_scanner"]["trivy"]
    synth_db_sha256 = sha256_bytes(b"synthetic:trivy-db:v2:2026-11-26")
    trivy_path = out_dir / "trivy-provenance.json"
    trivy_path.write_text(
        json.dumps(
            {
                "schema_version": "ferqora.trivy-provenance.v1",
                "synthetic_test_only": True,
                "version": version,
                "source_commit": git_sha_full,
                "generated_at": now_iso,
                "scanner": {
                    "name": "aquasec/trivy",
                    "version": scanner_lock["version"],
                    "image_digest": scanner_lock["index_digest"],
                    "pinned_reference": scanner_lock["pinned_reference"],
                    "platforms": scanner_lock["platforms"],
                },
                "vulnerability_db": {
                    "version": 2,
                    "source": scanner_lock["vulnerability_db_repository"],
                    "updated_at": "2026-11-26T01:07:25.616332095Z",
                    "next_update": "2026-11-27T01:07:25.616331684Z",
                    "downloaded_at": "2026-11-26T05:08:07.445944514Z",
                    "db_sha256": synth_db_sha256,
                    "metadata_sha256": sha256_bytes(b"synthetic:trivy-db-meta:v2"),
                    "checks_bundle_sha256": sha256_bytes(b"synthetic:trivy-checks:v1"),
                },
                "platform_scan_coverage": {
                    "expected_total_scans": len(PRODUCTION_IMAGE_ORDER) * 2,
                    "verified_platform_scans": len(PRODUCTION_IMAGE_ORDER) * 2,
                    "required_platforms": ["linux/amd64", "linux/arm64"],
                    "oci_scan_input_type": "oci_layout_directory",
                },
                "image_scans": {
                    img: {
                        "image": img,
                        "image_digest": images_manifest[img]["index_digest"],
                        "oci_index_digest": images_manifest[img]["index_digest"],
                        "scan_input_type": "oci_layout_directory_single_platform",
                        "required_platforms": ["linux/amd64", "linux/arm64"],
                        "platforms": {
                            plat: {
                                "image": img,
                                "platform": plat,
                                "oci_index_digest": images_manifest[img]["index_digest"],
                                "manifest_digest": images_manifest[img]["platforms"][plat]["digest"],
                                "config_digest": images_manifest[img]["platforms"][plat]["config_digest"],
                                "oci_scan_input_type": "oci_layout_directory",
                                "scanner_version": scanner_lock["version"],
                                "scanner_image_digest": scanner_lock["index_digest"],
                                "vulnerability_db_version": 2,
                                "vulnerability_db_sha256": synth_db_sha256,
                                "vulnerabilities_fixed": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0},
                                "vulnerabilities_unfixed": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0},
                                "gated_severities": ["CRITICAL", "HIGH"],
                                "gate_exit_code": 0,
                                "status": "PASS",
                            }
                            for plat in ("linux/amd64", "linux/arm64")
                        },
                        "vulnerabilities_fixed": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0},
                        "vulnerabilities_unfixed": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0},
                        "gated_severities": ["CRITICAL", "HIGH"],
                        "gate_exit_code": 0,
                        "status": "PASS",
                    }
                    for img in PRODUCTION_IMAGE_ORDER
                },
                "config_scan": {"target": "deploy/compose", "misconfigurations": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}, "status": "PASS"},
                "filesystem_scan": {"target": "repository_lockfiles", "vulnerabilities": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}, "status": "PASS"},
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    return digests_path, manifest_path, apk_path, trivy_path


def generate_per_image_sboms(
    out_dir: Path,
    version: str,
    git_sha_full: str,
    now_iso: str,
    container_manifest: dict[str, Any],
    apk_manifests: dict[str, Any],
    rust_comps: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    admin_npm = collect_npm_components(["apps/admin/package-lock.json"])
    storefront_npm = collect_npm_components(["apps/storefront/package-lock.json"])

    records: dict[str, dict[str, Any]] = {}
    for image_name in PRODUCTION_IMAGE_ORDER:
        img_meta = container_manifest["images"][image_name]
        apk_meta = apk_manifests["images"][image_name]
        index_digest = img_meta["index_digest"]
        alpine_branch = apk_meta["alpine_branch"]
        amd64_digest = img_meta["platforms"]["linux/amd64"]["digest"]
        arm64_digest = img_meta["platforms"]["linux/arm64"]["digest"]

        components: list[dict[str, Any]] = []
        r_name, r_dig = img_meta["runtime_base_image"].split("@", 1)
        components.append(
            {
                "type": "container",
                "bom-ref": f"pkg:oci/{r_name.split(':')[0]}@{r_dig}",
                "name": r_name,
                "version": r_dig,
                "purl": f"pkg:oci/{r_name.split(':')[0]}@{r_dig}",
                "hashes": [{"alg": "SHA-256", "content": r_dig.split(":", 1)[1]}],
                "licenses": [{"license": {"id": "NOASSERTION"}}],
            }
        )
        if img_meta.get("builder_base_image"):
            b_name, b_dig = img_meta["builder_base_image"].split("@", 1)
            components.append(
                {
                    "type": "container",
                    "bom-ref": f"pkg:oci/{b_name.split(':')[0]}@{b_dig}",
                    "name": b_name,
                    "version": b_dig,
                    "purl": f"pkg:oci/{b_name.split(':')[0]}@{b_dig}",
                    "hashes": [{"alg": "SHA-256", "content": b_dig.split(":", 1)[1]}],
                    "licenses": [{"license": {"id": "NOASSERTION"}}],
                }
            )
        for pkg_name, pkg_ver in sorted(apk_meta["installed_packages"].items()):
            purl = f"pkg:apk/alpine/{pkg_name}@{pkg_ver}?distro=alpine-{alpine_branch}"
            components.append(
                {
                    "type": "operating-system",
                    "bom-ref": purl,
                    "name": pkg_name,
                    "version": pkg_ver,
                    "purl": purl,
                }
            )
        if image_name in ("ferqora-api", "ferqora-worker"):
            components.extend({k: v for k, v in c.items() if k != "ecosystem"} for c in rust_comps)
        elif image_name == "ferqora-admin":
            components.extend({k: v for k, v in c.items() if k != "ecosystem"} for c in admin_npm)
        elif image_name == "ferqora-storefront":
            components.extend({k: v for k, v in c.items() if k != "ecosystem"} for c in storefront_npm)

        sbom_filename = f"sbom-{image_name}-cyclonedx-1.5.json"
        sbom_doc = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {
                "timestamp": now_iso,
                "component": {
                    "type": "container",
                    "bom-ref": f"pkg:oci/{image_name}@{index_digest}",
                    "name": image_name,
                    "version": index_digest,
                    "purl": f"pkg:oci/{image_name}@{index_digest}",
                    "hashes": [{"alg": "SHA-256", "content": index_digest.split(":", 1)[1]}],
                    "licenses": [{"license": {"id": "Apache-2.0"}}],
                },
                "properties": [
                    {"name": "ferqora:git_commit", "value": git_sha_full},
                    {"name": "ferqora:release_version", "value": version},
                    {"name": "ferqora:image_name", "value": image_name},
                    {"name": "ferqora:image_digest", "value": index_digest},
                    {"name": "ferqora:platform_linux_amd64_digest", "value": amd64_digest},
                    {"name": "ferqora:platform_linux_arm64_digest", "value": arm64_digest},
                    {"name": "ferqora:runtime_base_image", "value": img_meta["runtime_base_image"]},
                    {"name": "ferqora:apk_manifest_sha256", "value": img_meta["apk_manifest_sha256"]},
                ],
            },
            "components": components,
        }
        sbom_path = out_dir / sbom_filename
        sbom_path.write_text(json.dumps(sbom_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        records[image_name] = {
            "filename": sbom_filename,
            "path": sbom_path,
            "sha256": sha256_file(sbom_path),
            "bytes": sbom_path.stat().st_size,
            "image_digest": index_digest,
            "component_count": len(components),
            "platforms": {"linux/amd64": amd64_digest, "linux/arm64": arm64_digest},
        }
    return records


def main():
    default_repo = os.environ.get("GITHUB_REPOSITORY", "example-org/ferqora")
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", default="v0.5.11-rc.1-internal")
    parser.add_argument("--channel", default="internal-rc")
    parser.add_argument("--out-dir", default=str(DEFAULT_OUT_DIR))
    parser.add_argument("--repository", default=default_repo)
    parser.add_argument("--git-ref", default="local")
    parser.add_argument("--workflow-path", default=".github/workflows/release.yml")
    parser.add_argument("--workflow-ref", default=f"{default_repo}/.github/workflows/release.yml@local")
    parser.add_argument("--run-id", default="local")
    parser.add_argument("--builder-id", default=None)
    parser.add_argument("--image-digests-file", default=None)
    parser.add_argument("--container-manifest", default=None)
    parser.add_argument("--apk-manifests", default=None)
    parser.add_argument("--trivy-provenance", default=None)
    parser.add_argument("--synthetic-container-supply-chain", action="store_true")
    parser.add_argument("--skip-report-summary", action="store_true")
    args = parser.parse_args()

    if not VERSION_RE.match(args.version):
        raise SystemExit(f"Invalid version format: {args.version}")

    lock, pinned_base_images = load_pinned_base_images_from_lock(ROOT)
    lock_sha256 = sha256_file(LOCKFILE_PATH)

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    git_sha_full = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    git_sha = git_sha_full[:7]
    schema_version = detect_latest_schema_version()
    source_date_epoch = int(os.environ.get("SOURCE_DATE_EPOCH") or lock["source_date_epoch"])
    now_iso = datetime.datetime.fromtimestamp(source_date_epoch, tz=datetime.timezone.utc).isoformat()
    toolchains = detect_toolchain_versions()
    builder_id = args.builder_id or (
        "https://github.com/actions/runner"
        if args.run_id != "local"
        else "https://ferqora.app/builders/local-unattested"
    )

    # 1. Deterministic Community Edition deployment & template archive (Level 0)
    archive_name = f"ferqora-{args.version}-community.tar.gz"
    archive_path = out_dir / archive_name
    archived_files = build_deterministic_community_archive(archive_path, args.version)
    archive_sha256 = sha256_file(archive_path)

    rust_comps, rust_deps = collect_rust_components()
    npm_comps = collect_npm_components()
    container_comps = collect_container_base_components(pinned_base_images)

    # Check if full container supply-chain mode is enabled
    supply_chain_mode = bool(
        args.synthetic_container_supply_chain
        or args.container_manifest
        or args.apk_manifests
        or args.trivy_provenance
    )

    container_manifest_doc: dict[str, Any] | None = None
    apk_manifests_doc: dict[str, Any] | None = None
    trivy_provenance_doc: dict[str, Any] | None = None
    per_image_sboms: dict[str, dict[str, Any]] | None = None

    if supply_chain_mode:
        custom_digests = (
            parse_container_digests_file(Path(args.image_digests_file))
            if args.image_digests_file
            else None
        )
        if args.synthetic_container_supply_chain:
            digests_p, c_manifest_p, apk_p, trivy_p = synthesize_container_supply_chain(
                out_dir, args.version, git_sha_full, lock, now_iso, custom_digests
            )
        else:
            for req_flag, req_val in (
                ("--image-digests-file", args.image_digests_file),
                ("--container-manifest", args.container_manifest),
                ("--apk-manifests", args.apk_manifests),
                ("--trivy-provenance", args.trivy_provenance),
            ):
                if not req_val or not Path(req_val).is_file():
                    raise SystemExit(f"Container supply-chain mode requires valid {req_flag}")
            digests_p = out_dir / "container-image-digests.txt"
            c_manifest_p = out_dir / "container-image-manifest.json"
            apk_p = out_dir / "apk-package-manifests.json"
            trivy_p = out_dir / "trivy-provenance.json"
            for src_s, dst_p in (
                (args.image_digests_file, digests_p),
                (args.container_manifest, c_manifest_p),
                (args.apk_manifests, apk_p),
                (args.trivy_provenance, trivy_p),
            ):
                src_p = Path(src_s).resolve()
                if src_p != dst_p.resolve():
                    dst_p.write_bytes(src_p.read_bytes())

        container_manifest_doc = json.loads(c_manifest_p.read_text(encoding="utf-8"))
        apk_manifests_doc = json.loads(apk_p.read_text(encoding="utf-8"))
        trivy_provenance_doc = json.loads(trivy_p.read_text(encoding="utf-8"))

        # Level 1a: Per-Image CycloneDX 1.5 SBOMs
        per_image_sboms = generate_per_image_sboms(
            out_dir,
            args.version,
            git_sha_full,
            now_iso,
            container_manifest_doc,
            apk_manifests_doc,
            rust_comps,
        )

    built_image_comps: list[dict[str, Any]] = []
    if per_image_sboms:
        for image_name in PRODUCTION_IMAGE_ORDER:
            rec = per_image_sboms[image_name]
            idx_dig = rec["image_digest"]
            built_image_comps.append(
                {
                    "type": "container",
                    "bom-ref": f"pkg:oci/{image_name}@{idx_dig}",
                    "name": image_name,
                    "version": idx_dig,
                    "purl": f"pkg:oci/{image_name}@{idx_dig}",
                    "hashes": [{"alg": "SHA-256", "content": idx_dig.split(":", 1)[1]}],
                    "licenses": [{"license": {"id": "Apache-2.0"}}],
                    "properties": [
                        {"name": "ferqora:image_sbom", "value": rec["filename"]},
                        {"name": "ferqora:image_sbom_sha256", "value": rec["sha256"]},
                        {"name": "ferqora:platform_linux_amd64_digest", "value": rec["platforms"]["linux/amd64"]},
                        {"name": "ferqora:platform_linux_arm64_digest", "value": rec["platforms"]["linux/arm64"]},
                    ],
                }
            )

    all_comps = rust_comps + npm_comps + container_comps + built_image_comps

    # 2. Master CycloneDX 1.5 SBOM cryptographically bound to release archive & built images
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": now_iso,
            "component": {
                "type": "application",
                "bom-ref": f"pkg:generic/ferqora@{args.version}",
                "name": "ferqora",
                "version": args.version,
                "hashes": [{"alg": "SHA-256", "content": archive_sha256}],
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
            "properties": [
                {"name": "ferqora:git_commit", "value": git_sha_full},
                {"name": "ferqora:archive_name", "value": archive_name},
                {"name": "ferqora:archive_sha256", "value": archive_sha256},
                {"name": "ferqora:msrv", "value": "1.89.0"},
                {"name": "ferqora:schema_version", "value": str(schema_version)},
                {"name": "ferqora:base_images_lock_sha256", "value": lock_sha256},
            ],
        },
        "components": [{k: v for k, v in c.items() if k != "ecosystem"} for c in all_comps],
        "dependencies": rust_deps,
    }
    sbom_path = out_dir / "sbom-cyclonedx-1.5.json"
    sbom_path.write_text(json.dumps(sbom, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    sbom_sha256 = sha256_file(sbom_path)

    # 3. License inventory + zero-copyleft check
    lic_counts = Counter()
    copyleft_flags = []
    for c in rust_comps + npm_comps:
        lic = str(c["licenses"][0]["license"]["id"])
        lic_counts[lic] += 1
        upper = lic.upper()
        if any(bad in upper for bad in ("AGPL", "SSPL", "GPL-")) and not any(
            ok in upper for ok in ("MIT", "APACHE", "LGPL", "BSD")
        ):
            copyleft_flags.append({"name": c["name"], "version": c["version"], "license": lic})
    assert not copyleft_flags, f"Copyleft license violations detected: {copyleft_flags}"

    openapi_path = ROOT / "specs" / "openapi-v1.yaml"
    sdk_pkg = json.loads((ROOT / "packages" / "sdk-ts" / "package.json").read_text(encoding="utf-8"))
    theme_sdk_pkg = json.loads((ROOT / "packages" / "theme-sdk" / "package.json").read_text(encoding="utf-8"))
    ext_sdk_pkg = json.loads((ROOT / "packages" / "extension-sdk" / "package.json").read_text(encoding="utf-8"))

    license_manifest = {
        "project": "FERQORA",
        "root_license": "Apache-2.0",
        "release_candidate": args.version,
        "git_commit": git_sha,
        "git_commit_full": git_sha_full,
        "generated_at": now_iso,
        "base_images_lock_sha256": lock_sha256,
        "counts": {
            "cargo_packages": len(rust_comps),
            "npm_packages": len(npm_comps),
            "container_base_images": len(container_comps),
            "per_image_sboms": len(per_image_sboms or {}),
            "total_components": len(all_comps),
        },
        "license_distribution": dict(lic_counts.most_common()),
        "copyleft_violations": copyleft_flags,
        "openapi_sha256": sha256_file(openapi_path),
        "sdk_versions": {
            "@ferqora/sdk": sdk_pkg.get("version"),
            "@ferqora/theme-sdk": theme_sdk_pkg.get("version"),
            "@ferqora/extension-sdk": ext_sdk_pkg.get("version"),
        },
    }
    lic_path = out_dir / "license-inventory.json"
    lic_path.write_text(json.dumps(license_manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    lic_sha256 = sha256_file(lic_path)
    if not args.skip_report_summary:
        REPORT_SUMMARY.parent.mkdir(parents=True, exist_ok=True)
        REPORT_SUMMARY.write_text(json.dumps(license_manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # 4. Container image digests map (legacy --image-digests-file support or full supply-chain)
    container_digests: dict[str, str] = {}
    if supply_chain_mode:
        container_digests = parse_container_digests_file(out_dir / "container-image-digests.txt")
    elif args.image_digests_file:
        container_digests = parse_container_digests_file(Path(args.image_digests_file))

    # 5. Machine-readable release-manifest.json (Level 2)
    artifact_entries = [
        {"name": archive_name, "type": "community_archive", "sha256": archive_sha256, "bytes": archive_path.stat().st_size},
        {"name": sbom_path.name, "type": "sbom_cyclonedx_1_5", "sha256": sbom_sha256, "bytes": sbom_path.stat().st_size},
        {"name": lic_path.name, "type": "license_inventory", "sha256": lic_sha256, "bytes": lic_path.stat().st_size},
    ]

    if supply_chain_mode and container_manifest_doc and per_image_sboms and trivy_provenance_doc:
        for extra_name, extra_type in (
            ("container-image-digests.txt", "container_image_digests"),
            ("container-image-manifest.json", "container_image_manifest"),
            ("apk-package-manifests.json", "apk_package_manifests"),
            ("trivy-provenance.json", "trivy_provenance"),
        ):
            ep = out_dir / extra_name
            artifact_entries.append(
                {"name": extra_name, "type": extra_type, "sha256": sha256_file(ep), "bytes": ep.stat().st_size}
            )
        for image_name in PRODUCTION_IMAGE_ORDER:
            rec = per_image_sboms[image_name]
            artifact_entries.append(
                {
                    "name": rec["filename"],
                    "type": "image_sbom_cyclonedx_1_5",
                    "image": image_name,
                    "image_digest": rec["image_digest"],
                    "sha256": rec["sha256"],
                    "bytes": rec["bytes"],
                }
            )

    required_signed_artifacts = [a["name"] for a in artifact_entries] + [
        "release-manifest.json",
        "slsa-provenance.v1.json",
    ]
    if supply_chain_mode:
        required_signed_artifacts.append("unsigned-build-provenance.json")
    required_signed_artifacts.append("SHA256SUMS.txt")

    release_manifest: dict[str, Any] = {
        "schema_version": 1,
        "project": "FERQORA",
        "version": args.version,
        "release_channel": args.channel,
        "repository": args.repository,
        "git_ref": args.git_ref,
        "git_commit": git_sha_full,
        "built_at": now_iso,
        "source_date_epoch": source_date_epoch,
        "base_images_lock_sha256": lock_sha256,
        "toolchains": toolchains,
        "compatibility": {
            "postgresql": "16.x (verified 16.14)",
            "database_schema_version": schema_version,
            "supported_upgrade_from": [
                f"v{schema_version - 1} -> v{schema_version} (verified)",
                f"v1 -> v{schema_version} (fresh)",
            ],
            "openapi_sha256": license_manifest["openapi_sha256"],
            "sdks": license_manifest["sdk_versions"],
        },
        "pinned_base_images": {name: digest for name, digest in pinned_base_images},
        "container_image_digests": container_digests,
        "artifacts": artifact_entries,
        "archived_file_count": len(archived_files),
        "sbom_ref": sbom_path.name,
        "sbom_sha256": sbom_sha256,
        "provenance_ref": "slsa-provenance.v1.json",
        "signing": {
            "method": "sigstore-cosign-keyless-oidc",
            "expected_oidc_issuer": "https://token.actions.githubusercontent.com",
            "expected_repository": args.repository,
            "expected_workflow_path": args.workflow_path,
            "expected_builder_id": builder_id,
            "rekor_required": True,
            "signed_in_this_run": False,
            "required_signed_artifacts": required_signed_artifacts,
        },
        "external_release_gates": {
            "EXT-SIGNING-01": "BLOCKED",
            "BRANCH-PROTECTION-01": "BLOCKED",
            "EXT-STRIPE-LIVE-01": "BLOCKED",
            "EXT-TAX-COMPLIANCE-01": "BLOCKED",
            "EXT-LEGAL-01": "BLOCKED",
            "EXT-PENTEST-01": "BLOCKED",
            "RPO_RTO_TARGET_APPROVAL": "PENDING",
        },
    }

    if supply_chain_mode and container_manifest_doc and per_image_sboms and trivy_provenance_doc:
        release_manifest["container_images"] = {
            image_name: {
                "index_digest": container_manifest_doc["images"][image_name]["index_digest"],
                "platforms": container_manifest_doc["images"][image_name]["platforms"],
                "runtime_base_image": container_manifest_doc["images"][image_name]["runtime_base_image"],
                "builder_base_image": container_manifest_doc["images"][image_name].get("builder_base_image"),
                "apk_manifest_sha256": container_manifest_doc["images"][image_name]["apk_manifest_sha256"],
                "sbom_file": per_image_sboms[image_name]["filename"],
                "sbom_sha256": per_image_sboms[image_name]["sha256"],
            }
            for image_name in PRODUCTION_IMAGE_ORDER
        }
        release_manifest["trivy_provenance"] = {
            "file": "trivy-provenance.json",
            "sha256": sha256_file(out_dir / "trivy-provenance.json"),
            "scanner_pinned_reference": trivy_provenance_doc["scanner"]["pinned_reference"],
            "scanner_image_digest": trivy_provenance_doc["scanner"]["image_digest"],
            "db_sha256": trivy_provenance_doc["vulnerability_db"]["db_sha256"],
            "db_updated_at": trivy_provenance_doc["vulnerability_db"]["updated_at"],
        }
        release_manifest["unsigned_build_provenance_ref"] = "unsigned-build-provenance.json"

    manifest_path = out_dir / "release-manifest.json"
    manifest_path.write_text(json.dumps(release_manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    manifest_sha256 = sha256_file(manifest_path)

    # 6. SLSA Provenance v1.0 Statement (Level 3)
    subjects = [
        {"name": a["name"], "digest": {"sha256": a["sha256"]}} for a in artifact_entries
    ] + [
        {"name": manifest_path.name, "digest": {"sha256": manifest_sha256}}
    ]
    if per_image_sboms:
        for image_name in PRODUCTION_IMAGE_ORDER:
            idx_dig = per_image_sboms[image_name]["image_digest"]
            subjects.append({"name": f"oci:{image_name}", "digest": {"sha256": idx_dig.split(":", 1)[1]}})

    resolved_dependencies = [
        {"uri": f"git+https://github.com/{args.repository}", "digest": {"gitCommit": git_sha_full}}
    ]
    for lock_rel in LOCKFILE_MATERIALS:
        lp = ROOT / lock_rel
        if lp.is_file():
            resolved_dependencies.append({"uri": f"file://{lock_rel}", "digest": {"sha256": sha256_file(lp)}})
    for name, digest in pinned_base_images:
        resolved_dependencies.append(
            {"uri": f"pkg:oci/{name.split(':')[0]}", "digest": {"sha256": digest.split(":", 1)[1]}}
        )

    slsa_provenance = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subjects,
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://ferqora.app/slsa/community-release/v1",
                "externalParameters": {
                    "repository": args.repository,
                    "version": args.version,
                    "releaseChannel": args.channel,
                    "sourceRef": args.git_ref,
                    "workflowPath": args.workflow_path,
                    "workflowRef": args.workflow_ref,
                },
                "internalParameters": {
                    "msrv": toolchains["msrv"],
                    "rustc": toolchains["rustc"],
                    "node": toolchains["node"],
                    "schemaVersion": schema_version,
                    "sourceDateEpoch": source_date_epoch,
                    "baseImagesLockSha256": lock_sha256,
                },
                "resolvedDependencies": resolved_dependencies,
            },
            "runDetails": {
                "builder": {"id": builder_id},
                "metadata": {"invocationId": str(args.run_id), "startedOn": now_iso, "finishedOn": now_iso},
            },
        },
    }
    prov_path = out_dir / "slsa-provenance.v1.json"
    prov_path.write_text(json.dumps(slsa_provenance, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    prov_sha256 = sha256_file(prov_path)

    checksum_targets = [archive_path, sbom_path, lic_path, manifest_path, prov_path]

    # 7. Unsigned Build Provenance Attestation (Level 3 alongside slsa-provenance.v1.json)
    if supply_chain_mode and container_manifest_doc and per_image_sboms and trivy_provenance_doc:
        trivy_sha = sha256_file(out_dir / "trivy-provenance.json")
        unsigned_prov = {
            "schema_version": "ferqora.unsigned-build-provenance.v1",
            "phase": "P5-13A",
            "version": args.version,
            "generated_at": now_iso,
            "signed": False,
            "oidc_performed": False,
            "rekor_published": False,
            "github_release_published": False,
            "oci_published": False,
            "trust_classification": "LOCAL_UNSIGNED_VERIFIABLE_BUILD_PROVENANCE",
            "source_commit": git_sha_full,
            "source_date_epoch": source_date_epoch,
            "base_images_lock_sha256": lock_sha256,
            "build_tool_versions": {
                "toolchains": toolchains,
                "trivy": lock["security_scanner"]["trivy"]["version"],
            },
            "build_arguments": {
                "SOURCE_DATE_EPOCH": str(source_date_epoch),
                "VITE_BASE_PATH_admin": "/admin/",
            },
            "target_platforms": lock["required_platforms"],
            "base_image_digests": {
                name: {
                    "index_digest": meta["index_digest"],
                    "pinned_reference": meta["pinned_reference"],
                    "platforms": meta["platforms"],
                }
                for name, meta in sorted(lock["base_images"].items())
            },
            "output_image_digests": {
                img_name: {
                    "index_digest": container_manifest_doc["images"][img_name]["index_digest"],
                    "platforms": container_manifest_doc["images"][img_name]["platforms"],
                    "runtime_base_image": container_manifest_doc["images"][img_name]["runtime_base_image"],
                    "builder_base_image": container_manifest_doc["images"][img_name].get("builder_base_image"),
                    "apk_manifest_sha256": container_manifest_doc["images"][img_name]["apk_manifest_sha256"],
                }
                for img_name in PRODUCTION_IMAGE_ORDER
            },
            "sbom_references": {
                "master_sbom": {"filename": sbom_path.name, "sha256": sbom_sha256},
                "per_image_sboms": {
                    img_name: {
                        "filename": per_image_sboms[img_name]["filename"],
                        "sha256": per_image_sboms[img_name]["sha256"],
                        "bound_image_digest": per_image_sboms[img_name]["image_digest"],
                    }
                    for img_name in PRODUCTION_IMAGE_ORDER
                },
            },
            "trivy_scan_references": {
                "filename": "trivy-provenance.json",
                "sha256": trivy_sha,
                "scanner_pinned_reference": trivy_provenance_doc["scanner"]["pinned_reference"],
                "scanner_image_digest": trivy_provenance_doc["scanner"]["image_digest"],
                "vulnerability_db": trivy_provenance_doc["vulnerability_db"],
            },
            "test_evidence_references": [
                "tests/contract/validate_container_reproducibility.py",
                "tests/contract/test_release_verification.py",
                "tests/contract/test_release_signing_security.py",
                "tests/contract/test_release_signing_adversarial.py",
                "reports/phase-5/P5-13A-test-evidence.md",
            ],
            "release_manifest_sha256": manifest_sha256,
            "slsa_provenance_sha256": prov_sha256,
        }
        unsigned_prov_path = out_dir / "unsigned-build-provenance.json"
        unsigned_prov_path.write_text(
            json.dumps(unsigned_prov, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        checksum_targets.extend(
            [
                out_dir / "container-image-digests.txt",
                out_dir / "container-image-manifest.json",
                out_dir / "apk-package-manifests.json",
                out_dir / "trivy-provenance.json",
                unsigned_prov_path,
            ]
            + [per_image_sboms[img]["path"] for img in PRODUCTION_IMAGE_ORDER]
        )

    # 8. SHA256SUMS.txt (Level 4)
    checksum_lines = [
        f"{sha256_file(p)}  {p.name}"
        for p in sorted(checksum_targets, key=lambda x: x.name)
    ]
    (out_dir / "SHA256SUMS.txt").write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")

    print(
        f"RELEASE_ARTIFACTS_GENERATED: version={args.version}, schema=v{schema_version}, "
        f"cargo={len(rust_comps)}, npm={len(npm_comps)}, base_images={len(container_comps)}, "
        f"per_image_sboms={len(per_image_sboms or {})}, "
        f"copyleft_violations=0, archive_sha256={archive_sha256[:16]}..., "
        f"openapi_sha256={license_manifest['openapi_sha256'][:16]}..."
    )


if __name__ == "__main__":
    main()
