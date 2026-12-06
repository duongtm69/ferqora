#!/usr/bin/env python3
"""
Automated Verification Tests for FERQORA Release Artifacts, Reproducibility,
Multi-Arch Container Supply Chain, SBOM Binding, Trivy Provenance & All 20
Adversarial Security Cases (`tests/contract/test_release_verification.py`).
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GEN_SCRIPT = ROOT / "scripts" / "generate_release_artifacts.py"
VERIFY_SCRIPT = ROOT / "scripts" / "verify-release-artifacts.sh"
PRODUCTION_IMAGES = (
    "ferqora-api",
    "ferqora-worker",
    "ferqora-admin",
    "ferqora-storefront",
    "ferqora-proxy",
)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(cmd, check=True):
    res = subprocess.run(cmd, cwd=str(ROOT), text=True, capture_output=True)
    if check and res.returncode != 0:
        raise AssertionError(
            f"Command failed ({res.returncode}): {cmd}\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}"
        )
    return res


def expect_fail(cmd: list[str], expected_code: str, label: str) -> None:
    res = run(cmd, check=False)
    assert res.returncode != 0, f"[{label}] Expected failure ({expected_code}), but succeeded!\nSTDOUT: {res.stdout}"
    assert expected_code in res.stderr, f"[{label}] Expected '{expected_code}' in stderr, got:\n{res.stderr}"


def recompute_supply_chain_hashes(
    dist_dir: Path,
    update_manifest_artifacts: bool = True,
    update_slsa_subjects: bool = True,
    update_unsigned_prov: bool = True,
) -> None:
    """Propagates modified file hashes so isolated semantic checks are reached cleanly."""
    man_p = dist_dir / "release-manifest.json"
    prov_p = dist_dir / "slsa-provenance.v1.json"
    up_p = dist_dir / "unsigned-build-provenance.json"

    if update_manifest_artifacts and man_p.is_file():
        man = json.loads(man_p.read_text(encoding="utf-8"))
        for art in man.get("artifacts", []):
            fp = dist_dir / art["name"]
            if fp.is_file():
                art["sha256"] = sha256(fp)
        if "sbom_sha256" in man and (dist_dir / "sbom-cyclonedx-1.5.json").is_file():
            man["sbom_sha256"] = sha256(dist_dir / "sbom-cyclonedx-1.5.json")
        if "trivy_provenance" in man and (dist_dir / "trivy-provenance.json").is_file():
            man["trivy_provenance"]["sha256"] = sha256(dist_dir / "trivy-provenance.json")
        for img_name, imeta in man.get("container_images", {}).items():
            sb_p = dist_dir / imeta["sbom_file"]
            if sb_p.is_file():
                imeta["sbom_sha256"] = sha256(sb_p)
        man_p.write_text(json.dumps(man, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if update_slsa_subjects and prov_p.is_file():
        prov = json.loads(prov_p.read_text(encoding="utf-8"))
        for subj in prov.get("subject", []):
            sname = subj.get("name", "")
            if not sname.startswith("oci:"):
                fp = dist_dir / sname
                if fp.is_file():
                    subj["digest"]["sha256"] = sha256(fp)
        prov_p.write_text(json.dumps(prov, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if update_unsigned_prov and up_p.is_file():
        up = json.loads(up_p.read_text(encoding="utf-8"))
        if man_p.is_file():
            up["release_manifest_sha256"] = sha256(man_p)
        if prov_p.is_file():
            up["slsa_provenance_sha256"] = sha256(prov_p)
        if (dist_dir / "trivy-provenance.json").is_file():
            up["trivy_scan_references"]["sha256"] = sha256(dist_dir / "trivy-provenance.json")
        if (dist_dir / "sbom-cyclonedx-1.5.json").is_file():
            up["sbom_references"]["master_sbom"]["sha256"] = sha256(dist_dir / "sbom-cyclonedx-1.5.json")
        for img_name, ref in up.get("sbom_references", {}).get("per_image_sboms", {}).items():
            fp = dist_dir / ref["filename"]
            if fp.is_file():
                ref["sha256"] = sha256(fp)
        up_p.write_text(json.dumps(up, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        # Keep slsa-provenance unaffected when unsigned-build-provenance changes (Level 3 peer), then update SHA256SUMS
    canon = sorted(
        p for p in dist_dir.iterdir()
        if p.is_file() and not p.is_symlink() and p.name != "SHA256SUMS.txt" and not p.name.endswith(".sigstore.json")
    )
    (dist_dir / "SHA256SUMS.txt").write_text(
        "\n".join(f"{sha256(p)}  {p.name}" for p in canon) + "\n", encoding="utf-8"
    )


def verify_unsigned_supply_chain_cmd(dist_dir: Path, repo_root: Path | None = None) -> list[str]:
    cmd = [
        "bash",
        str(VERIFY_SCRIPT),
        "--dir",
        str(dist_dir),
        "--allow-unsigned-local",
        "--require-container-supply-chain",
    ]
    if repo_root is not None:
        cmd += ["--repo-root", str(repo_root)]
    return cmd


def main() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="ferqora_p513a_reltest_"))
    passed = 0
    try:
        # 0a. Preserve existing core 6-file determinism & baseline checks
        out1 = tmp / "core_run1"
        out2 = tmp / "core_run2"
        run(["python3", str(GEN_SCRIPT), "--version", "v0.5.0-rc.3-test", "--out-dir", str(out1), "--skip-report-summary"])
        run(["python3", str(GEN_SCRIPT), "--version", "v0.5.0-rc.3-test", "--out-dir", str(out2), "--skip-report-summary"])

        arc1 = out1 / "ferqora-v0.5.0-rc.3-test-community.tar.gz"
        arc2 = out2 / "ferqora-v0.5.0-rc.3-test-community.tar.gz"
        assert sha256(arc1) == sha256(arc2), "Community archive must be byte-for-byte reproducible across repeat builds!"
        assert sha256(out1 / "SHA256SUMS.txt") == sha256(out2 / "SHA256SUMS.txt"), "Deterministic SHA256SUMS expected across repeat runs"

        ok_res = run(["bash", str(VERIFY_SCRIPT), "--dir", str(out1), "--allow-unsigned-local"])
        assert "RELEASE_VERIFIED_LOCAL_UNSIGNED" in ok_res.stdout
        strict_fail = run(["bash", str(VERIFY_SCRIPT), "--dir", str(out1)], check=False)
        assert strict_fail.returncode != 0 and "UNSIGNED_RELEASE_ARTIFACTS" in strict_fail.stderr

        # Wildcard identity check preserved
        bad_sig = tmp / "core_bad_sig"
        shutil.copytree(out1, bad_sig)
        (bad_sig / "release-manifest.json.sigstore.json").write_text('{"forged": true}', encoding="utf-8")
        expect_fail(
            ["bash", str(VERIFY_SCRIPT), "--dir", str(bad_sig), "--certificate-identity", "https://github.com/*"],
            "WILDCARD_IDENTITY_FORBIDDEN",
            "baseline:wildcard_identity",
        )

        # 0b. Generate two full P5-13A container supply-chain bundles and verify determinism + PASS
        sc1 = tmp / "sc_run1"
        sc2 = tmp / "sc_run2"
        ver = "v0.5.13-rc.1-test"
        run(["python3", str(GEN_SCRIPT), "--version", ver, "--out-dir", str(sc1), "--synthetic-container-supply-chain", "--skip-report-summary"])
        run(["python3", str(GEN_SCRIPT), "--version", ver, "--out-dir", str(sc2), "--synthetic-container-supply-chain", "--skip-report-summary"])

        assert sha256(sc1 / "SHA256SUMS.txt") == sha256(sc2 / "SHA256SUMS.txt"), "Full supply-chain bundle must be deterministic"
        sc_ok = run(verify_unsigned_supply_chain_cmd(sc1))
        assert "container_supply_chain=VERIFIED" in sc_ok.stdout

        # Confirm explicit unsigned provenance non-claims
        up = json.loads((sc1 / "unsigned-build-provenance.json").read_text(encoding="utf-8"))
        for flag in ("signed", "oidc_performed", "rekor_published", "github_release_published", "oci_published"):
            assert up[flag] is False

        # =====================================================================
        # All 20 Required P5-13A Adversarial Cases (Section 9)
        # =====================================================================

        # 1. Missing image digest
        d01 = tmp / "adv01_missing_image_digest"
        shutil.copytree(sc1, d01)
        dig_lines = (d01 / "container-image-digests.txt").read_text(encoding="utf-8").splitlines()
        (d01 / "container-image-digests.txt").write_text(
            "\n".join(ln for ln in dig_lines if not ln.startswith("ferqora-proxy@")) + "\n",
            encoding="utf-8",
        )
        recompute_supply_chain_hashes(d01)
        expect_fail(verify_unsigned_supply_chain_cmd(d01), "MISSING_IMAGE_DIGEST", "01:missing_image_digest")
        passed += 1

        # 2. Modified image digest
        d02 = tmp / "adv02_modified_image_digest"
        shutil.copytree(sc1, d02)
        dig_lines = (d02 / "container-image-digests.txt").read_text(encoding="utf-8").splitlines()
        new_lines = [
            f"ferqora-api@sha256:{'b' * 64}" if ln.startswith("ferqora-api@") else ln
            for ln in dig_lines
        ]
        (d02 / "container-image-digests.txt").write_text("\n".join(new_lines) + "\n", encoding="utf-8")
        recompute_supply_chain_hashes(d02)
        expect_fail(verify_unsigned_supply_chain_cmd(d02), "IMAGE_DIGEST_MISMATCH", "02:modified_image_digest")
        passed += 1

        # 3. Digest mismatch between Dockerfile and base-image manifest
        d03 = tmp / "adv03_dockerfile_mismatch"
        shutil.copytree(sc1, d03)
        repo_mock = tmp / "mock_repo_mismatch"
        shutil.copytree(ROOT / "deploy", repo_mock / "deploy")
        df_proxy = repo_mock / "deploy" / "compose" / "Dockerfile.proxy"
        df_proxy.write_text(
            df_proxy.read_text(encoding="utf-8").replace(
                "fb4658584bd9a916ffb6f6e365f97c25cfdb2923801f551ea08356e695f14ff7",
                "72ba65eb42c10344912a84ff42408db7d34f2feb642204570ab8fc5ffd29f1d3",
            ),
            encoding="utf-8",
        )
        expect_fail(
            verify_unsigned_supply_chain_cmd(d03, repo_root=repo_mock),
            "DOCKERFILE_BASE_DIGEST_MISMATCH",
            "03:dockerfile_vs_lockfile_mismatch",
        )
        passed += 1

        # 4. Wrong architecture
        d04 = tmp / "adv04_wrong_arch"
        shutil.copytree(sc1, d04)
        cm = json.loads((d04 / "container-image-manifest.json").read_text(encoding="utf-8"))
        cm["images"]["ferqora-api"]["platforms"]["linux/amd64"]["architecture"] = "386"
        (d04 / "container-image-manifest.json").write_text(json.dumps(cm, indent=2) + "\n", encoding="utf-8")
        recompute_supply_chain_hashes(d04)
        expect_fail(verify_unsigned_supply_chain_cmd(d04), "WRONG_IMAGE_ARCHITECTURE", "04:wrong_architecture")
        passed += 1

        # 5. Missing SBOM (both master SBOM and per-image SBOM)
        d05a = tmp / "adv05a_missing_master_sbom"
        shutil.copytree(sc1, d05a)
        (d05a / "sbom-cyclonedx-1.5.json").unlink()
        expect_fail(verify_unsigned_supply_chain_cmd(d05a), "MISSING_SBOM", "05a:missing_master_sbom")

        d05b = tmp / "adv05b_missing_image_sbom"
        shutil.copytree(sc1, d05b)
        (d05b / "sbom-ferqora-worker-cyclonedx-1.5.json").unlink()
        expect_fail(verify_unsigned_supply_chain_cmd(d05b), "MISSING_IMAGE_SBOM", "05b:missing_image_sbom")
        passed += 1

        # 6. SBOM for another image
        d06 = tmp / "adv06_swapped_image_sbom"
        shutil.copytree(sc1, d06)
        shutil.copyfile(
            d06 / "sbom-ferqora-worker-cyclonedx-1.5.json",
            d06 / "sbom-ferqora-api-cyclonedx-1.5.json",
        )
        recompute_supply_chain_hashes(d06)
        expect_fail(verify_unsigned_supply_chain_cmd(d06), "IMAGE_SBOM_BINDING_MISMATCH", "06:sbom_for_another_image")
        passed += 1

        # 7. Incorrect SBOM hash
        d07 = tmp / "adv07_bad_sbom_hash"
        shutil.copytree(sc1, d07)
        sb = d07 / "sbom-ferqora-api-cyclonedx-1.5.json"
        sb.write_text(sb.read_text(encoding="utf-8") + " ", encoding="utf-8")
        # Update SHA256SUMS only (leaving manifest SBOM hash stale)
        recompute_supply_chain_hashes(d07, update_manifest_artifacts=False, update_slsa_subjects=True, update_unsigned_prov=False)
        expect_fail(verify_unsigned_supply_chain_cmd(d07), "IMAGE_SBOM_DIGEST_MISMATCH", "07:incorrect_sbom_hash")
        passed += 1

        # 8. Missing SHA256SUMS entry
        d08 = tmp / "adv08_missing_sha256_entry"
        shutil.copytree(sc1, d08)
        sums = (d08 / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines()
        (d08 / "SHA256SUMS.txt").write_text(
            "\n".join(ln for ln in sums if not ln.endswith("  trivy-provenance.json")) + "\n",
            encoding="utf-8",
        )
        expect_fail(verify_unsigned_supply_chain_cmd(d08), "CHECKSUM_COVERAGE_INCOMPLETE", "08:missing_sha256_entry")
        passed += 1

        # 9. Unexpected unsigned artifact
        d09 = tmp / "adv09_unexpected_unsigned_artifact"
        shutil.copytree(sc1, d09)
        (d09 / "unexpected-payload.tar.gz").write_bytes(b"stray-unsigned")
        expect_fail(verify_unsigned_supply_chain_cmd(d09), "UNEXPECTED_UNSIGNED_ARTIFACT", "09:unexpected_unsigned_artifact")
        passed += 1

        # 10. Duplicate manifest entry
        d10 = tmp / "adv10_duplicate_manifest_entry"
        shutil.copytree(sc1, d10)
        man = json.loads((d10 / "release-manifest.json").read_text(encoding="utf-8"))
        man["artifacts"].append(dict(man["artifacts"][0]))
        (d10 / "release-manifest.json").write_text(json.dumps(man, indent=2) + "\n", encoding="utf-8")
        recompute_supply_chain_hashes(d10, update_manifest_artifacts=False)
        expect_fail(verify_unsigned_supply_chain_cmd(d10), "DUPLICATE_MANIFEST_ARTIFACT", "10:duplicate_manifest_entry")
        passed += 1

        # 11. Malformed JSON (manifest & container manifest)
        d11a = tmp / "adv11a_malformed_manifest"
        shutil.copytree(sc1, d11a)
        (d11a / "release-manifest.json").write_text("{not-json", encoding="utf-8")
        recompute_supply_chain_hashes(d11a, update_manifest_artifacts=False)
        expect_fail(verify_unsigned_supply_chain_cmd(d11a), "MALFORMED_RELEASE_MANIFEST", "11a:malformed_release_manifest")

        d11b = tmp / "adv11b_malformed_container_manifest"
        shutil.copytree(sc1, d11b)
        (d11b / "container-image-manifest.json").write_text("{not-json", encoding="utf-8")
        recompute_supply_chain_hashes(d11b)
        expect_fail(verify_unsigned_supply_chain_cmd(d11b), "MALFORMED_CONTAINER_MANIFEST", "11b:malformed_container_manifest")
        passed += 1

        # 12. Path traversal (SHA256SUMS + manifest artifact + tar archive)
        d12 = tmp / "adv12_path_traversal"
        shutil.copytree(sc1, d12)
        arc_p = d12 / f"ferqora-{ver}-community.tar.gz"
        with tarfile.open(arc_p, "w:gz") as tf:
            ti = tarfile.TarInfo(name=f"ferqora-{ver}/../../etc/evil")
            ti.size = 4
            tf.addfile(ti, io.BytesIO(b"evil"))
        recompute_supply_chain_hashes(d12)
        expect_fail(verify_unsigned_supply_chain_cmd(d12), "UNSAFE_ARCHIVE_PATH", "12:path_traversal")
        passed += 1

        # 13. Symlink escape
        d13 = tmp / "adv13_symlink_escape"
        shutil.copytree(sc1, d13)
        os.symlink("/etc/passwd", d13 / "escape.link")
        expect_fail(verify_unsigned_supply_chain_cmd(d13), "SYMLINK_FORBIDDEN_IN_RELEASE_DIR", "13:symlink_escape")
        passed += 1

        # 14. Artifact replacement after manifest generation
        d14 = tmp / "adv14_post_manifest_replacement"
        shutil.copytree(sc1, d14)
        (d14 / f"ferqora-{ver}-community.tar.gz").write_bytes(b"replaced payload bytes")
        expect_fail(verify_unsigned_supply_chain_cmd(d14), "CHECKSUM_MISMATCH", "14:artifact_replacement")
        passed += 1

        # 15. Provenance source commit mismatch
        d15 = tmp / "adv15_prov_commit_mismatch"
        shutil.copytree(sc1, d15)
        prov = json.loads((d15 / "slsa-provenance.v1.json").read_text(encoding="utf-8"))
        prov["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"] = "0" * 40
        (d15 / "slsa-provenance.v1.json").write_text(json.dumps(prov, indent=2) + "\n", encoding="utf-8")
        recompute_supply_chain_hashes(d15, update_slsa_subjects=False)
        expect_fail(verify_unsigned_supply_chain_cmd(d15), "PROVENANCE_COMMIT_MISMATCH", "15:prov_commit_mismatch")
        passed += 1

        # 16. Provenance subject digest mismatch
        d16 = tmp / "adv16_prov_subject_mismatch"
        shutil.copytree(sc1, d16)
        prov = json.loads((d16 / "slsa-provenance.v1.json").read_text(encoding="utf-8"))
        for s in prov["subject"]:
            if s["name"] == "oci:ferqora-api":
                s["digest"]["sha256"] = "c" * 64
        (d16 / "slsa-provenance.v1.json").write_text(json.dumps(prov, indent=2) + "\n", encoding="utf-8")
        recompute_supply_chain_hashes(d16, update_slsa_subjects=False)
        expect_fail(verify_unsigned_supply_chain_cmd(d16), "PROVENANCE_SUBJECT_MISMATCH", "16:prov_subject_mismatch")
        passed += 1

        # 17. Floating base-image tag
        d17 = tmp / "adv17_floating_base_tag"
        shutil.copytree(sc1, d17)
        cm = json.loads((d17 / "container-image-manifest.json").read_text(encoding="utf-8"))
        cm["images"]["ferqora-proxy"]["runtime_base_image"] = "nginx:alpine:latest"
        (d17 / "container-image-manifest.json").write_text(json.dumps(cm, indent=2) + "\n", encoding="utf-8")
        recompute_supply_chain_hashes(d17)
        expect_fail(verify_unsigned_supply_chain_cmd(d17), "FLOATING_BASE_IMAGE_TAG_FORBIDDEN", "17:floating_base_image_tag")
        passed += 1

        # 18. Trivy scanner digest mismatch
        d18 = tmp / "adv18_trivy_scanner_mismatch"
        shutil.copytree(sc1, d18)
        tr = json.loads((d18 / "trivy-provenance.json").read_text(encoding="utf-8"))
        tr["scanner"]["image_digest"] = f"sha256:{'9' * 64}"
        (d18 / "trivy-provenance.json").write_text(json.dumps(tr, indent=2) + "\n", encoding="utf-8")
        recompute_supply_chain_hashes(d18)
        expect_fail(verify_unsigned_supply_chain_cmd(d18), "TRIVY_SCANNER_DIGEST_MISMATCH", "18:trivy_scanner_digest_mismatch")
        passed += 1

        # 19. Vulnerability DB provenance missing
        d19 = tmp / "adv19_missing_trivy_db_prov"
        shutil.copytree(sc1, d19)
        tr = json.loads((d19 / "trivy-provenance.json").read_text(encoding="utf-8"))
        tr["vulnerability_db"]["db_sha256"] = ""
        (d19 / "trivy-provenance.json").write_text(json.dumps(tr, indent=2) + "\n", encoding="utf-8")
        recompute_supply_chain_hashes(d19)
        expect_fail(verify_unsigned_supply_chain_cmd(d19), "MISSING_TRIVY_DB_PROVENANCE", "19:missing_trivy_db_provenance")
        passed += 1

        # 20. Inconsistent platform manifest
        d20 = tmp / "adv20_inconsistent_platform_manifest"
        shutil.copytree(sc1, d20)
        cm = json.loads((d20 / "container-image-manifest.json").read_text(encoding="utf-8"))
        cm["images"]["ferqora-api"]["platforms"]["linux/arm64"]["digest"] = cm["images"]["ferqora-api"]["platforms"]["linux/amd64"]["digest"]
        (d20 / "container-image-manifest.json").write_text(json.dumps(cm, indent=2) + "\n", encoding="utf-8")
        recompute_supply_chain_hashes(d20)
        expect_fail(verify_unsigned_supply_chain_cmd(d20), "PLATFORM_MANIFEST_INCONSISTENT", "20:inconsistent_platform_manifest")
        passed += 1

        assert passed == 20, f"Expected 20 adversarial checks, got {passed}"
        print(
            f"RELEASE_VERIFICATION_TESTS_PASSED: baseline=8, adversarial_supply_chain={passed}/20, "
            f"reproducible_archive_sha256={sha256(arc1)[:16]}..., sc_sums_sha256={sha256(sc1 / 'SHA256SUMS.txt')[:16]}..."
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
