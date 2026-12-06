#!/usr/bin/env python3
"""
FERQORA P5-11A Comprehensive Release Signing, Provenance, SBOM & Rekor Security Test Suite
(`tests/contract/test_release_signing_security.py`).

CLASSIFICATION: SYNTHETIC_OFFLINE_SECURITY_TESTS ONLY.
- Uses ephemeral synthetic ECDSA P-256 Fulcio-style CA, leaf certificates, and a synthetic
  6-leaf RFC 6962 Rekor Merkle tree generated locally via OpenSSL CLI.
- Makes ZERO network calls, ZERO GitHub OIDC requests, and ZERO real Rekor uploads.
- Passing this suite proves verifier fail-closed correctness and workflow security controls ONLY;
  it NEVER proves real Sigstore/Fulcio/Rekor signing or satisfies `EXT-SIGNING-01`.

Covers all 18 security test cases:
  1. Valid synthetic signature + cert + RFC 6962 Rekor Merkle proof + SBOM + SLSA provenance
  2. Synthetic test bundle strictly rejected in real (non-synthetic) verification mode
  3. Invalid / corrupted ECDSA signature rejected
  4. Artifact digest mismatch (tampered artifact bytes) rejected
  5. Wrong repository identity rejected (provenance & certificate)
  6. Wrong workflow identity rejected (certificate & provenance)
  7. Wrong certificate OIDC issuer rejected
  8. Invalid provenance schema / predicateType rejected
  9. Source commit mismatch rejected
 10. Builder identity mismatch & unattested local builder rejected
 11. Missing SBOM rejected
 12. SBOM digest mismatch & SBOM archive-binding mismatch rejected
 13. Missing Rekor transparency-log evidence rejected
 14. Invalid Rekor RFC 6962 inclusion proof & invalid checkpoint signature rejected
 15. Expired / not-yet-valid certificate at Rekor integratedTime rejected
 16. Artifact substitution & partial-signing attack rejected
 17. Unauthorized release event guard checks (`pull_request`, `workflow_run`, branch push, untrusted branch dispatch, `dry-run-unsigned`)
 18. Workflow permissions & long-lived signing key regression checks via `scripts/validate_workflows.py`
"""
import base64
import datetime
import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GEN_SCRIPT = ROOT / "scripts" / "generate_release_artifacts.py"
VERIFY_SCRIPT = ROOT / "scripts" / "verify-release-artifacts.sh"
VALIDATE_WF_SCRIPT = ROOT / "scripts" / "validate_workflows.py"
WF_DIR = ROOT / ".github" / "workflows"

REPO = "example-org/ferqora"
WF_PATH = ".github/workflows/release.yml"
TAG_REF = "refs/tags/v0.5.11-rc.1-synth"
CERT_IDENTITY = f"https://github.com/{REPO}/{WF_PATH}@{TAG_REF}"
OIDC_ISSUER = "https://token.actions.githubusercontent.com"
BUILDER_ID = "https://github.com/actions/runner"


def run(cmd, check=True):
    res = subprocess.run(cmd, cwd=str(ROOT), text=True, capture_output=True)
    if check and res.returncode != 0:
        raise AssertionError(
            f"Command failed ({res.returncode}): {cmd}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rfc6962_leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def rfc6962_node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def rfc6962_root_and_proofs(leaves_data: list[bytes]) -> tuple[bytes, list[list[bytes]]]:
    """Computes RFC 6962 Merkle root and exact inclusion proof sibling hashes for every leaf."""
    n = len(leaves_data)
    assert n >= 1
    leaf_hashes = [rfc6962_leaf_hash(d) for d in leaves_data]

    def mth(entries: list[bytes]) -> bytes:
        k_len = len(entries)
        if k_len == 1:
            return entries[0]
        # Largest power of 2 strictly less than k_len
        k = 1
        while (k << 1) < k_len:
            k <<= 1
        return rfc6962_node_hash(mth(entries[:k]), mth(entries[k:]))

    def proof(m: int, entries: list[bytes]) -> list[bytes]:
        k_len = len(entries)
        if k_len == 1:
            return []
        k = 1
        while (k << 1) < k_len:
            k <<= 1
        if m < k:
            return proof(m, entries[:k]) + [mth(entries[k:])]
        return proof(m - k, entries[k:]) + [mth(entries[:k])]

    root = mth(leaf_hashes)
    proofs = [proof(i, leaf_hashes) for i in range(n)]
    return root, proofs


def create_synthetic_pki(pki_dir: Path) -> dict:
    """Generates ephemeral synthetic Fulcio CA and Rekor log keypair (test-only)."""
    pki_dir.mkdir(parents=True, exist_ok=True)
    ca_key = pki_dir / "fulcio_ca.key"
    ca_pem = pki_dir / "fulcio_ca.pem"
    rekor_key = pki_dir / "rekor.key"
    rekor_pub = pki_dir / "rekor.pub"

    run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ca_key)])
    run(
        [
            "openssl",
            "req",
            "-x509",
            "-new",
            "-key",
            str(ca_key),
            "-subj",
            "/CN=FERQORA Synthetic Test Fulcio CA",
            "-days",
            "365",
            "-out",
            str(ca_pem),
        ]
    )
    run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(rekor_key)])
    run(["openssl", "pkey", "-in", str(rekor_key), "-pubout", "-out", str(rekor_pub)])

    trust_root_path = pki_dir / "synthetic-trust-root.json"
    trust_root_path.write_text(
        json.dumps(
            {
                "syntheticTestOnly": True,
                "fulcioCaPem": ca_pem.read_text(encoding="utf-8"),
                "rekorPublicKeyPem": rekor_pub.read_text(encoding="utf-8"),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return {
        "ca_key": ca_key,
        "ca_pem": ca_pem,
        "rekor_key": rekor_key,
        "rekor_pub": rekor_pub,
        "trust_root": trust_root_path,
    }


def issue_synthetic_leaf_cert(
    pki: dict,
    work_dir: Path,
    san_uri: str,
    oidc_issuer: str,
    gh_repo: str,
    gh_ref: str,
) -> tuple[Path, Path]:
    leaf_key = work_dir / "leaf.key"
    leaf_csr = work_dir / "leaf.csr"
    leaf_pem = work_dir / "leaf.pem"
    ext_cnf = work_dir / "ext.cnf"

    run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(leaf_key)])
    run(["openssl", "req", "-new", "-key", str(leaf_key), "-subj", "/CN=Synthetic OIDC Leaf", "-out", str(leaf_csr)])
    ext_cnf.write_text(
        f"""basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=codeSigning
subjectAltName=URI:{san_uri}
1.3.6.1.4.1.57264.1.1=ASN1:UTF8String:{oidc_issuer}
1.3.6.1.4.1.57264.1.5=ASN1:UTF8String:{gh_repo}
1.3.6.1.4.1.57264.1.6=ASN1:UTF8String:{gh_ref}
""",
        encoding="utf-8",
    )
    run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(leaf_csr),
            "-CA",
            str(pki["ca_pem"]),
            "-CAkey",
            str(pki["ca_key"]),
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            str(ext_cnf),
            "-out",
            str(leaf_pem),
        ]
    )
    return leaf_key, leaf_pem


def sign_release_dir_synthetically(
    dist_dir: Path,
    pki: dict,
    san_uri: str = CERT_IDENTITY,
    oidc_issuer: str = OIDC_ISSUER,
    gh_repo: str = REPO,
    gh_ref: str = TAG_REF,
    integrated_time: int | None = None,
) -> list[Path]:
    """Signs all 6 canonical release artifacts with synthetic Fulcio cert & 6-leaf RFC 6962 Rekor tree."""
    work = dist_dir / "_synth_work"
    work.mkdir(exist_ok=True)
    try:
        leaf_key, leaf_pem = issue_synthetic_leaf_cert(pki, work, san_uri, oidc_issuer, gh_repo, gh_ref)
        cert_der = subprocess.check_output(["openssl", "x509", "-in", str(leaf_pem), "-outform", "DER"])
        cert_b64 = base64.b64encode(cert_der).decode("ascii")
        cert_pem_b64 = base64.b64encode(leaf_pem.read_bytes()).decode("ascii")

        if integrated_time is None:
            integrated_time = int(datetime.datetime.now(datetime.timezone.utc).timestamp()) + 10

        archive_files = sorted(dist_dir.glob("ferqora-*-community.tar.gz"))
        assert len(archive_files) == 1
        targets = [
            archive_files[0],
            dist_dir / "sbom-cyclonedx-1.5.json",
            dist_dir / "license-inventory.json",
            dist_dir / "release-manifest.json",
            dist_dir / "slsa-provenance.v1.json",
            dist_dir / "SHA256SUMS.txt",
        ]

        sigs_b64 = []
        digests_hex = []
        canon_bodies = []
        for t in targets:
            sig_out = work / f"{t.name}.sig"
            run(["openssl", "dgst", "-sha256", "-sign", str(leaf_key), "-out", str(sig_out), str(t)])
            sig_b64 = base64.b64encode(sig_out.read_bytes()).decode("ascii")
            d_hex = sha256_file(t)
            sigs_b64.append(sig_b64)
            digests_hex.append(d_hex)
            rekord = {
                "apiVersion": "0.0.1",
                "kind": "hashedrekord",
                "spec": {
                    "data": {"hash": {"algorithm": "sha256", "value": d_hex}},
                    "signature": {"content": sig_b64, "publicKey": {"content": cert_pem_b64}},
                },
            }
            canon_bodies.append(json.dumps(rekord, separators=(",", ":"), sort_keys=True).encode("utf-8"))

        root_bytes, proofs = rfc6962_root_and_proofs(canon_bodies)
        root_b64 = base64.b64encode(root_bytes).decode("ascii")
        cp_body = f"synthetic-rekor.ferqora.local - test-only\n{len(targets)}\n{root_b64}\n"
        cp_body_file = work / "cp.body"
        cp_sig_file = work / "cp.sig"
        cp_body_file.write_text(cp_body, encoding="utf-8")
        run(["openssl", "dgst", "-sha256", "-sign", str(pki["rekor_key"]), "-out", str(cp_sig_file), str(cp_body_file)])
        cp_sig_b64 = base64.b64encode(cp_sig_file.read_bytes()).decode("ascii")
        cp_envelope = f"{cp_body}\n— synthetic-rekor.ferqora.local {cp_sig_b64}\n"

        bundle_paths = []
        for idx, t in enumerate(targets):
            bundle = {
                "syntheticTestOnly": True,
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial": {
                    "certificate": {"rawBytes": cert_b64},
                    "tlogEntries": [
                        {
                            "logIndex": str(idx),
                            "logId": {"keyId": base64.b64encode(hashlib.sha256(b"synthetic-rekor").digest()).decode("ascii")},
                            "kindVersion": {"kind": "hashedrekord", "version": "0.0.1"},
                            "integratedTime": str(integrated_time),
                            "inclusionPromise": {"signedEntryTimestamp": cp_sig_b64},
                            "inclusionProof": {
                                "logIndex": str(idx),
                                "rootHash": root_b64,
                                "treeSize": str(len(targets)),
                                "hashes": [base64.b64encode(h).decode("ascii") for h in proofs[idx]],
                                "checkpoint": {"envelope": cp_envelope},
                            },
                            "canonicalizedBody": base64.b64encode(canon_bodies[idx]).decode("ascii"),
                        }
                    ],
                },
                "messageSignature": {
                    "messageDigest": {
                        "algorithm": "SHA2_256",
                        "digest": base64.b64encode(bytes.fromhex(digests_hex[idx])).decode("ascii"),
                    },
                    "signature": sigs_b64[idx],
                },
            }
            bp = dist_dir / f"{t.name}.sigstore.json"
            bp.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
            bundle_paths.append(bp)
        return bundle_paths
    finally:
        shutil.rmtree(work, ignore_errors=True)


def verify_args(dist_dir: Path, pki: dict | None, head_sha: str, **overrides) -> list[str]:
    cfg = {
        "certificate_identity": CERT_IDENTITY,
        "certificate_oidc_issuer": OIDC_ISSUER,
        "expected_repository": REPO,
        "expected_workflow": WF_PATH,
        "expected_commit": head_sha,
        "expected_builder_id": BUILDER_ID,
    }
    cfg.update(overrides)
    cmd = [
        "bash",
        str(VERIFY_SCRIPT),
        "--dir",
        str(dist_dir),
        "--certificate-identity",
        cfg["certificate_identity"],
        "--certificate-oidc-issuer",
        cfg["certificate_oidc_issuer"],
        "--expected-repository",
        cfg["expected_repository"],
        "--expected-workflow",
        cfg["expected_workflow"],
        "--expected-commit",
        cfg["expected_commit"],
        "--expected-builder-id",
        cfg["expected_builder_id"],
    ]
    if pki is not None:
        cmd += ["--synthetic-trust-root", str(pki["trust_root"])]
    return cmd


def expect_fail(cmd: list[str], expected_code: str, label: str) -> None:
    res = run(cmd, check=False)
    assert res.returncode != 0, f"[{label}] Expected failure ({expected_code}), but command succeeded!\nSTDOUT: {res.stdout}"
    assert expected_code in res.stderr, (
        f"[{label}] Expected error code '{expected_code}' in stderr, got:\n{res.stderr}"
    )


def recompute_sha256sums(dist_dir: Path) -> None:
    canonical = sorted(
        p
        for p in dist_dir.iterdir()
        if p.is_file() and p.name != "SHA256SUMS.txt" and not p.name.endswith(".sigstore.json")
    )
    lines = [f"{sha256_file(p)}  {p.name}" for p in canonical]
    (dist_dir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    tmp = Path(tempfile.mkdtemp(prefix="ferqora_p511a_sec_"))
    passed = 0
    try:
        pki = create_synthetic_pki(tmp / "pki")
        base_dir = tmp / "base_signed"
        run(
            [
                "python3",
                str(GEN_SCRIPT),
                "--version",
                "v0.5.11-rc.1-synth",
                "--out-dir",
                str(base_dir),
                "--repository",
                REPO,
                "--git-ref",
                TAG_REF,
                "--workflow-path",
                WF_PATH,
                "--workflow-ref",
                f"{REPO}/{WF_PATH}@{TAG_REF}",
                "--run-id",
                "999000111",
                "--builder-id",
                BUILDER_ID,
                "--skip-report-summary",
            ]
        )
        sign_release_dir_synthetically(base_dir, pki)

        # 1. Valid synthetic signature + cert + RFC 6962 Rekor Merkle proof + SBOM + SLSA provenance
        ok = run(verify_args(base_dir, pki, head_sha))
        assert "RELEASE_VERIFIED_SYNTHETIC_TEST_ONLY" in ok.stdout
        assert "verified_bundles=6" in ok.stdout
        passed += 1

        # 2. Synthetic test bundle strictly rejected in real (non-synthetic) verification mode
        expect_fail(
            verify_args(base_dir, None, head_sha),
            "SYNTHETIC_BUNDLE_REJECTED_IN_REAL_MODE",
            "2:synthetic_rejected_in_real_mode",
        )
        passed += 1

        # 3. Invalid / corrupted ECDSA signature rejected (both bundle-vs-Rekor mismatch AND coherent corrupted ECDSA)
        d3 = tmp / "t3_bad_sig"
        shutil.copytree(base_dir, d3)
        bp = d3 / "release-manifest.json.sigstore.json"
        bdata = json.loads(bp.read_text(encoding="utf-8"))
        raw_sig = bytearray(base64.b64decode(bdata["messageSignature"]["signature"]))
        raw_sig[-1] ^= 0xFF
        bdata["messageSignature"]["signature"] = base64.b64encode(bytes(raw_sig)).decode("ascii")
        bp.write_text(json.dumps(bdata, indent=2), encoding="utf-8")
        expect_fail(verify_args(d3, pki, head_sha), "REKOR_ENTRY_SIGNATURE_MISMATCH", "3a:rekor_sig_mismatch")

        # 3b: Corrupted ECDSA signature consistently embedded in Rekor entry + valid Merkle root -> OpenSSL rejects INVALID_SIGNATURE
        d3b = tmp / "t3b_bad_ecdsa_coherent"
        shutil.copytree(base_dir, d3b)
        bp3b = d3b / "release-manifest.json.sigstore.json"
        b3b = json.loads(bp3b.read_text(encoding="utf-8"))
        tlog0 = b3b["verificationMaterial"]["tlogEntries"][0]
        rec_obj = json.loads(base64.b64decode(tlog0["canonicalizedBody"]).decode("utf-8"))
        bad_sig_b64 = base64.b64encode(bytes(raw_sig)).decode("ascii")
        b3b["messageSignature"]["signature"] = bad_sig_b64
        rec_obj["spec"]["signature"]["content"] = bad_sig_b64
        new_canon = json.dumps(rec_obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
        new_root = hashlib.sha256(b"\x00" + new_canon).digest()
        new_root_b64 = base64.b64encode(new_root).decode("ascii")
        cp_body = f"synthetic-rekor.ferqora.local - test-only\n1\n{new_root_b64}\n"
        cp_b = tmp / "t3b_cp.body"
        cp_s = tmp / "t3b_cp.sig"
        cp_b.write_text(cp_body, encoding="utf-8")
        run(["openssl", "dgst", "-sha256", "-sign", str(pki["rekor_key"]), "-out", str(cp_s), str(cp_b)])
        cp_sig_b64 = base64.b64encode(cp_s.read_bytes()).decode("ascii")
        tlog0["logIndex"] = "0"
        tlog0["canonicalizedBody"] = base64.b64encode(new_canon).decode("ascii")
        tlog0["inclusionProof"] = {
            "logIndex": "0",
            "rootHash": new_root_b64,
            "treeSize": "1",
            "hashes": [],
            "checkpoint": {"envelope": f"{cp_body}\n— synthetic-rekor.ferqora.local {cp_sig_b64}\n"},
        }
        bp3b.write_text(json.dumps(b3b, indent=2), encoding="utf-8")
        expect_fail(verify_args(d3b, pki, head_sha), "INVALID_SIGNATURE", "3b:invalid_ecdsa_signature")
        passed += 1

        # 4. Artifact digest mismatch (tampered artifact bytes) rejected
        d4 = tmp / "t4_digest_mismatch"
        shutil.copytree(base_dir, d4)
        arc = next(d4.glob("ferqora-*-community.tar.gz"))
        arc.write_bytes(arc.read_bytes() + b"\x00tamper")
        expect_fail(verify_args(d4, pki, head_sha), "CHECKSUM_MISMATCH", "4:artifact_digest_mismatch")
        passed += 1

        # 5. Wrong repository identity rejected
        expect_fail(
            verify_args(base_dir, pki, head_sha, expected_repository="evil-org/ferqora"),
            "MANIFEST_REPOSITORY_MISMATCH",
            "5a:wrong_repo_manifest",
        )
        d5b = tmp / "t5b_wrong_repo_cert"
        shutil.copytree(base_dir, d5b)
        for bf in d5b.glob("*.sigstore.json"):
            bf.unlink()
        evil_id = f"https://github.com/evil-org/ferqora/{WF_PATH}@{TAG_REF}"
        sign_release_dir_synthetically(d5b, pki, san_uri=evil_id, gh_repo="evil-org/ferqora")
        expect_fail(
            verify_args(d5b, pki, head_sha, certificate_identity=evil_id),
            "CERT_REPOSITORY_MISMATCH",
            "5b:wrong_repo_cert",
        )
        passed += 1

        # 6. Wrong workflow identity rejected
        d6 = tmp / "t6_wrong_wf"
        shutil.copytree(base_dir, d6)
        for bf in d6.glob("*.sigstore.json"):
            bf.unlink()
        wrong_wf_id = f"https://github.com/{REPO}/.github/workflows/ci.yml@{TAG_REF}"
        sign_release_dir_synthetically(d6, pki, san_uri=wrong_wf_id)
        expect_fail(
            verify_args(d6, pki, head_sha, certificate_identity=wrong_wf_id),
            "CERT_WORKFLOW_MISMATCH",
            "6a:wrong_workflow_cert",
        )
        expect_fail(
            verify_args(base_dir, pki, head_sha, expected_workflow=".github/workflows/other.yml"),
            "PROVENANCE_WORKFLOW_MISMATCH",
            "6b:wrong_workflow_provenance",
        )
        passed += 1

        # 7. Wrong certificate OIDC issuer rejected
        d7 = tmp / "t7_wrong_issuer"
        shutil.copytree(base_dir, d7)
        for bf in d7.glob("*.sigstore.json"):
            bf.unlink()
        sign_release_dir_synthetically(d7, pki, oidc_issuer="https://accounts.evil.example")
        expect_fail(verify_args(d7, pki, head_sha), "CERT_ISSUER_MISMATCH", "7:wrong_oidc_issuer")
        passed += 1

        # 8. Invalid provenance schema / predicateType rejected
        d8 = tmp / "t8_bad_prov"
        shutil.copytree(base_dir, d8)
        prov_p = d8 / "slsa-provenance.v1.json"
        prov_obj = json.loads(prov_p.read_text(encoding="utf-8"))
        prov_obj["predicateType"] = "https://slsa.dev/provenance/v0.1-forged"
        prov_p.write_text(json.dumps(prov_obj, indent=2) + "\n", encoding="utf-8")
        recompute_sha256sums(d8)
        expect_fail(verify_args(d8, pki, head_sha), "INVALID_PROVENANCE_TYPE", "8:invalid_provenance")
        passed += 1

        # 9. Source commit mismatch rejected
        expect_fail(
            verify_args(base_dir, pki, "0" * 40),
            "MANIFEST_COMMIT_MISMATCH",
            "9a:commit_mismatch_manifest",
        )
        d9b = tmp / "t9b_prov_commit"
        shutil.copytree(base_dir, d9b)
        prov_p = d9b / "slsa-provenance.v1.json"
        prov_obj = json.loads(prov_p.read_text(encoding="utf-8"))
        prov_obj["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"] = "f" * 40
        prov_p.write_text(json.dumps(prov_obj, indent=2) + "\n", encoding="utf-8")
        recompute_sha256sums(d9b)
        expect_fail(verify_args(d9b, pki, head_sha), "PROVENANCE_COMMIT_MISMATCH", "9b:commit_mismatch_provenance")
        passed += 1

        # 10. Builder identity mismatch & unattested local builder rejected
        expect_fail(
            verify_args(base_dir, pki, head_sha, expected_builder_id="https://github.com/slsa-framework/other-builder"),
            "PROVENANCE_BUILDER_MISMATCH",
            "10a:builder_id_mismatch",
        )
        d10b = tmp / "t10b_local_builder"
        run(
            [
                "python3",
                str(GEN_SCRIPT),
                "--version",
                "v0.5.11-rc.1-synth",
                "--out-dir",
                str(d10b),
                "--repository",
                REPO,
                "--git-ref",
                TAG_REF,
                "--workflow-path",
                WF_PATH,
                "--workflow-ref",
                f"{REPO}/{WF_PATH}@{TAG_REF}",
                "--run-id",
                "local",
                "--skip-report-summary",
            ]
        )
        sign_release_dir_synthetically(d10b, pki)
        expect_fail(
            verify_args(d10b, None, head_sha, expected_builder_id="https://ferqora.app/builders/local-unattested"),
            "UNATTESTED_LOCAL_BUILDER",
            "10b:unattested_local_builder_rejected",
        )
        passed += 1

        # 11. Missing SBOM rejected
        d11 = tmp / "t11_missing_sbom"
        shutil.copytree(base_dir, d11)
        (d11 / "sbom-cyclonedx-1.5.json").unlink()
        expect_fail(verify_args(d11, pki, head_sha), "MISSING_SBOM", "11:missing_sbom")
        passed += 1

        # 12. SBOM digest mismatch & SBOM archive-binding mismatch rejected
        d12 = tmp / "t12_sbom_archive_mismatch"
        shutil.copytree(base_dir, d12)
        sbom_p = d12 / "sbom-cyclonedx-1.5.json"
        sbom_obj = json.loads(sbom_p.read_text(encoding="utf-8"))
        sbom_obj["metadata"]["component"]["hashes"][0]["content"] = "a" * 64
        for prop in sbom_obj["metadata"]["properties"]:
            if prop["name"] == "ferqora:archive_sha256":
                prop["value"] = "a" * 64
        sbom_p.write_text(json.dumps(sbom_obj, indent=2) + "\n", encoding="utf-8")
        # Update manifest + checksums so we specifically isolate SBOM archive-binding rejection
        man_p = d12 / "release-manifest.json"
        man_obj = json.loads(man_p.read_text(encoding="utf-8"))
        new_sbom_sha = sha256_file(sbom_p)
        man_obj["sbom_sha256"] = new_sbom_sha
        for a in man_obj["artifacts"]:
            if a["name"] == sbom_p.name:
                a["sha256"] = new_sbom_sha
        man_p.write_text(json.dumps(man_obj, indent=2) + "\n", encoding="utf-8")
        recompute_sha256sums(d12)
        expect_fail(verify_args(d12, pki, head_sha), "SBOM_ARCHIVE_DIGEST_MISMATCH", "12:sbom_archive_digest_mismatch")
        passed += 1

        # 13. Missing Rekor transparency-log evidence rejected
        d13 = tmp / "t13_missing_rekor"
        shutil.copytree(base_dir, d13)
        bp = d13 / "release-manifest.json.sigstore.json"
        bdata = json.loads(bp.read_text(encoding="utf-8"))
        bdata["verificationMaterial"]["tlogEntries"] = []
        bp.write_text(json.dumps(bdata, indent=2), encoding="utf-8")
        expect_fail(verify_args(d13, pki, head_sha), "MISSING_REKOR_EVIDENCE", "13:missing_rekor_evidence")
        passed += 1

        # 14. Invalid Rekor RFC 6962 inclusion proof & tampered checkpoint signature rejected
        d14a = tmp / "t14a_bad_merkle"
        shutil.copytree(base_dir, d14a)
        bp = d14a / "release-manifest.json.sigstore.json"
        bdata = json.loads(bp.read_text(encoding="utf-8"))
        orig_h = bytearray(base64.b64decode(bdata["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["hashes"][0]))
        orig_h[0] ^= 0xFF
        bdata["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["hashes"][0] = base64.b64encode(bytes(orig_h)).decode("ascii")
        bp.write_text(json.dumps(bdata, indent=2), encoding="utf-8")
        expect_fail(verify_args(d14a, pki, head_sha), "INVALID_REKOR_INCLUSION_PROOF", "14a:tampered_merkle_proof")

        d14b = tmp / "t14b_bad_cp_sig"
        shutil.copytree(base_dir, d14b)
        bp = d14b / "release-manifest.json.sigstore.json"
        bdata = json.loads(bp.read_text(encoding="utf-8"))
        env_txt = bdata["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["checkpoint"]["envelope"]
        body_part, sig_part = env_txt.split("\n\n", 1)
        toks = sig_part.strip().split()
        raw_cp_sig = bytearray(base64.b64decode(toks[-1]))
        raw_cp_sig[0] ^= 0xFF
        toks[-1] = base64.b64encode(bytes(raw_cp_sig)).decode("ascii")
        bdata["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["checkpoint"]["envelope"] = f"{body_part}\n\n{' '.join(toks)}\n"
        bp.write_text(json.dumps(bdata, indent=2), encoding="utf-8")
        expect_fail(verify_args(d14b, pki, head_sha), "INVALID_REKOR_SIGNATURE", "14b:tampered_rekor_checkpoint_sig")
        passed += 1

        # 15. Expired / not-yet-valid certificate at Rekor integratedTime rejected
        d15 = tmp / "t15_expired_cert"
        shutil.copytree(base_dir, d15)
        for bf in d15.glob("*.sigstore.json"):
            bf.unlink()
        far_future = int(datetime.datetime.now(datetime.timezone.utc).timestamp()) + (10 * 86400)
        sign_release_dir_synthetically(d15, pki, integrated_time=far_future)
        expect_fail(verify_args(d15, pki, head_sha), "EXPIRED_OR_INVALID_CERTIFICATE", "15:expired_certificate")
        passed += 1

        # 16. Artifact substitution & partial-signing attack rejected
        d16a = tmp / "t16a_substitution"
        shutil.copytree(base_dir, d16a)
        # Copy valid bundle of license-inventory.json onto release-manifest.json.sigstore.json
        shutil.copyfile(
            d16a / "license-inventory.json.sigstore.json",
            d16a / "release-manifest.json.sigstore.json",
        )
        expect_fail(verify_args(d16a, pki, head_sha), "BUNDLE_ARTIFACT_DIGEST_MISMATCH", "16a:artifact_substitution")

        d16b = tmp / "t16b_partial_signing"
        shutil.copytree(base_dir, d16b)
        (d16b / "slsa-provenance.v1.json.sigstore.json").unlink()
        expect_fail(verify_args(d16b, pki, head_sha), "MISSING_SIGNATURE_BUNDLE", "16b:partial_signing_attack")
        passed += 1

        # 17. P5-13B-A5-R2 fail-closed quarantine assertions on real `.github/workflows/release.yml`
        import yaml

        rel_raw = (WF_DIR / "release.yml").read_text(encoding="utf-8")
        rel_wf = yaml.safe_load(rel_raw)
        triggers = rel_wf.get("on", rel_wf.get(True))
        # Negative assertions #1-#10 on active quarantined release.yml
        assert "pull_request" not in triggers
        assert "pull_request_target" not in triggers
        assert "workflow_run" not in triggers
        assert "push" not in triggers, "Automatic push/tag trigger must be removed under quarantine"
        assert set(triggers.keys()) == {"workflow_dispatch"}
        wd_inputs = triggers["workflow_dispatch"]["inputs"]
        assert "confirm_rekor_public_disclosure" not in wd_inputs
        assert wd_inputs["signing_mode"]["default"] == "dry-run-unsigned"
        assert wd_inputs["signing_mode"]["options"] == ["dry-run-unsigned"]
        assert "authorized-oidc-sign" not in rel_raw
        jobs = rel_wf["jobs"]
        assert not any("sign" in jn.lower() or "attest" in jn.lower() for jn in jobs)
        for jn, jcfg in jobs.items():
            jperms = jcfg.get("permissions") or {}
            assert jperms.get("id-token") != "write", f"{jn}: active id-token: write forbidden"
            assert jperms.get("attestations") != "write", f"{jn}: active attestations: write forbidden"
            assert jperms.get("contents") != "write", f"{jn}: active contents: write forbidden"
            assert jperms.get("packages") != "write", f"{jn}: active packages: write forbidden"
            assert "environment" not in jcfg, f"{jn}: environment declaration forbidden under quarantine"
            for st in jcfg.get("steps", []):
                uses = str(st.get("uses", ""))
                run_s = str(st.get("run", ""))
                assert "cosign-installer" not in uses
                assert "attest-build-provenance" not in uses
                assert "cosign sign-blob" not in run_s
                assert "--tlog-upload=true" not in run_s
                assert "--tlog-upload=false" not in run_s
                assert "--insecure-ignore-tlog" not in run_s
                assert "fulcio" not in run_s.lower()
        # Verify Buildx unverified path fails closed explicitly
        all_runs = "\n".join(str(st.get("run", "")) for j in jobs.values() for st in j.get("steps", []))
        assert "RUNNER_VERIFICATION_REQUIRED" in all_runs and "exit 1" in all_runs
        passed += 1

        # 18. Quarantine regression & preserved future signing policy tests against `validate_workflows.py`
        def assert_wf_mutation_rejected(mutator, label: str):
            wtmp = tmp / f"wf_{label}"
            shutil.copytree(WF_DIR, wtmp)
            mutator(wtmp)
            res = run(["python3", str(VALIDATE_WF_SCRIPT), "--workflows-dir", str(wtmp)], check=False)
            assert res.returncode != 0, f"[18:{label}] Expected validate_workflows.py to reject mutation!"

        # 18a: id-token: write injected into ordinary CI job
        def mut_ci_oidc(wdir: Path):
            p = wdir / "ci.yml"
            p.write_text(p.read_text(encoding="utf-8").replace("      contents: read\n", "      contents: read\n      id-token: write\n", 1), encoding="utf-8")

        assert_wf_mutation_rejected(mut_ci_oidc, "ci_oidc_leak")

        # 18b: contents: write injected into release.yml candidate job
        def mut_rel_contents_write(wdir: Path):
            p = wdir / "release.yml"
            p.write_text(p.read_text(encoding="utf-8").replace("      contents: read\n", "      contents: write\n", 1), encoding="utf-8")

        assert_wf_mutation_rejected(mut_rel_contents_write, "release_contents_write")

        # 18c: long-lived COSIGN_PRIVATE_KEY introduced into release.yml
        def mut_long_lived_key(wdir: Path):
            p = wdir / "release.yml"
            p.write_text(p.read_text(encoding="utf-8") + "\n# COSIGN_PRIVATE_KEY: ${{ secrets.COSIGN_PRIVATE_KEY }}\n", encoding="utf-8")

        assert_wf_mutation_rejected(mut_long_lived_key, "long_lived_cosign_key")

        # 18d: disabling Rekor upload (--tlog-upload=false) or --insecure-ignore-tlog
        def mut_disable_rekor(wdir: Path):
            p = wdir / "release.yml"
            p.write_text(p.read_text(encoding="utf-8") + "\n      - run: cosign sign-blob --tlog-upload=false foo\n", encoding="utf-8")

        assert_wf_mutation_rejected(mut_disable_rekor, "disable_rekor_tlog")

        # 18e: automatic tag push trigger re-introduced to release.yml
        def mut_tag_push_release(wdir: Path):
            p = wdir / "release.yml"
            p.write_text(
                p.read_text(encoding="utf-8").replace(
                    "  workflow_dispatch:",
                    "  push:\n    tags:\n      - 'v[0-9]+.[0-9]+.[0-9]+*'\n  workflow_dispatch:",
                ),
                encoding="utf-8",
            )

        assert_wf_mutation_rejected(mut_tag_push_release, "tag_push_release")

        # 18f: workflow_run auto-release trigger added
        def mut_workflow_run_release(wdir: Path):
            p = wdir / "release.yml"
            p.write_text(p.read_text(encoding="utf-8").replace("  workflow_dispatch:", "  workflow_run:\n    workflows: [CI]\n    types: [completed]\n  workflow_dispatch:"), encoding="utf-8")

        assert_wf_mutation_rejected(mut_workflow_run_release, "workflow_run_auto_release")

        # 18g: active cosign sign-blob / --tlog-upload=true / Fulcio / attest-build-provenance re-introduced
        assert_wf_mutation_rejected(
            lambda w: (w / "release.yml").write_text(
                (w / "release.yml").read_text(encoding="utf-8") + "\n      - run: cosign sign-blob --yes --tlog-upload=true artifact.bin\n",
                encoding="utf-8",
            ),
            "active_cosign_sign_blob",
        )
        assert_wf_mutation_rejected(
            lambda w: (w / "release.yml").write_text(
                (w / "release.yml").read_text(encoding="utf-8") + "\n      - uses: actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8\n",
                encoding="utf-8",
            ),
            "active_attest_build_provenance",
        )
        assert_wf_mutation_rejected(
            lambda w: (w / "release.yml").write_text(
                (w / "release.yml").read_text(encoding="utf-8").replace(
                    "      contents: read\n",
                    "      contents: read\n      attestations: write\n",
                    1,
                ),
                encoding="utf-8",
            ),
            "active_attestations_write",
        )
        assert_wf_mutation_rejected(
            lambda w: (w / "release.yml").write_text(
                (w / "release.yml").read_text(encoding="utf-8").replace(
                    "          - 'dry-run-unsigned'",
                    "          - 'dry-run-unsigned'\n          - 'authorized-oidc-sign'",
                ),
                encoding="utf-8",
            ),
            "manual_signing_option_reintroduced",
        )
        passed += 1

        print(
            f"SYNTHETIC_RELEASE_SIGNING_SECURITY_TESTS_PASSED: checks={passed}/18, "
            f"mode=SYNTHETIC_OFFLINE_ONLY, real_sigstore_or_rekor_called=false"
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
