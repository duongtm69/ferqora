#!/usr/bin/env python3
"""
FERQORA P5-11B Independent Adversarial Cryptographic, Archive & Workflow Security Suite
(`tests/contract/test_release_signing_adversarial.py`).

CLASSIFICATION: INDEPENDENT_LOCAL_ADVERSARIAL_AND_SYNTHETIC_TESTS ONLY.
- Does NOT perform real GitHub Actions OIDC signing, real Sigstore Fulcio signing,
  real Rekor publication, or any network call.
- Independently cross-checks RFC 6962 Merkle proofs across 153 tree/index vectors +
  overflow/edge attacks, X.509 DER security invariants, Rekor hashedrekord bypass
  attempts, tar.gz extraction safety (traversal/symlinks/duplicates/bombs/.env),
  stray-file/symlink injection, optional-field deletion bypasses, and workflow
  self-authorization/publication regressions.
"""
import base64
import datetime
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

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import verify_release_bundle as vrb  # noqa: E402

GEN_SCRIPT = ROOT / "scripts" / "generate_release_artifacts.py"
VERIFY_SCRIPT = ROOT / "scripts" / "verify-release-artifacts.sh"
VALIDATE_WF_SCRIPT = ROOT / "scripts" / "validate_workflows.py"
WF_DIR = ROOT / ".github" / "workflows"

REPO = "example-org/ferqora"
WF_PATH = ".github/workflows/release.yml"
VERSION = "v0.5.11-rc.2-adv"
TAG_REF = f"refs/tags/{VERSION}"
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


def expect_fail(cmd: list[str], expected_code: str, label: str) -> None:
    res = run(cmd, check=False)
    assert res.returncode != 0, f"[{label}] Expected failure ({expected_code}), succeeded!\nSTDOUT: {res.stdout}"
    assert expected_code in res.stderr, f"[{label}] Expected '{expected_code}' in stderr, got:\n{res.stderr}"


# =============================================================================
# Independent RFC 6962 Reference Implementation (RFC 6962 Section 2.1.1)
# =============================================================================
def ref_rfc6962_mth(entries: list[bytes]) -> bytes:
    n = len(entries)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return hashlib.sha256(b"\x00" + entries[0]).digest()
    k = 1 << ((n - 1).bit_length() - 1)
    return hashlib.sha256(b"\x01" + ref_rfc6962_mth(entries[:k]) + ref_rfc6962_mth(entries[k:])).digest()


def ref_rfc6962_path(m: int, entries: list[bytes]) -> list[bytes]:
    n = len(entries)
    if n <= 1:
        return []
    k = 1 << ((n - 1).bit_length() - 1)
    if m < k:
        return ref_rfc6962_path(m, entries[:k]) + [ref_rfc6962_mth(entries[k:])]
    return ref_rfc6962_path(m - k, entries[k:]) + [ref_rfc6962_mth(entries[:k])]


def assert_merkle_raises(leaf: bytes, idx: int, size: int, hashes_b64: list, root_hex: str, label: str) -> None:
    try:
        vrb.verify_rfc6962_inclusion_proof(leaf, idx, size, hashes_b64, root_hex)
    except SystemExit as exc:
        assert exc.code != 0, f"[{label}] Expected non-zero exit"
        return
    raise AssertionError(f"[{label}] Expected verify_rfc6962_inclusion_proof to fail closed!")


def test_rfc6962_exhaustive_and_adversarial() -> int:
    checks = 0

    # ADV-01: Exhaustive independent cross-check for ALL tree sizes 1..17 and ALL leaf indices (153 vectors)
    vector_count = 0
    for tree_size in range(1, 18):
        leaves = [f"independent-vector-size-{tree_size}-leaf-{i}".encode("utf-8") for i in range(tree_size)]
        root = ref_rfc6962_mth(leaves)
        root_hex = root.hex()
        for idx in range(tree_size):
            path = ref_rfc6962_path(idx, leaves)
            path_b64 = [base64.b64encode(h).decode("ascii") for h in path]
            vrb.verify_rfc6962_inclusion_proof(leaves[idx], idx, tree_size, path_b64, root_hex)
            vector_count += 1
    assert vector_count == 153
    checks += 1

    # ADV-02: Domain separation (0x00 leaf vs 0x01 interior node second-preimage resistance)
    l0, l1 = b"leaf-a", b"leaf-b"
    h0 = hashlib.sha256(b"\x00" + l0).digest()
    h1 = hashlib.sha256(b"\x00" + l1).digest()
    root_2 = hashlib.sha256(b"\x01" + h0 + h1).digest()
    # Passing raw concatenation (h0 + h1) as a single leaf MUST NOT match root_2
    assert_merkle_raises(h0 + h1, 0, 1, [], root_2.hex(), "ADV-02:second_preimage_domain_sep")
    checks += 1

    # ADV-03: Swapped sibling order rejected (non-power-of-two tree_size=7, idx=2)
    leaves7 = [f"leaf-{i}".encode("utf-8") for i in range(7)]
    root7 = ref_rfc6962_mth(leaves7).hex()
    p7 = [base64.b64encode(h).decode("ascii") for h in ref_rfc6962_path(2, leaves7)]
    assert len(p7) == 3
    assert_merkle_raises(leaves7[2], 2, 7, [p7[1], p7[0], p7[2]], root7, "ADV-03:swapped_siblings")
    checks += 1

    # ADV-04: Missing sibling hash (truncated proof) & excess sibling hash rejected
    assert_merkle_raises(leaves7[2], 2, 7, p7[:-1], root7, "ADV-04a:missing_sibling")
    extra_hash = base64.b64encode(b"\x11" * 32).decode("ascii")
    assert_merkle_raises(leaves7[2], 2, 7, p7 + [extra_hash], root7, "ADV-04b:excess_sibling")
    # Single-leaf tree with non-empty proof rejected
    root1 = ref_rfc6962_mth([b"only"]).hex()
    assert_merkle_raises(b"only", 0, 1, [extra_hash], root1, "ADV-04c:single_leaf_nonempty_proof")
    checks += 1

    # ADV-05: Out-of-bounds index/size, wrong size, wrong index rejected
    assert_merkle_raises(leaves7[2], -1, 7, p7, root7, "ADV-05a:negative_index")
    assert_merkle_raises(leaves7[2], 7, 7, p7, root7, "ADV-05b:index_eq_size")
    assert_merkle_raises(leaves7[2], 0, 0, [], root7, "ADV-05c:zero_size")
    assert_merkle_raises(leaves7[2], 3, 7, p7, root7, "ADV-05d:wrong_index")
    # Crossing a structural boundary (idx=6 in size=7 vs size=8, or idx=2 in size=7 vs size=9) fails Merkle height/direction
    p7_idx6 = [base64.b64encode(h).decode("ascii") for h in ref_rfc6962_path(6, leaves7)]
    assert_merkle_raises(leaves7[6], 6, 8, p7_idx6, root7, "ADV-05e:wrong_size_right_edge")
    assert_merkle_raises(leaves7[2], 2, 9, p7, root7, "ADV-05f:wrong_size_height_change")
    checks += 1

    # ADV-06: Integer overflow, booleans, oversized proof/leaf, malformed base64 & short hash rejected
    assert_merkle_raises(b"x", True, 2, [extra_hash], root7, "ADV-06a:bool_index")
    assert_merkle_raises(b"x", 0, True, [], root1, "ADV-06b:bool_size")
    assert_merkle_raises(b"x", 0, 1 << 63, [extra_hash], root7, "ADV-06c:int64_overflow")
    assert_merkle_raises(b"x", 0, 100, [extra_hash] * 65, root7, "ADV-06d:excessive_proof_height")
    assert_merkle_raises(b"A" * (1024 * 1024 + 1), 0, 1, [], root1, "ADV-06e:oversized_leaf")
    assert_merkle_raises(leaves7[2], 2, 7, ["!!!not-base64!!!"] + p7[1:], root7, "ADV-06f:bad_base64")
    short_hash = base64.b64encode(b"\x22" * 16).decode("ascii")
    assert_merkle_raises(leaves7[2], 2, 7, [short_hash] + p7[1:], root7, "ADV-06g:short_sibling_hash")
    checks += 1

    return checks


def make_pki(pki_dir: Path, cn: str = "Synthetic CA") -> dict:
    pki_dir.mkdir(parents=True, exist_ok=True)
    ca_key, ca_pem = pki_dir / "ca.key", pki_dir / "ca.pem"
    rk_key, rk_pub = pki_dir / "rk.key", pki_dir / "rk.pub"
    run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ca_key)])
    run(["openssl", "req", "-x509", "-new", "-key", str(ca_key), "-subj", f"/CN={cn}", "-days", "365", "-out", str(ca_pem)])
    run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(rk_key)])
    run(["openssl", "pkey", "-in", str(rk_key), "-pubout", "-out", str(rk_pub)])
    tr = pki_dir / "trust-root.json"
    tr.write_text(
        json.dumps(
            {
                "syntheticTestOnly": True,
                "fulcioCaPem": ca_pem.read_text(encoding="utf-8"),
                "rekorPublicKeyPem": rk_pub.read_text(encoding="utf-8"),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return {"ca_key": ca_key, "ca_pem": ca_pem, "rekor_key": rk_key, "rekor_pub": rk_pub, "trust_root": tr}


def sign_with_custom_cert(
    dist_dir: Path,
    signer_pki: dict,
    rekor_pki: dict,
    ext_text: str,
    subj: str = "/CN=Synthetic Leaf",
    integrated_time: int | None = None,
    rekord_mutator=None,
    bundle_mutator=None,
    cp_origin: str = "synthetic-rekor.ferqora.local - test-only",
) -> None:
    work = dist_dir / "_adv_work"
    work.mkdir(exist_ok=True)
    try:
        lk, lcsr, lpem = work / "l.key", work / "l.csr", work / "l.pem"
        (work / "ext.cnf").write_text(ext_text, encoding="utf-8")
        run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(lk)])
        run(["openssl", "req", "-new", "-key", str(lk), "-subj", subj, "-out", str(lcsr)])
        run(
            [
                "openssl",
                "x509",
                "-req",
                "-in",
                str(lcsr),
                "-CA",
                str(signer_pki["ca_pem"]),
                "-CAkey",
                str(signer_pki["ca_key"]),
                "-CAcreateserial",
                "-days",
                "1",
                "-extfile",
                str(work / "ext.cnf"),
                "-out",
                str(lpem),
            ]
        )
        cert_der = subprocess.check_output(["openssl", "x509", "-in", str(lpem), "-outform", "DER"])
        cert_b64 = base64.b64encode(cert_der).decode("ascii")
        cert_pem_b64 = base64.b64encode(lpem.read_bytes()).decode("ascii")
        if integrated_time is None:
            integrated_time = int(datetime.datetime.now(datetime.timezone.utc).timestamp()) + 10

        arc = next(dist_dir.glob("ferqora-*-community.tar.gz"))
        targets = [
            arc,
            dist_dir / "sbom-cyclonedx-1.5.json",
            dist_dir / "license-inventory.json",
            dist_dir / "release-manifest.json",
            dist_dir / "slsa-provenance.v1.json",
            dist_dir / "SHA256SUMS.txt",
        ]
        sigs_b64, digests, canon_bodies = [], [], []
        for t in targets:
            so = work / f"{t.name}.sig"
            run(["openssl", "dgst", "-sha256", "-sign", str(lk), "-out", str(so), str(t)])
            sb = base64.b64encode(so.read_bytes()).decode("ascii")
            dh = sha256_file(t)
            sigs_b64.append(sb)
            digests.append(dh)
            rekord = {
                "apiVersion": "0.0.1",
                "kind": "hashedrekord",
                "spec": {
                    "data": {"hash": {"algorithm": "sha256", "value": dh}},
                    "signature": {"content": sb, "publicKey": {"content": cert_pem_b64}},
                },
            }
            if rekord_mutator:
                rekord = rekord_mutator(t.name, rekord)
            canon_bodies.append(json.dumps(rekord, separators=(",", ":"), sort_keys=True).encode("utf-8"))

        root = ref_rfc6962_mth(canon_bodies)
        root_b64 = base64.b64encode(root).decode("ascii")
        cp_body = f"{cp_origin}\n{len(targets)}\n{root_b64}\n"
        (work / "cp.b").write_text(cp_body, encoding="utf-8")
        run(["openssl", "dgst", "-sha256", "-sign", str(rekor_pki["rekor_key"]), "-out", str(work / "cp.s"), str(work / "cp.b")])
        cp_sig_b64 = base64.b64encode((work / "cp.s").read_bytes()).decode("ascii")
        cp_env = f"{cp_body}\n— {cp_origin} {cp_sig_b64}\n"

        for idx, t in enumerate(targets):
            proof = ref_rfc6962_path(idx, canon_bodies)
            bundle = {
                "syntheticTestOnly": True,
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial": {
                    "certificate": {"rawBytes": cert_b64},
                    "tlogEntries": [
                        {
                            "logIndex": str(idx),
                            "logId": {"keyId": base64.b64encode(hashlib.sha256(b"adv").digest()).decode("ascii")},
                            "kindVersion": {"kind": "hashedrekord", "version": "0.0.1"},
                            "integratedTime": str(integrated_time),
                            "inclusionPromise": {"signedEntryTimestamp": cp_sig_b64},
                            "inclusionProof": {
                                "logIndex": str(idx),
                                "rootHash": root_b64,
                                "treeSize": str(len(targets)),
                                "hashes": [base64.b64encode(h).decode("ascii") for h in proof],
                                "checkpoint": {"envelope": cp_env},
                            },
                            "canonicalizedBody": base64.b64encode(canon_bodies[idx]).decode("ascii"),
                        }
                    ],
                },
                "messageSignature": {
                    "messageDigest": {"algorithm": "SHA2_256", "digest": base64.b64encode(bytes.fromhex(digests[idx])).decode("ascii")},
                    "signature": sigs_b64[idx],
                },
            }
            if bundle_mutator:
                bundle = bundle_mutator(t.name, bundle)
            (dist_dir / f"{t.name}.sigstore.json").write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
    finally:
        shutil.rmtree(work, ignore_errors=True)


GOOD_EXT = f"""basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=codeSigning
subjectAltName=URI:{CERT_IDENTITY}
1.3.6.1.4.1.57264.1.1=ASN1:UTF8String:{OIDC_ISSUER}
1.3.6.1.4.1.57264.1.5=ASN1:UTF8String:{REPO}
1.3.6.1.4.1.57264.1.6=ASN1:UTF8String:{TAG_REF}
"""


def vcmd(dist_dir: Path, pki: dict | None, head_sha: str, unsigned: bool = False) -> list[str]:
    cmd = [
        "bash",
        str(VERIFY_SCRIPT),
        "--dir",
        str(dist_dir),
        "--expected-repository",
        REPO,
        "--expected-workflow",
        WF_PATH,
        "--expected-commit",
        head_sha,
        "--expected-builder-id",
        BUILDER_ID,
    ]
    if unsigned:
        cmd.append("--allow-unsigned-local")
    else:
        cmd += ["--certificate-identity", CERT_IDENTITY, "--certificate-oidc-issuer", OIDC_ISSUER]
        if pki is not None:
            cmd += ["--synthetic-trust-root", str(pki["trust_root"])]
    return cmd


def rebuild_unsigned_with_custom_archive(base_unsigned: Path, dst: Path, tar_builder) -> None:
    """Rebuilds an otherwise-coherent unsigned release dir with an adversarial tar.gz to isolate archive checks."""
    shutil.copytree(base_unsigned, dst)
    arc = next(dst.glob("ferqora-*-community.tar.gz"))
    tar_builder(arc)
    new_arc_sha = sha256_file(arc)

    # Propagate new archive digest through SBOM -> Manifest -> Provenance -> SHA256SUMS
    sbom_p = dst / "sbom-cyclonedx-1.5.json"
    sbom = json.loads(sbom_p.read_text(encoding="utf-8"))
    sbom["metadata"]["component"]["hashes"][0]["content"] = new_arc_sha
    for p in sbom["metadata"]["properties"]:
        if p["name"] == "ferqora:archive_sha256":
            p["value"] = new_arc_sha
    sbom_p.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    new_sbom_sha = sha256_file(sbom_p)

    man_p = dst / "release-manifest.json"
    man = json.loads(man_p.read_text(encoding="utf-8"))
    man["sbom_sha256"] = new_sbom_sha
    for a in man["artifacts"]:
        if a["name"] == arc.name:
            a["sha256"] = new_arc_sha
        elif a["name"] == sbom_p.name:
            a["sha256"] = new_sbom_sha
    man_p.write_text(json.dumps(man, indent=2) + "\n", encoding="utf-8")
    new_man_sha = sha256_file(man_p)

    prov_p = dst / "slsa-provenance.v1.json"
    prov = json.loads(prov_p.read_text(encoding="utf-8"))
    for s in prov["subject"]:
        if s["name"] == arc.name:
            s["digest"]["sha256"] = new_arc_sha
        elif s["name"] == sbom_p.name:
            s["digest"]["sha256"] = new_sbom_sha
        elif s["name"] == man_p.name:
            s["digest"]["sha256"] = new_man_sha
    prov_p.write_text(json.dumps(prov, indent=2) + "\n", encoding="utf-8")

    canon = sorted(p for p in dst.iterdir() if p.is_file() and p.name != "SHA256SUMS.txt")
    (dst / "SHA256SUMS.txt").write_text(
        "\n".join(f"{sha256_file(p)}  {p.name}" for p in canon) + "\n", encoding="utf-8"
    )


def main() -> None:
    head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    total_checks = 0
    tmp = Path(tempfile.mkdtemp(prefix="ferqora_p511b_adv_"))
    try:
        # 1. RFC 6962 Exhaustive & Edge-Case Tests (ADV-01..06)
        total_checks += test_rfc6962_exhaustive_and_adversarial()

        pki = make_pki(tmp / "pki_trusted", "Trusted Synthetic CA")
        evil_pki = make_pki(tmp / "pki_evil", "Untrusted Attacker CA")

        base_unsigned = tmp / "base_unsigned"
        run(
            [
                "python3",
                str(GEN_SCRIPT),
                "--version",
                VERSION,
                "--out-dir",
                str(base_unsigned),
                "--repository",
                REPO,
                "--git-ref",
                TAG_REF,
                "--workflow-path",
                WF_PATH,
                "--workflow-ref",
                f"{REPO}/{WF_PATH}@{TAG_REF}",
                "--run-id",
                "555000999",
                "--builder-id",
                BUILDER_ID,
                "--skip-report-summary",
            ]
        )

        # ADV-07: Acyclic DAG verification (no self-referential hashes)
        man = json.loads((base_unsigned / "release-manifest.json").read_text(encoding="utf-8"))
        prov = json.loads((base_unsigned / "slsa-provenance.v1.json").read_text(encoding="utf-8"))
        man_names = {a["name"] for a in man["artifacts"]}
        prov_names = {s["name"] for s in prov["subject"]}
        assert "release-manifest.json" not in man_names
        assert "slsa-provenance.v1.json" not in man_names
        assert "slsa-provenance.v1.json" not in prov_names
        assert "SHA256SUMS.txt" not in prov_names
        assert "release-manifest.json" in prov_names
        total_checks += 1

        # ADV-08: Untrusted CA certificate rejected
        d8 = tmp / "adv08_untrusted_ca"
        shutil.copytree(base_unsigned, d8)
        sign_with_custom_cert(d8, evil_pki, pki, GOOD_EXT)
        expect_fail(vcmd(d8, pki, head_sha), "EXPIRED_OR_INVALID_CERTIFICATE", "ADV-08:untrusted_ca")
        total_checks += 1

        # ADV-09: Certificate with CA:TRUE rejected
        d9 = tmp / "adv09_ca_true"
        shutil.copytree(base_unsigned, d9)
        sign_with_custom_cert(d9, pki, pki, GOOD_EXT.replace("CA:FALSE", "CA:TRUE"))
        expect_fail(vcmd(d9, pki, head_sha), "EXPIRED_OR_INVALID_CERTIFICATE", "ADV-09:ca_true_leaf")
        total_checks += 1

        # ADV-10: Certificate missing Code Signing EKU rejected
        d10 = tmp / "adv10_no_eku"
        shutil.copytree(base_unsigned, d10)
        sign_with_custom_cert(d10, pki, pki, GOOD_EXT.replace("extendedKeyUsage=codeSigning\n", ""))
        expect_fail(vcmd(d10, pki, head_sha), "EXPIRED_OR_INVALID_CERTIFICATE", "ADV-10:missing_code_signing_eku")
        total_checks += 1

        # ADV-11: Certificate notBefore AFTER integratedTime (not-yet-valid cert) rejected
        d11 = tmp / "adv11_before_not_before"
        shutil.copytree(base_unsigned, d11)
        past_ts = int(datetime.datetime.now(datetime.timezone.utc).timestamp()) - 3600
        sign_with_custom_cert(d11, pki, pki, GOOD_EXT, integrated_time=past_ts)
        expect_fail(vcmd(d11, pki, head_sha), "EXPIRED_OR_INVALID_CERTIFICATE", "ADV-11:before_not_before")
        total_checks += 1

        # ADV-12: SAN URI spoofing via CRL Distribution Point extension (no SAN URI extension) rejected by DER parser
        d12 = tmp / "adv12_san_spoof"
        shutil.copytree(base_unsigned, d12)
        spoof_ext = GOOD_EXT.replace(
            f"subjectAltName=URI:{CERT_IDENTITY}\n",
            f"crlDistributionPoints=URI:{CERT_IDENTITY}\n",
        )
        sign_with_custom_cert(d12, pki, pki, spoof_ext)
        expect_fail(vcmd(d12, pki, head_sha), "CERT_IDENTITY_MISMATCH", "ADV-12:san_uri_crl_spoof")
        total_checks += 1

        # ADV-13: Fulcio Repository OID stripping rejected
        d13 = tmp / "adv13_strip_repo_oid"
        shutil.copytree(base_unsigned, d13)
        no_repo_ext = GOOD_EXT.replace(f"1.3.6.1.4.1.57264.1.5=ASN1:UTF8String:{REPO}\n", "")
        sign_with_custom_cert(d13, pki, pki, no_repo_ext)
        expect_fail(vcmd(d13, pki, head_sha), "CERT_REPOSITORY_MISMATCH", "ADV-13:strip_repo_oid")
        total_checks += 1

        # ADV-14: Rekor hashedrekord null-hash & signature-mismatch bypass attempts rejected (VULN-01)
        d14a = tmp / "adv14a_null_rekord_hash"
        shutil.copytree(base_unsigned, d14a)

        def drop_hash(fname, rec):
            if fname == "release-manifest.json":
                del rec["spec"]["data"]["hash"]["value"]
            return rec

        sign_with_custom_cert(d14a, pki, pki, GOOD_EXT, rekord_mutator=drop_hash)
        expect_fail(vcmd(d14a, pki, head_sha), "REKOR_ENTRY_DIGEST_MISMATCH", "ADV-14a:null_rekord_hash")

        d14b = tmp / "adv14b_rekord_sig_mismatch"
        shutil.copytree(base_unsigned, d14b)

        def wrong_rekord_sig(fname, rec):
            if fname == "release-manifest.json":
                rec["spec"]["signature"]["content"] = base64.b64encode(b"forged-rekord-sig").decode("ascii")
            return rec

        sign_with_custom_cert(d14b, pki, pki, GOOD_EXT, rekord_mutator=wrong_rekord_sig)
        expect_fail(vcmd(d14b, pki, head_sha), "REKOR_ENTRY_SIGNATURE_MISMATCH", "ADV-14b:rekord_sig_mismatch")
        total_checks += 1

        # ADV-15: Synthetic-flag stripping attack in real mode rejected (VULN-06)
        d15 = tmp / "adv15_strip_synthetic_flag"
        shutil.copytree(base_unsigned, d15)

        def strip_flag(fname, b):
            b.pop("syntheticTestOnly", None)
            return b

        sign_with_custom_cert(d15, pki, pki, GOOD_EXT, bundle_mutator=strip_flag)
        expect_fail(vcmd(d15, None, head_sha), "SYNTHETIC_BUNDLE_REJECTED_IN_REAL_MODE", "ADV-15:strip_synthetic_flag")
        total_checks += 1

        # ADV-16: Archive path traversal rejected
        d16 = tmp / "adv16_tar_traversal"

        def tar_traversal(arc_path: Path):
            with tarfile.open(arc_path, "w:gz") as tf:
                ti = tarfile.TarInfo(name=f"ferqora-{VERSION}/../../etc/evil")
                ti.size = 4
                tf.addfile(ti, io.BytesIO(b"evil"))

        rebuild_unsigned_with_custom_archive(base_unsigned, d16, tar_traversal)
        expect_fail(vcmd(d16, None, head_sha, unsigned=True), "UNSAFE_ARCHIVE_PATH", "ADV-16:archive_traversal")
        total_checks += 1

        # ADV-17: Archive absolute path rejected
        d17 = tmp / "adv17_tar_abs"

        def tar_abs(arc_path: Path):
            with tarfile.open(arc_path, "w:gz") as tf:
                ti = tarfile.TarInfo(name="/etc/passwd")
                ti.size = 4
                tf.addfile(ti, io.BytesIO(b"root"))

        rebuild_unsigned_with_custom_archive(base_unsigned, d17, tar_abs)
        expect_fail(vcmd(d17, None, head_sha, unsigned=True), "UNSAFE_ARCHIVE_PATH", "ADV-17:archive_abs_path")
        total_checks += 1

        # ADV-18: Archive symlink & hardlink rejected
        d18 = tmp / "adv18_tar_symlink"

        def tar_symlink(arc_path: Path):
            with tarfile.open(arc_path, "w:gz") as tf:
                ti = tarfile.TarInfo(name=f"ferqora-{VERSION}/evil-link")
                ti.type = tarfile.SYMTYPE
                ti.linkname = "/etc/shadow"
                tf.addfile(ti)

        rebuild_unsigned_with_custom_archive(base_unsigned, d18, tar_symlink)
        expect_fail(vcmd(d18, None, head_sha, unsigned=True), "UNSAFE_ARCHIVE_LINK", "ADV-18:archive_symlink")
        total_checks += 1

        # ADV-19: Archive duplicate member path rejected
        d19 = tmp / "adv19_tar_dup"

        def tar_dup(arc_path: Path):
            with tarfile.open(arc_path, "w:gz") as tf:
                for payload in (b"good", b"evil"):
                    ti = tarfile.TarInfo(name=f"ferqora-{VERSION}/LICENSE")
                    ti.size = len(payload)
                    tf.addfile(ti, io.BytesIO(payload))

        rebuild_unsigned_with_custom_archive(base_unsigned, d19, tar_dup)
        expect_fail(vcmd(d19, None, head_sha, unsigned=True), "UNSAFE_ARCHIVE_DUPLICATE_PATH", "ADV-19:archive_dup_path")
        total_checks += 1

        # ADV-20: Archive forbidden .env secret file rejected
        d20 = tmp / "adv20_tar_env"

        def tar_env(arc_path: Path):
            with tarfile.open(arc_path, "w:gz") as tf:
                ti = tarfile.TarInfo(name=f"ferqora-{VERSION}/.env")
                ti.size = 9
                tf.addfile(ti, io.BytesIO(b"SECRET=1\n"))

        rebuild_unsigned_with_custom_archive(base_unsigned, d20, tar_env)
        expect_fail(vcmd(d20, None, head_sha, unsigned=True), "UNSAFE_ARCHIVE_FORBIDDEN_FILE", "ADV-20:archive_dotenv")
        total_checks += 1

        # ADV-21: Archive bomb (high compression-ratio zeros exceeding bomb threshold) rejected
        d21 = tmp / "adv21_tar_bomb"

        def tar_bomb(arc_path: Path):
            # 16 MiB of zeros compresses to ~16 KiB (> 1000x ratio, well over 200x bomb limit)
            zeros = b"\x00" * (16 * 1024 * 1024)
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as tf:
                ti = tarfile.TarInfo(name=f"ferqora-{VERSION}/bomb.bin")
                ti.size = len(zeros)
                tf.addfile(ti, io.BytesIO(zeros))
            with arc_path.open("wb") as out_f:
                with gzip.GzipFile(filename="", mode="wb", fileobj=out_f, mtime=0) as gz:
                    gz.write(buf.getvalue())

        rebuild_unsigned_with_custom_archive(base_unsigned, d21, tar_bomb)
        expect_fail(vcmd(d21, None, head_sha, unsigned=True), "UNSAFE_ARCHIVE_BOMB", "ADV-21:archive_bomb")
        total_checks += 1

        # ADV-22: Optional-field deletion bypasses blocked (VULN-04)
        d22a = tmp / "adv22a_del_manifest_repo"
        shutil.copytree(base_unsigned, d22a)
        mp = d22a / "release-manifest.json"
        mobj = json.loads(mp.read_text(encoding="utf-8"))
        del mobj["repository"]
        mp.write_text(json.dumps(mobj, indent=2) + "\n", encoding="utf-8")
        canon = sorted(p for p in d22a.iterdir() if p.is_file() and p.name != "SHA256SUMS.txt")
        (d22a / "SHA256SUMS.txt").write_text("\n".join(f"{sha256_file(p)}  {p.name}" for p in canon) + "\n", encoding="utf-8")
        expect_fail(vcmd(d22a, None, head_sha, unsigned=True), "INCOMPLETE_RELEASE_MANIFEST", "ADV-22a:del_manifest_repo")

        d22b = tmp / "adv22b_del_sbom_archive_hash"
        shutil.copytree(base_unsigned, d22b)
        sp = d22b / "sbom-cyclonedx-1.5.json"
        sobj = json.loads(sp.read_text(encoding="utf-8"))
        sobj["metadata"]["properties"] = [p for p in sobj["metadata"]["properties"] if p["name"] != "ferqora:archive_sha256"]
        sobj["metadata"]["component"].pop("hashes", None)
        sp.write_text(json.dumps(sobj, indent=2) + "\n", encoding="utf-8")
        new_s = sha256_file(sp)
        mp = d22b / "release-manifest.json"
        mobj = json.loads(mp.read_text(encoding="utf-8"))
        mobj["sbom_sha256"] = new_s
        for a in mobj["artifacts"]:
            if a["name"] == sp.name:
                a["sha256"] = new_s
        mp.write_text(json.dumps(mobj, indent=2) + "\n", encoding="utf-8")
        canon = sorted(p for p in d22b.iterdir() if p.is_file() and p.name != "SHA256SUMS.txt")
        (d22b / "SHA256SUMS.txt").write_text("\n".join(f"{sha256_file(p)}  {p.name}" for p in canon) + "\n", encoding="utf-8")
        expect_fail(vcmd(d22b, None, head_sha, unsigned=True), "SBOM_ARCHIVE_DIGEST_MISMATCH", "ADV-22b:del_sbom_binding")
        total_checks += 1

        # ADV-23: Stray unsigned artifact injection & symlink escape in dist-dir rejected (VULN-04/08)
        d23a = tmp / "adv23a_stray_unsigned"
        shutil.copytree(base_unsigned, d23a)
        sign_with_custom_cert(d23a, pki, pki, GOOD_EXT)
        (d23a / "evil-extra-payload.tar.gz").write_bytes(b"backdoor")
        expect_fail(vcmd(d23a, pki, head_sha), "UNEXPECTED_UNSIGNED_ARTIFACT", "ADV-23a:stray_unsigned_file")

        d23b = tmp / "adv23b_symlink_in_dir"
        shutil.copytree(base_unsigned, d23b)
        os.symlink("/etc/hosts", d23b / "sneaky.link")
        expect_fail(vcmd(d23b, None, head_sha, unsigned=True), "SYMLINK_FORBIDDEN_IN_RELEASE_DIR", "ADV-23b:symlink_in_dist_dir")
        total_checks += 1

        # ADV-24: Workflow quarantine & preserved future signing policy adversarial mutations
        import validate_workflows as vwf

        def assert_wf_rejected(mutator, label: str):
            wtmp = tmp / f"wf_{label}"
            shutil.copytree(WF_DIR, wtmp)
            mutator(wtmp)
            res = run(["python3", str(VALIDATE_WF_SCRIPT), "--workflows-dir", str(wtmp)], check=False)
            assert res.returncode != 0, f"[ADV-24:{label}] validate_workflows.py failed to reject mutation!"

        # Quarantine negative mutation tests (active workflow must fail closed on any signing/pub/tag re-entry)
        assert_wf_rejected(
            lambda w: (w / "release.yml").write_text(
                (w / "release.yml").read_text(encoding="utf-8").replace(
                    "    permissions:\n      contents: read\n",
                    "    environment:\n      name: release-signing\n    permissions:\n      contents: read\n",
                    1,
                ),
                encoding="utf-8",
            ),
            "quarantine_environment_auto_create",
        )
        assert_wf_rejected(
            lambda w: (w / "release.yml").write_text(
                (w / "release.yml").read_text(encoding="utf-8").replace("default: 'dry-run-unsigned'", "default: 'authorized-oidc-sign'"),
                encoding="utf-8",
            ),
            "self_authorize_default_signing",
        )
        assert_wf_rejected(
            lambda w: (w / "release.yml").write_text(
                (w / "release.yml").read_text(encoding="utf-8") + "\n      - run: gh release create v1.0.0\n",
                encoding="utf-8",
            ),
            "accidental_gh_release_create",
        )
        assert_wf_rejected(
            lambda w: (w / "release.yml").write_text(
                (w / "release.yml").read_text(encoding="utf-8") + "\n      - run: docker push ghcr.io/example-org/ferqora-api:v1\n",
                encoding="utf-8",
            ),
            "accidental_oci_docker_push",
        )
        assert_wf_rejected(
            lambda w: (w / "release.yml").write_text(
                (w / "release.yml").read_text(encoding="utf-8") + "\n      - run: cosign sign-blob --fulcio-url https://fulcio.sigstore.dev foo\n",
                encoding="utf-8",
            ),
            "quarantine_fulcio_invocation",
        )
        assert_wf_rejected(
            lambda w: (w / "release.yml").write_text(
                (w / "release.yml").read_text(encoding="utf-8").replace(
                    "    permissions:\n      contents: read\n    env:",
                    "    permissions:\n      contents: read\n      id-token: write\n    env:",
                    1,
                ),
                encoding="utf-8",
            ),
            "build_job_oidc_escalation",
        )
        assert_wf_rejected(
            lambda w: (w / "release.yml").write_text(
                (w / "release.yml").read_text(encoding="utf-8")
                + "\n  sign-and-provenance:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    permissions:\n      contents: read\n    steps:\n      - run: echo hi\n",
                encoding="utf-8",
            ),
            "quarantine_signing_job_reintroduced",
        )
        assert_wf_rejected(
            lambda w: (w / "release.yml").write_text(
                (w / "release.yml").read_text(encoding="utf-8").replace(
                    "    inputs:\n",
                    "    inputs:\n      confirm_rekor_public_disclosure:\n        required: false\n        default: ''\n",
                ),
                encoding="utf-8",
            ),
            "quarantine_rekor_input_reintroduced",
        )

        # Preserved future signing security policy invariants (P5-13B-A5-R3 hardened — all 11+ B4 mutations)
        def make_future_signing_job(**overrides):
            job = {
                "environment": {"name": "release-signing"},
                "if": (
                    "github.event_name == 'workflow_dispatch' && "
                    "github.ref == 'refs/heads/main' && "
                    "inputs.signing_mode == 'authorized-oidc-sign' && "
                    "inputs.confirm_rekor_public_disclosure == 'I_AUTHORIZE_PERMANENT_PUBLIC_REKOR_DISCLOSURE'"
                ),
                "permissions": {"contents": "read", "id-token": "write"},
                "steps": [
                    {"run": "cosign sign-blob --yes --tlog-upload=true --bundle a.sigstore.json a"},
                    {
                        "run": (
                            "bash scripts/verify-release-artifacts.sh "
                            "--certificate-identity x --certificate-oidc-issuer y "
                            "--expected-repository r --expected-workflow w "
                            "--expected-commit c --expected-builder-id b"
                        )
                    },
                ],
            }
            job.update(overrides)
            return job

        valid_future_triggers = {
            "workflow_dispatch": {
                "inputs": {
                    "signing_mode": {"default": "dry-run-unsigned"},
                    "confirm_rekor_public_disclosure": {"default": ""},
                }
            }
        }

        # Valid future signing job satisfies hardened policy AND explicitly separates declarative vs server protection
        future_verdict = vwf.validate_future_signing_job_policy(
            "future-release.yml",
            "sign-and-provenance",
            make_future_signing_job(),
            valid_future_triggers,
            top_permissions={},
        )
        assert future_verdict["ENVIRONMENT_DECLARATION"] == "STRUCTURALLY_VALID"
        assert future_verdict["ENVIRONMENT_SERVER_PROTECTION"] == "EXTERNAL_VERIFICATION_REQUIRED"

        def assert_future_policy_rejects(job_obj, triggers_obj, label: str, top_perms=None):
            try:
                vwf.validate_future_signing_job_policy(
                    "future-release.yml",
                    "sign-and-provenance",
                    job_obj,
                    triggers_obj,
                    top_permissions={} if top_perms is None else top_perms,
                )
            except AssertionError:
                return
            raise AssertionError(f"[ADV-24:future:{label}] validate_future_signing_job_policy failed to reject!")

        # B4-1: Missing id-token: write in future signer
        assert_future_policy_rejects(
            make_future_signing_job(permissions={"contents": "read"}),
            valid_future_triggers,
            "missing_id_token_write",
        )
        # B4-2: Top-level OIDC permission elevation
        assert_future_policy_rejects(
            make_future_signing_job(),
            valid_future_triggers,
            "top_level_oidc_elevation",
            top_perms={"id-token": "write"},
        )
        # B4-3: Missing or incorrect Protected Environment declaration
        assert_future_policy_rejects(
            make_future_signing_job(environment=None),
            valid_future_triggers,
            "missing_protected_env",
        )
        assert_future_policy_rejects(
            make_future_signing_job(environment={"name": "staging"}),
            valid_future_triggers,
            "wrong_protected_env",
        )
        # B4-4: Tag-trigger-only signing (both trigger & if branch)
        assert_future_policy_rejects(
            make_future_signing_job(
                **{
                    "if": "(github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')) || "
                    "(github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main' && "
                    "inputs.signing_mode == 'authorized-oidc-sign' && "
                    "inputs.confirm_rekor_public_disclosure == 'I_AUTHORIZE_PERMANENT_PUBLIC_REKOR_DISCLOSURE')"
                }
            ),
            {"push": {"tags": ["v[0-9]+.[0-9]+.[0-9]+*"]}, "workflow_dispatch": valid_future_triggers["workflow_dispatch"]},
            "tag_trigger_only_signing",
        )
        # B4-5: Fake / decorative confirmation string with no actual conditional equality enforcement
        assert_future_policy_rejects(
            make_future_signing_job(
                **{
                    "if": "github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main' && "
                    "inputs.signing_mode == 'authorized-oidc-sign' && "
                    "'I_AUTHORIZE_PERMANENT_PUBLIC_REKOR_DISCLOSURE' == 'I_AUTHORIZE_PERMANENT_PUBLIC_REKOR_DISCLOSURE'"
                }
            ),
            valid_future_triggers,
            "decorative_tautology_rekor_confirmation",
        )
        assert_future_policy_rejects(
            make_future_signing_job(
                **{
                    "if": "github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main' && "
                    "inputs.signing_mode == 'authorized-oidc-sign' && inputs.confirm_rekor_public_disclosure != ''"
                }
            ),
            valid_future_triggers,
            "non_equality_rekor_confirmation",
        )
        # B4-6: Arbitrary branch dispatch (missing pinned ref or broad startsWith)
        assert_future_policy_rejects(
            make_future_signing_job(
                **{
                    "if": "github.event_name == 'workflow_dispatch' && "
                    "inputs.signing_mode == 'authorized-oidc-sign' && "
                    "inputs.confirm_rekor_public_disclosure == 'I_AUTHORIZE_PERMANENT_PUBLIC_REKOR_DISCLOSURE'"
                }
            ),
            valid_future_triggers,
            "arbitrary_branch_dispatch_no_ref",
        )
        assert_future_policy_rejects(
            make_future_signing_job(
                **{
                    "if": "github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/feat/untrusted' && "
                    "inputs.signing_mode == 'authorized-oidc-sign' && "
                    "inputs.confirm_rekor_public_disclosure == 'I_AUTHORIZE_PERMANENT_PUBLIC_REKOR_DISCLOSURE'"
                }
            ),
            valid_future_triggers,
            "untrusted_branch_dispatch",
        )
        # B4-7: Signing without strict post-signature verification
        assert_future_policy_rejects(
            make_future_signing_job(
                steps=[
                    {"run": "cosign sign-blob --yes --tlog-upload=true --bundle a.sigstore.json a"},
                ]
            ),
            valid_future_triggers,
            "missing_post_sign_verification",
        )
        assert_future_policy_rejects(
            make_future_signing_job(
                steps=[
                    {"run": "cosign sign-blob --yes --tlog-upload=true --bundle a.sigstore.json a"},
                    {"run": "bash scripts/verify-release-artifacts.sh --allow-unsigned-local --certificate-identity x --certificate-oidc-issuer y --expected-repository r --expected-workflow w --expected-commit c --expected-builder-id b"},
                ]
            ),
            valid_future_triggers,
            "post_sign_unsigned_bypass",
        )
        # B4-8: --tlog-upload=false
        assert_future_policy_rejects(
            make_future_signing_job(
                steps=[
                    {"run": "cosign sign-blob --yes --tlog-upload=false --bundle a.sigstore.json a"},
                    {"run": "bash scripts/verify-release-artifacts.sh --certificate-identity x --certificate-oidc-issuer y --expected-repository r --expected-workflow w --expected-commit c --expected-builder-id b"},
                ]
            ),
            valid_future_triggers,
            "tlog_upload_false_forbidden",
        )
        # B4-9: --insecure-ignore-tlog
        assert_future_policy_rejects(
            make_future_signing_job(
                steps=[
                    {"run": "cosign sign-blob --yes --tlog-upload=true --insecure-ignore-tlog --bundle a.sigstore.json a"},
                    {"run": "bash scripts/verify-release-artifacts.sh --certificate-identity x --certificate-oidc-issuer y --expected-repository r --expected-workflow w --expected-commit c --expected-builder-id b"},
                ]
            ),
            valid_future_triggers,
            "insecure_ignore_tlog_forbidden",
        )
        # B4-10: Long-lived private signing key
        assert_future_policy_rejects(
            make_future_signing_job(
                env={"COSIGN_PRIVATE_KEY": "${{ secrets.COSIGN_PRIVATE_KEY }}"},
            ),
            valid_future_triggers,
            "long_lived_private_signing_key",
        )
        # B4-11: Signing job gaining release or OCI publication permissions
        assert_future_policy_rejects(
            make_future_signing_job(permissions={"contents": "write", "id-token": "write"}),
            valid_future_triggers,
            "signing_job_contents_write",
        )
        assert_future_policy_rejects(
            make_future_signing_job(permissions={"contents": "read", "id-token": "write", "packages": "write"}),
            valid_future_triggers,
            "signing_job_packages_write",
        )

        # P5-13B-A5-R4 isolated runner workflow adversarial tests (Section 8)
        # Executed when the internal R4 harness workflow is present (excluded in clean OSS distributions).
        r4_name = "p5-13b-a5-r4-runner-verification.yml"
        if (WF_DIR / r4_name).is_file():
            # R4-1: Tag push trigger added to R4 workflow -> rejected
            assert_wf_rejected(
                lambda w: (w / r4_name).write_text(
                    (w / r4_name).read_text(encoding="utf-8").replace(
                        "      - 'feat/phase-5-13b-a5-r4-runner-verification'",
                        "      - 'feat/phase-5-13b-a5-r4-runner-verification'\n    tags:\n      - 'v*'",
                    ),
                    encoding="utf-8",
                ),
                "r4_tag_push_trigger",
            )
            # R4-2: Other branch added to R4 workflow -> rejected
            assert_wf_rejected(
                lambda w: (w / r4_name).write_text(
                    (w / r4_name).read_text(encoding="utf-8").replace(
                        "      - 'feat/phase-5-13b-a5-r4-runner-verification'",
                        "      - 'feat/phase-5-13b-a5-r4-runner-verification'\n      - 'main'",
                    ),
                    encoding="utf-8",
                ),
                "r4_other_branch_trigger",
            )
            # R4-3: workflow_dispatch or pull_request added to R4 workflow -> rejected
            assert_wf_rejected(
                lambda w: (w / r4_name).write_text(
                    (w / r4_name).read_text(encoding="utf-8").replace(
                        "  push:",
                        "  pull_request:\n    branches: [main]\n  push:",
                    ),
                    encoding="utf-8",
                ),
                "r4_pull_request_trigger",
            )
            # R4-4: Write permission or OIDC/attestations added to R4 workflow -> rejected
            assert_wf_rejected(
                lambda w: (w / r4_name).write_text(
                    (w / r4_name).read_text(encoding="utf-8").replace(
                        "      contents: read",
                        "      contents: write",
                        1,
                    ),
                    encoding="utf-8",
                ),
                "r4_contents_write",
            )
            assert_wf_rejected(
                lambda w: (w / r4_name).write_text(
                    (w / r4_name).read_text(encoding="utf-8").replace(
                        "      contents: read",
                        "      contents: read\n      id-token: write",
                        1,
                    ),
                    encoding="utf-8",
                ),
                "r4_oidc_permission",
            )
            assert_wf_rejected(
                lambda w: (w / r4_name).write_text(
                    (w / r4_name).read_text(encoding="utf-8").replace(
                        "      contents: read",
                        "      contents: read\n      attestations: write",
                        1,
                    ),
                    encoding="utf-8",
                ),
                "r4_attestations_permission",
            )
            # R4-5: Signing, Rekor, publication, --push, or --skip-db-update injected into R4 workflow -> rejected
            assert_wf_rejected(
                lambda w: (w / r4_name).write_text(
                    (w / r4_name).read_text(encoding="utf-8") + "\n      - run: cosign sign-blob --yes --tlog-upload=true foo\n",
                    encoding="utf-8",
                ),
                "r4_signing_step_injected",
            )
            assert_wf_rejected(
                lambda w: (w / r4_name).write_text(
                    (w / r4_name).read_text(encoding="utf-8") + "\n      - run: docker buildx build --push .\n",
                    encoding="utf-8",
                ),
                "r4_buildx_push_injected",
            )
            assert_wf_rejected(
                lambda w: (w / r4_name).write_text(
                    (w / r4_name).read_text(encoding="utf-8") + "\n      - run: trivy image --skip-db-update /oci\n",
                    encoding="utf-8",
                ),
                "r4_skip_db_update_injected",
            )
            # R4-6 (R4-R1): Missing --provenance=false or --sbom=false on any Buildx build -> rejected
            assert_wf_rejected(
                lambda w: (w / r4_name).write_text(
                    (w / r4_name).read_text(encoding="utf-8").replace("            --provenance=false \\\n", "", 1),
                    encoding="utf-8",
                ),
                "r4_missing_provenance_false",
            )
            assert_wf_rejected(
                lambda w: (w / r4_name).write_text(
                    (w / r4_name).read_text(encoding="utf-8").replace("            --sbom=false \\\n", "", 1),
                    encoding="utf-8",
                ),
                "r4_missing_sbom_false",
            )
            # R4-7 (R4-R1): Single-arch platform downgrade, registry output, GitHub Attestation, or missing --strict-oci-index -> rejected
            assert_wf_rejected(
                lambda w: (w / r4_name).write_text(
                    (w / r4_name).read_text(encoding="utf-8").replace(
                        "--platform linux/amd64,linux/arm64", "--platform linux/amd64", 1
                    ),
                    encoding="utf-8",
                ),
                "r4_single_arch_platform_downgrade",
            )
            assert_wf_rejected(
                lambda w: (w / r4_name).write_text(
                    (w / r4_name).read_text(encoding="utf-8").replace(
                        'type=oci,tar=false,dest=${OCI_ROOT}/ferqora-proxy',
                        'type=registry,name=ghcr.io/example-org/ferqora-proxy:test',
                        1,
                    ),
                    encoding="utf-8",
                ),
                "r4_registry_output_enabled",
            )
            assert_wf_rejected(
                lambda w: (w / r4_name).write_text(
                    (w / r4_name).read_text(encoding="utf-8")
                    + "\n      - uses: actions/attest-build-provenance@c074443f1aee8d4aeeae555aebba3282517141b2\n",
                    encoding="utf-8",
                ),
                "r4_github_artifact_attestations_injected",
            )
            assert_wf_rejected(
                lambda w: (w / r4_name).write_text(
                    (w / r4_name).read_text(encoding="utf-8").replace("            --strict-oci-index", "", 1),
                    encoding="utf-8",
                ),
                "r4_missing_strict_oci_index",
            )
            # R4-8 (R4-R2): Reserved GitHub Actions env vars (`GITHUB_*`, `RUNNER_*`) forbidden in job & workflow env
            assert_wf_rejected(
                lambda w: (w / r4_name).write_text(
                    (w / r4_name).read_text(encoding="utf-8").replace(
                        "    env:\n",
                        "    env:\n      GITHUB_SHA: ${{ github.sha }}\n",
                        1,
                    ),
                    encoding="utf-8",
                ),
                "r4_reserved_env_github_sha",
            )
            assert_wf_rejected(
                lambda w: (w / r4_name).write_text(
                    (w / r4_name).read_text(encoding="utf-8").replace(
                        "    env:\n",
                        "    env:\n      GITHUB_REF: ${{ github.ref }}\n",
                        1,
                    ),
                    encoding="utf-8",
                ),
                "r4_reserved_env_github_ref",
            )
            assert_wf_rejected(
                lambda w: (w / r4_name).write_text(
                    (w / r4_name).read_text(encoding="utf-8").replace(
                        "    env:\n",
                        "    env:\n      RUNNER_TEMP: /tmp/override\n",
                        1,
                    ),
                    encoding="utf-8",
                ),
                "r4_reserved_env_runner_temp",
            )
            assert_wf_rejected(
                lambda w: (w / r4_name).write_text(
                    (w / r4_name).read_text(encoding="utf-8").replace(
                        "permissions: {}\n",
                        "permissions: {}\n\nenv:\n  GITHUB_REPOSITORY: example-org/ferqora\n",
                        1,
                    ),
                    encoding="utf-8",
                ),
                "r4_reserved_env_workflow_level",
            )
        total_checks += 1

        # ADV-25 (P5-13B-A5-R1 / P5-14): Fulcio Runner Environment OID (1.3.6.1.4.1.57264.1.11) fail-closed enforcement
        d25_missing = tmp / "adv25_missing_runner_env"
        shutil.copytree(base_unsigned, d25_missing)
        sign_with_custom_cert(d25_missing, pki, pki, GOOD_EXT)
        expect_fail(
            vcmd(d25_missing, pki, head_sha) + ["--expected-runner-environment", "github-hosted"],
            "CERT_RUNNER_ENVIRONMENT_MISMATCH",
            "ADV-25a:missing_runner_env_oid",
        )
        d25_self_hosted = tmp / "adv25_self_hosted_runner_env"
        shutil.copytree(base_unsigned, d25_self_hosted)
        sign_with_custom_cert(
            d25_self_hosted,
            pki,
            pki,
            GOOD_EXT + "1.3.6.1.4.1.57264.1.11=ASN1:UTF8String:self-hosted\n",
        )
        expect_fail(
            vcmd(d25_self_hosted, pki, head_sha) + ["--expected-runner-environment", "github-hosted"],
            "CERT_RUNNER_ENVIRONMENT_MISMATCH",
            "ADV-25b:self_hosted_runner_rejected",
        )
        d25_ok = tmp / "adv25_github_hosted_ok"
        shutil.copytree(base_unsigned, d25_ok)
        sign_with_custom_cert(
            d25_ok,
            pki,
            pki,
            GOOD_EXT
            + "1.3.6.1.4.1.57264.1.11=ASN1:UTF8String:github-hosted\n"
            + "1.3.6.1.4.1.57264.1.15=ASN1:UTF8String:private\n",
        )
        res_25 = subprocess.run(
            vcmd(d25_ok, pki, head_sha)
            + ["--expected-runner-environment", "github-hosted", "--expected-repository-visibility", "private"],
            capture_output=True,
            text=True,
        )
        assert res_25.returncode == 0 and "RELEASE_VERIFIED_SYNTHETIC_TEST_ONLY" in res_25.stdout, (
            f"ADV-25c failed: {res_25.stdout} {res_25.stderr}"
        )
        total_checks += 1

        # ADV-26 (P5-13B-A5-R1 / P5-14): Fulcio Source Repository Visibility OID (1.3.6.1.4.1.57264.1.15) fail-closed enforcement
        expect_fail(
            vcmd(d25_missing, pki, head_sha) + ["--expected-repository-visibility", "private"],
            "CERT_VISIBILITY_MISMATCH",
            "ADV-26a:missing_visibility_oid",
        )
        expect_fail(
            vcmd(d25_ok, pki, head_sha) + ["--expected-repository-visibility", "public"],
            "CERT_VISIBILITY_MISMATCH",
            "ADV-26b:mismatched_visibility_oid",
        )
        total_checks += 1

        print(
            f"ADVERSARIAL_RELEASE_SECURITY_TESTS_PASSED: checks={total_checks}/26, "
            f"rfc6962_independent_vectors=153, mode=INDEPENDENT_OFFLINE_SYNTHETIC, "
            f"real_sigstore_or_rekor_called=false"
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
