#!/usr/bin/env python3
"""
Wave 5 Contract Tests — FERQORA Ecosystem Registry Verification & Ed25519 Signing Pipeline.

Generates ephemeral Ed25519 keys purely at test runtime in a temporary directory
(zero static private key literals stored in git).
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from verify_registry_package import compute_canonical_payload_digest, validate_package  # noqa: E402


def _openssl_sign(priv_pem: Path, digest_file: Path, sig_file: Path) -> None:
    subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-sign",
            "-inkey",
            str(priv_pem),
            "-rawin",
            "-in",
            str(digest_file),
            "-out",
            str(sig_file),
        ],
        check=True,
        capture_output=True,
        text=True,
    )


def _create_ephemeral_keypair(tmp: Path) -> tuple[Path, Path]:
    priv = tmp / "ephemeral_ed25519.key"
    pub = tmp / "ephemeral_ed25519.pub"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
        check=True,
        capture_output=True,
        text=True,
    )
    return priv, pub


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="ferqora-reg-test-") as td:
        tmp = Path(td)
        priv, pub = _create_ephemeral_keypair(tmp)

        pkg = tmp / "acme-minimal-theme"
        (pkg / "sections").mkdir(parents=True)
        (pkg / "manifest.json").write_text(
            json.dumps(
                {
                    "id": "acme-minimal-theme",
                    "kind": "theme",
                    "version": "1.2.0",
                    "min_core_version": "1.0.0",
                    "license": "Apache-2.0",
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        (pkg / "sections" / "hero.html").write_text(
            "<section class=\"hero\"><h1>Welcome</h1></section>",
            encoding="utf-8",
        )

        digest, _ = compute_canonical_payload_digest(pkg)
        digest_file = pkg / "CONTENT_DIGEST.sha256"
        digest_file.write_text(f"{digest}\n", encoding="utf-8")
        sig_file = pkg / "SIGNATURE.ed25519"
        _openssl_sign(priv, digest_file, sig_file)

        # 1. Valid signed package passes
        rep = validate_package(pkg, pub)
        assert rep["signature_verified"] is True, rep
        assert rep["files_verified"] == 2, rep

        # 2. Tampering payload fails fail-closed on digest mismatch
        (pkg / "sections" / "hero.html").write_text(
            "<section class=\"hero\"><h1>Tampered</h1></section>",
            encoding="utf-8",
        )
        try:
            validate_package(pkg, pub)
            raise AssertionError("Tampered payload must fail")
        except ValueError as exc:
            assert "CONTENT_DIGEST_MISMATCH" in str(exc), exc

        # 3. Updating digest without valid signature fails Ed25519 check
        digest2, _ = compute_canonical_payload_digest(pkg)
        digest_file.write_text(f"{digest2}\n", encoding="utf-8")
        try:
            validate_package(pkg, pub)
            raise AssertionError("Re-hashed payload without valid signature must fail")
        except ValueError as exc:
            assert "ED25519_SIGNATURE_INVALID" in str(exc), exc

        # 4. Unsafe XSS script tag fails fail-closed
        (pkg / "sections" / "hero.html").write_text(
            "<section><script>alert(1)</script></section>",
            encoding="utf-8",
        )
        digest3, _ = compute_canonical_payload_digest(pkg)
        digest_file.write_text(f"{digest3}\n", encoding="utf-8")
        _openssl_sign(priv, digest_file, sig_file)
        try:
            validate_package(pkg, pub)
            raise AssertionError("XSS script asset must fail")
        except ValueError as exc:
            assert "UNSAFE_ASSET_PATTERN" in str(exc), exc

    print("ECOSYSTEM_REGISTRY_PIPELINE_PASSED: checks=4/4 (signed_ok, tamper_digest, bad_ed25519_sig, xss_guard)")


if __name__ == "__main__":
    main()
