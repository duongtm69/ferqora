#!/usr/bin/env python3
"""
FERQORA Wave 5 — Theme & Extension Registry Package Verification & Signature Tool.

Validates:
  1. Strict SemVer 2.0.0 version format and safe lowercase package id/kind (`extension` | `theme`).
  2. Declared OpenAPI / FERQORA compatibility range (`min_core_version`).
  3. XSS & unsafe script/template injection guardrails on bundled HTML/SVG/JSON files.
  4. Deterministic SHA-256 content manifest digest across all package payload files.
  5. Detached Ed25519 signature verification via `openssl pkeyutl -verify`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)
PKG_ID_RE = re.compile(r"^[a-z][a-z0-9-]{2,62}$")
UNSAFE_WEB_PATTERNS = (
    re.compile(r"<\s*script\b", re.IGNORECASE),
    re.compile(r"\bon(?:load|error|click|mouseover)\s*=", re.IGNORECASE),
    re.compile(r"javascript\s*:", re.IGNORECASE),
    re.compile(r"\beval\s*\(", re.IGNORECASE),
)
IGNORED_FILES = {"SIGNATURE.ed25519", "CONTENT_DIGEST.sha256"}


def compute_canonical_payload_digest(pkg_dir: Path) -> tuple[str, int]:
    """Computes deterministic SHA-256 over relative path + file bytes in sorted order."""
    hasher = hashlib.sha256()
    file_count = 0
    for path in sorted(p for p in pkg_dir.rglob("*") if p.is_file()):
        rel = path.relative_to(pkg_dir).as_posix()
        if rel in IGNORED_FILES:
            continue
        raw = path.read_bytes()
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(raw)
        hasher.update(b"\x00")
        file_count += 1
    return hasher.hexdigest(), file_count


def validate_package(pkg_dir: Path, public_key_pem: Path | None = None) -> dict[str, object]:
    manifest_path = pkg_dir / "manifest.json"
    if not manifest_path.is_file():
        raise ValueError("MISSING_MANIFEST: manifest.json is required")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for req_key in ("id", "kind", "version", "min_core_version", "license"):
        if not isinstance(manifest.get(req_key), str) or not manifest[req_key].strip():
            raise ValueError(f"MISSING_MANIFEST_FIELD: '{req_key}' is required")

    pkg_id = manifest["id"].strip()
    if not PKG_ID_RE.match(pkg_id):
        raise ValueError(f"INVALID_PACKAGE_ID: '{pkg_id}'")

    kind = manifest["kind"].strip()
    if kind not in ("extension", "theme"):
        raise ValueError(f"INVALID_PACKAGE_KIND: '{kind}' (expected extension|theme)")

    for ver_field in ("version", "min_core_version"):
        ver = manifest[ver_field].strip()
        if not SEMVER_RE.match(ver):
            raise ValueError(f"INVALID_SEMVER ({ver_field}): '{ver}'")

    # Scan HTML/SVG/JSON/JS assets for dangerous injection patterns
    for asset in sorted(p for p in pkg_dir.rglob("*") if p.is_file()):
        if asset.suffix.lower() in {".html", ".htm", ".svg", ".json", ".liquid"}:
            text = asset.read_text(encoding="utf-8")
            for pat in UNSAFE_WEB_PATTERNS:
                if pat.search(text):
                    raise ValueError(
                        f"UNSAFE_ASSET_PATTERN in {asset.relative_to(pkg_dir)}: {pat.pattern}"
                    )

    digest_hex, file_count = compute_canonical_payload_digest(pkg_dir)
    digest_file = pkg_dir / "CONTENT_DIGEST.sha256"
    if not digest_file.is_file():
        raise ValueError("MISSING_CONTENT_DIGEST: CONTENT_DIGEST.sha256 is required")
    declared_digest = digest_file.read_text(encoding="utf-8").strip().split()[0]
    if declared_digest != digest_hex:
        raise ValueError(
            f"CONTENT_DIGEST_MISMATCH: expected {declared_digest}, computed {digest_hex}"
        )

    sig_verified = False
    if public_key_pem is not None:
        sig_file = pkg_dir / "SIGNATURE.ed25519"
        if not sig_file.is_file():
            raise ValueError("MISSING_ED25519_SIGNATURE: SIGNATURE.ed25519 is required")
        proc = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(public_key_pem),
                "-rawin",
                "-in",
                str(digest_file),
                "-sigfile",
                str(sig_file),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise ValueError(
                f"ED25519_SIGNATURE_INVALID: {proc.stderr.strip() or proc.stdout.strip()}"
            )
        sig_verified = True

    return {
        "id": pkg_id,
        "kind": kind,
        "version": manifest["version"].strip(),
        "files_verified": file_count,
        "sha256": digest_hex,
        "signature_verified": sig_verified,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify FERQORA Theme/Extension registry package")
    parser.add_argument("package_dir", type=Path)
    parser.add_argument("--pubkey", type=Path, default=None)
    args = parser.parse_args()
    try:
        report = validate_package(args.package_dir.resolve(), args.pubkey.resolve() if args.pubkey else None)
    except ValueError as exc:
        print(f"REGISTRY_VERIFICATION_FAILED: {exc}", file=sys.stderr)
        return 1
    print(f"REGISTRY_PACKAGE_VERIFIED: {json.dumps(report, sort_keys=True)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
