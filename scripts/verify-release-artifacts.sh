#!/usr/bin/env bash
# =============================================================================
# FERQORA Independent Release Artifact, Checksum, SBOM, Provenance & Cosign Verifier
#
# Thin POSIX wrapper delegating to `scripts/verify_release_bundle.py`.
#
# Verifies (fail-closed):
#   1. SHA256SUMS.txt completeness & exact SHA-256 parity across all canonical files
#   2. release-manifest.json schema, artifact SHA-256 digests, repo & commit binding
#   3. CycloneDX 1.5 SBOM format, version, git commit & exact archive SHA-256 binding
#   4. SLSA v1.0 provenance subjects, source commit, repository, workflow & builder ID
#   5. Complete Sigstore Cosign keyless OIDC bundles (*.sigstore.json) across all 6
#      canonical files with exact --certificate-identity (no wildcards), exact
#      --certificate-oidc-issuer, X.509 validity window, and RFC 6962 Rekor Merkle
#      inclusion proof verification.
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "${SCRIPT_DIR}/verify_release_bundle.py" "$@"
