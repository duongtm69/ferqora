#!/usr/bin/env python3
"""
Wave 5 Automated Quarterly DR & Supply-Chain Audit Runner.

Executes offline verifiable governance, security, DAG/MSRV/license, OpenAPI parity,
backup envelope v2 DR readiness, LTS policy, and ecosystem registry pipeline checks.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

AUDIT_CHECKS = [
    ("workflows_and_release_quarantine", ["python3", "scripts/validate_workflows.py"]),
    ("migrations_and_ci_parity", ["python3", "tests/contract/validate_migrations.py"]),
    ("owner_approval_provenance", ["python3", "scripts/verify_owner_approval_projection.py"]),
    ("iso4217_registry", ["python3", "scripts/sync_iso4217_registry.py", "--check"]),
    ("iso3166_registry", ["python3", "scripts/sync_iso3166_registry.py", "--check"]),
    ("secret_scan", ["python3", "tests/contract/validate_secrets.py"]),
    ("dag_msrv_license_unsafe", ["python3", "tests/contract/validate_dag.py"]),
    ("openapi_axum_parity", ["python3", "tests/contract/validate_openapi.py"]),
    ("schemas_wcag", ["python3", "tests/contract/validate_schemas.py"]),
    ("dr_backup_envelope_v2", ["python3", "tests/contract/test_backup_encryption_and_dr_readiness.py"]),
    ("ecosystem_registry_ed25519", ["python3", "tests/contract/test_ecosystem_registry_pipeline.py"]),
    ("lts_deprecation_policy", ["python3", "scripts/validate_lts_deprecation_policy.py"]),
]


def main() -> int:
    results = []
    for name, cmd in AUDIT_CHECKS:
        proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            print(f"QUARTERLY_AUDIT_FAILED [{name}]:\n{proc.stdout}\n{proc.stderr}", file=sys.stderr)
            return 1
        last_line = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()][-1]
        results.append({"check": name, "status": "PASS", "summary": last_line})

    print(
        f"QUARTERLY_DR_AND_SUPPLY_CHAIN_AUDIT_PASSED: checks={len(results)}/{len(AUDIT_CHECKS)} "
        f"details={json.dumps([r['check'] for r in results])}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
