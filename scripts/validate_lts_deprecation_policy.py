#!/usr/bin/env python3
"""
Wave 5 Policy Validator — Enforces GOVERNANCE.md 12-month /api/v1/* deprecation window
and verifies LTS lifecycle policy + OpenAPI v1 route preservation.
"""

from __future__ import annotations

import json
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    governance = (ROOT / "GOVERNANCE.md").read_text(encoding="utf-8")
    assert "12-month deprecation window" in governance, "GOVERNANCE.md missing 12-month deprecation window"

    lts_doc_path = ROOT / "docs/41-lts-lifecycle-and-ecosystem-registry.md"
    assert lts_doc_path.is_file(), "Missing docs/41-lts-lifecycle-and-ecosystem-registry.md"
    lts_doc = lts_doc_path.read_text(encoding="utf-8")
    for required in ("release/1.x", "release/2.x", "12-Month `/api/v1/*` Deprecation Window", "365 days"):
        assert required in lts_doc, f"LTS policy doc missing '{required}'"

    spec = yaml.safe_load((ROOT / "specs/openapi-v1.yaml").read_text(encoding="utf-8"))
    servers = [s.get("url", "") for s in spec.get("servers", []) if isinstance(s, dict)]
    assert any(u.endswith("/api/v1") for u in servers), f"OpenAPI servers missing /api/v1 base URL: {servers}"
    paths = spec.get("paths", {})
    assert isinstance(paths, dict) and len(paths) >= 180, (
        f"Expected >= 180 /api/v1/* OpenAPI paths preserved, found {len(paths)}"
    )

    report = {
        "governance_deprecation_window_months": 12,
        "lts_tracks": ["release/1.x", "release/2.x"],
        "preserved_api_v1_paths": len(paths),
        "status": "PASS",
    }
    print(f"LTS_DEPRECATION_POLICY_VALIDATED: {json.dumps(report, sort_keys=True)}")


if __name__ == "__main__":
    main()
