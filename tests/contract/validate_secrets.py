#!/usr/bin/env python3
"""
FERQORA Repository Secret & Credential Leak Scanner.
Scans all tracked and untracked source files (excluding .git, target, node_modules)
for accidental private keys, live Stripe keys, AWS keys, GitHub tokens, or unredacted secrets.
"""
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

FORBIDDEN_SECRET_PATTERNS = [
    ("PRIVATE_KEY_HEADER", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("STRIPE_LIVE_SECRET_KEY", re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b")),
    ("STRIPE_LIVE_RESTRICTED_KEY", re.compile(r"\brk_live_[0-9a-zA-Z]{16,}\b")),
    ("AWS_ACCESS_KEY_ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GITHUB_PAT", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{36,}\b")),
]


def main():
    if (ROOT / ".git").exists():
        files_out = subprocess.check_output(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
            cwd=ROOT,
            text=True,
        )
        files = [f.strip() for f in files_out.splitlines() if f.strip()]
    else:
        skip_dirs = {".git", "target", "node_modules", "dist", "__pycache__"}
        files = sorted(
            str(p.relative_to(ROOT))
            for p in ROOT.rglob("*")
            if p.is_file() and not any(part in skip_dirs for part in p.relative_to(ROOT).parts)
        )
    scanned = 0
    findings = []

    for rel_path in files:
        if rel_path == "tests/contract/validate_secrets.py":
            continue
        p = ROOT / rel_path
        if not p.is_file():
            continue
        try:
            content = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        scanned += 1
        for rule_name, regex in FORBIDDEN_SECRET_PATTERNS:
            if regex.search(content):
                findings.append(f"{rel_path}: matched {rule_name}")

    assert not findings, f"SECRET_SCAN_FAILED: {findings}"
    print(f"SECRET_SCAN_PASSED: files_scanned={scanned}, leaked_secrets=0")


if __name__ == "__main__":
    main()
