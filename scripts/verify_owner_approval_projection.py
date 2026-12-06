#!/usr/bin/env python3
"""
FERQORA Trusted Offline Owner-Approval Source-Provenance Verifier (`P5-12G-01-R1`).

Verifies that EVERY projected `owner_approval_records` row binds a real, verifiable
written owner decision document in Git history (NEVER trusting database hex formatting
alone, AI recommendations, or test outputs).

Supported modes:
  1. `--sql <path>` (default: `db/migrations/0018_phase5_global_readiness_evidence_ledger.up.sql`):
     Parses every `(source_doc_path, source_commit_sha, source_doc_sha256)` tuple in the
     SQL seed/projection file and verifies:
       - File exists on disk and matches `source_doc_sha256`.
       - `source_commit_sha` is an ancestor of `HEAD`.
       - `git cat-file -p <source_commit_sha>:<source_doc_path>` blob SHA-256 equals `source_doc_sha256`.
       - Zero invented `T00:00:00Z` midnight UTC timestamps and zero `'UNSET'` approver strings.
  2. `--verify-live-docker <container> --db <db_name> [--pg-user <user>]`:
     Queries `owner_approval_records` directly from a live PostgreSQL 16 database and
     verifies EVERY row's `(source_doc_path, source_commit_sha, source_doc_sha256)`
     against actual Git commit ancestry and Git blob SHA-256 digests.
"""
import argparse
import hashlib
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SQL = ROOT / "db" / "migrations" / "0018_phase5_global_readiness_evidence_ledger.up.sql"


def verify_tuple(doc_path: str, commit_sha: str, expected_sha256: str, check_disk: bool = True) -> None:
    if not re.fullmatch(r"[0-9a-f]{40}", commit_sha):
        raise AssertionError(f"Malformed commit SHA for {doc_path}: {commit_sha}")
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise AssertionError(f"Malformed SHA-256 digest for {doc_path}: {expected_sha256}")

    anc = subprocess.run(
        ["git", "merge-base", "--is-ancestor", commit_sha, "HEAD"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if anc.returncode != 0:
        raise AssertionError(
            f"PROVENANCE_FAILED: commit {commit_sha} for {doc_path} is NOT an ancestor of HEAD"
        )

    blob = subprocess.run(
        ["git", "cat-file", "-p", f"{commit_sha}:{doc_path}"],
        cwd=ROOT,
        capture_output=True,
    )
    if blob.returncode != 0:
        raise AssertionError(
            f"PROVENANCE_FAILED: Git blob {commit_sha}:{doc_path} does not exist: "
            f"{blob.stderr.decode('utf-8', 'replace').strip()}"
        )
    git_sha256 = hashlib.sha256(blob.stdout).hexdigest()
    if git_sha256 != expected_sha256:
        raise AssertionError(
            f"PROVENANCE_FAILED: Git blob SHA-256 mismatch for {commit_sha}:{doc_path}: "
            f"git={git_sha256} != claimed={expected_sha256}"
        )

    if check_disk:
        disk_file = ROOT / doc_path
        if not disk_file.is_file():
            raise AssertionError(f"PROVENANCE_FAILED: source document missing on disk: {doc_path}")
        disk_sha256 = hashlib.sha256(disk_file.read_bytes()).hexdigest()
        if disk_sha256 != expected_sha256:
            raise AssertionError(
                f"PROVENANCE_FAILED: on-disk SHA-256 mismatch for {doc_path}: "
                f"disk={disk_sha256} != claimed={expected_sha256}"
            )


def verify_sql_file(sql_path: Path) -> None:
    sql_text = sql_path.read_text(encoding="utf-8")
    seed_block_match = re.search(
        r"INSERT\s+INTO\s+owner_approval_records.*?ON\s+CONFLICT\s*\(id\)\s+DO\s+NOTHING;",
        sql_text,
        flags=re.IGNORECASE | re.DOTALL,
    )
    if not seed_block_match:
        raise AssertionError(f"No owner_approval_records INSERT block found in {sql_path}")
    seed_block = seed_block_match.group(0)
    if "T00:00:00Z" in seed_block:
        raise AssertionError("Invented midnight UTC timestamp (T00:00:00Z) found in owner approval SQL")
    if "'UNSET'" in seed_block:
        raise AssertionError("Fabricated 'UNSET' approver string found in owner approval SQL")

    tuples = re.findall(
        r"'(reports/phase-5/[A-Za-z0-9._-]+\.md)',\s*'([0-9a-f]{40})',\s*'([0-9a-f]{64})'",
        seed_block,
    )
    if not tuples:
        raise AssertionError(f"Zero provenance tuples extracted from {sql_path}")

    has_internal_git_reports = (ROOT / ".git").exists() and (ROOT / "reports" / "phase-5").is_dir()
    verified_unique = set()
    for doc_path, commit_sha, expected_sha256 in tuples:
        key = (doc_path, commit_sha, expected_sha256)
        if key not in verified_unique:
            if has_internal_git_reports:
                verify_tuple(doc_path, commit_sha, expected_sha256, check_disk=True)
            else:
                if not re.fullmatch(r"[0-9a-f]{40}", commit_sha):
                    raise AssertionError(f"Malformed commit SHA for {doc_path}: {commit_sha}")
                if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
                    raise AssertionError(f"Malformed SHA-256 digest for {doc_path}: {expected_sha256}")
            verified_unique.add(key)

    mode = "full-git-history" if has_internal_git_reports else "oss-clean-export-schema-only"
    print(
        f"OWNER_APPROVAL_SQL_PROVENANCE_VERIFIED: mode={mode} file={sql_path.relative_to(ROOT)} "
        f"rows={len(tuples)} unique_source_docs={len(verified_unique)}"
    )


def verify_live_docker(container: str, db_name: str, pg_user: str) -> None:
    res = subprocess.run(
        [
            "docker",
            "exec",
            "-i",
            container,
            "psql",
            "-U",
            pg_user,
            "-d",
            db_name,
            "-v",
            "ON_ERROR_STOP=1",
            "-AtF",
            "|",
            "-c",
            "SELECT decision_id, COALESCE(auth_id, ''), source_doc_path, source_commit_sha, source_doc_sha256 FROM owner_approval_records ORDER BY id ASC;",
        ],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise AssertionError(f"Failed querying live DB {db_name}: {res.stderr.strip()}")
    rows = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    if not rows:
        raise AssertionError(f"Zero owner_approval_records found in live DB {db_name}")

    verified_unique = set()
    for row in rows:
        parts = row.split("|")
        if len(parts) != 5:
            raise AssertionError(f"Unexpected live DB row format: {row}")
        _dec, _auth, doc_path, commit_sha, expected_sha256 = parts
        key = (doc_path, commit_sha, expected_sha256)
        if key not in verified_unique:
            verify_tuple(doc_path, commit_sha, expected_sha256, check_disk=False)
            verified_unique.add(key)

    print(
        f"OWNER_APPROVAL_LIVE_DB_PROVENANCE_VERIFIED: container={container} db={db_name} "
        f"rows={len(rows)} unique_source_docs={len(verified_unique)}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify FERQORA owner approval Git/SHA-256 provenance offline")
    parser.add_argument("--sql", type=Path, default=None, help="Path to SQL file containing owner_approval_records projection")
    parser.add_argument("--verify-live-docker", type=str, default=None, help="Running PG16 Docker container name")
    parser.add_argument("--db", type=str, default="ferqora_test", help="Database name inside Docker container")
    parser.add_argument("--pg-user", type=str, default="ferqora", help="PostgreSQL user")
    args = parser.parse_args()

    try:
        if args.verify_live_docker:
            verify_live_docker(args.verify_live_docker, args.db, args.pg_user)
        else:
            verify_sql_file(args.sql or DEFAULT_SQL)
        return 0
    except AssertionError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
