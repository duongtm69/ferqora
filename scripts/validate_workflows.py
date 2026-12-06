#!/usr/bin/env python3
"""
Hardened GitHub Actions Workflow YAML & Security Validator (`scripts/validate_workflows.py`).

Enforces GitHub Actions secure-use, P5-13B-A5-R2 fail-closed release-workflow quarantine,
and P5-13B-A5-R3 hardened future release-signing security invariants:
1. All `.github/workflows/*.yml` parse as valid YAML.
2. Explicit least-privilege `permissions` declared at BOTH workflow and job level; zero `write-all`.
3. P5-13B-A5-R2 Quarantine: ZERO active `id-token: write` or `attestations: write` permissions
   in ANY active workflow (top-level or job-level) while `A5-A` and `A5-B` remain unauthorized.
4. `packages: write` and `contents: write` forbidden until an authorized publication gate is approved.
5. Explicit `concurrency` configured at workflow level.
6. Explicit `timeout-minutes` configured on every job (1..=90).
7. Zero `pull_request_target` or `workflow_run` triggers.
8. ALL third-party `uses:` actions pinned to immutable 40-char commit SHAs.
9. Every `actions/checkout` disables `persist-credentials: false`.
10. Zero untrusted expression interpolation (`${{ inputs.*`, `${{ github.event.*`, `${{ github.head_ref`)
    inside shell `run:` blocks.
11. Zero embedded credential/secret patterns inside workflow files.
12. P5-10C policy: Zero `secrets.STRIPE_*` references or `--ignored` live Stripe tests in workflows.
13. P5-13B-A5-R2 Quarantine on `release.yml`:
    - MUST NOT have any automatic `push` trigger (no `push.tags`, no `push.branches`),
      `pull_request`, `pull_request_target`, `workflow_run`, or `schedule` trigger.
    - Retained `workflow_dispatch` MUST be unsigned-only (`signing_mode` default and ONLY option
      equal to `'dry-run-unsigned'`; zero `authorized-oidc-sign` option; zero Rekor confirmation input).
    - MUST NOT contain any active signing job, `environment: release-signing` auto-creation hook,
      `cosign sign-blob`, `sigstore/cosign-installer`, Fulcio invocation, `--tlog-upload=true`,
      or `actions/attest-build-provenance` / `actions/attest` step.
14. P5-13B-A5-R3 Hardened Future Signing Policy (`validate_future_signing_job_policy`):
    - Explicitly requires job-level `id-token: write` and forbids top-level `id-token: write`,
      long-lived signing secrets, `contents: write`, `packages: write`, and broad write scopes.
    - Structurally parses GitHub Actions `if:` disjuncts (`||`) and conjuncts (`&&`) so every
      execution branch enforces explicit `github.event_name == 'workflow_dispatch'`, pinned
      protected ref equality (`github.ref == 'refs/heads/main'`), exact `inputs.signing_mode == 'authorized-oidc-sign'`,
      and exact `inputs.confirm_rekor_public_disclosure == 'I_AUTHORIZE_PERMANENT_PUBLIC_REKOR_DISCLOSURE'`
      (rejecting tag-only bypasses, arbitrary branch dispatch, tautologies, and decorative strings).
    - Explicitly distinguishes declarative `ENVIRONMENT_DECLARATION: STRUCTURALLY_VALID` from
      `ENVIRONMENT_SERVER_PROTECTION: EXTERNAL_VERIFICATION_REQUIRED`.
    - Requires `--tlog-upload=true`, prohibits `--tlog-upload=false` / `--insecure-ignore-tlog`,
      and requires strict post-signing verification without `--allow-unsigned-local`.
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path
from typing import Any
import yaml

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_WF_DIR = ROOT / ".github" / "workflows"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
UNTRUSTED_INTERP_RE = re.compile(
    r"\$\{\{\s*(inputs\.|github\.event\.|github\.head_ref)"
)
SECRET_LEAK_RE = re.compile(
    r"(ghp_[A-Za-z0-9]{20,}|sk_live_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{24,}|BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY)"
)
FORBIDDEN_CI_STRIPE_SECRET_RE = re.compile(r"secrets\.STRIPE_")
FORBIDDEN_CI_LIVE_IGNORED_RE = re.compile(
    r"phase5_stripe_live_test_mode[^\n]*--ignored"
)
FORBIDDEN_LONG_LIVED_SIGNING_KEY_RE = re.compile(
    r"(secrets\.(COSIGN_|SIGNING_|GPG_)|COSIGN_PRIVATE_KEY|COSIGN_PASSWORD|GPG_PRIVATE_KEY)"
)
FORBIDDEN_TLOG_BYPASS_RE = re.compile(
    r"(--tlog-upload=false|--insecure-ignore-tlog|--insecure-ignore-sct|--synthetic-trust-root)"
)
FORBIDDEN_PUBLICATION_RE = re.compile(
    r"(gh\s+release\s+create|docker\s+push|softprops/action-gh-release|actions/create-release|docker/build-push-action)"
)
FORBIDDEN_QUARANTINE_SIGN_RUN_RE = re.compile(
    r"(cosign\s+sign(?:-blob)?|--tlog-upload=true|--fulcio-url|fulcio\.sigstore\.dev|rekor\.sigstore\.dev|sigstore\s+sign)",
    re.IGNORECASE,
)
FORBIDDEN_QUARANTINE_SIGN_ACTION_RE = re.compile(
    r"^(sigstore/cosign-installer|actions/attest-build-provenance|actions/attest|sigstore/gh-action-sigstore-python)(@|$)",
    re.IGNORECASE,
)

ALLOWED_FUTURE_SIGNER_PERMS = {
    "contents": {"read"},
    "id-token": {"write"},
    "attestations": {"write"},
}
EQUALITY_CLAUSE_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_.]*)\s*==\s*'([^']*)'\s*$"
)
REVERSED_EQUALITY_CLAUSE_RE = re.compile(
    r"^\s*'([^']*)'\s*==\s*([A-Za-z_][A-Za-z0-9_.]*)\s*$"
)
TRUSTED_FUTURE_REF_EXACT = frozenset({"refs/heads/main"})
REQUIRED_REKOR_CONFIRMATION_VALUE = "I_AUTHORIZE_PERMANENT_PUBLIC_REKOR_DISCLOSURE"
R4_EXPECTED_BUILDX_TARGETS = (
    ("ferqora-api", "deploy/compose/Dockerfile.api"),
    ("ferqora-worker", "deploy/compose/Dockerfile.worker"),
    ("ferqora-admin", "deploy/compose/Dockerfile.admin"),
    ("ferqora-storefront", "deploy/compose/Dockerfile.storefront"),
    ("ferqora-proxy", "deploy/compose/Dockerfile.proxy"),
)
FORBIDDEN_R4_REGISTRY_RE = re.compile(
    r"(type=registry|\bpush=true\b|\btype=image\b|docker/login-action|docker/build-push-action|\bdocker\s+push\b)"
)
FORBIDDEN_R4_ATTESTATION_RE = re.compile(
    r"(actions/attest(?:-build-provenance)?|\bgh\s+attestation\b)",
    re.IGNORECASE,
)


RESERVED_GITHUB_ENV_PREFIXES = ("GITHUB_", "RUNNER_")
REQUIRED_R4_NATIVE_ENV_REFS = (
    "GITHUB_REPOSITORY",
    "GITHUB_REF",
    "GITHUB_SHA",
    "GITHUB_WORKFLOW_REF",
    "GITHUB_RUN_ID",
    "GITHUB_RUN_ATTEMPT",
    "GITHUB_WORKFLOW",
    "RUNNER_TEMP",
)


def _assert_no_reserved_env_keys(wf_name: str, scope: str, env_map: Any) -> None:
    if not isinstance(env_map, dict):
        return
    for key in env_map:
        key_str = str(key)
        assert not key_str.upper().startswith(RESERVED_GITHUB_ENV_PREFIXES), (
            f"{wf_name}:{scope}: R4 harness must not redefine reserved GitHub Actions "
            f"environment variable `{key_str}` (`GITHUB_*` / `RUNNER_*`)"
        )


def _validate_r4_buildx_and_oci_contract(wf_name: str, wf_data: dict[str, Any], jobs: dict[str, Any]) -> None:
    """
    P5-13B-A5-R4-R1 / R4-R2 BuildKit attestation isolation, reserved env guard & strict OCI index validator.
    Enforces that:
    - Workflow-level, job-level, and step-level `env:` never redefine reserved `GITHUB_*` or `RUNNER_*` names.
    - Native runner-provided variables remain referenced directly by R4 shell steps.
    - Every one of the 5 actual FERQORA production image Buildx commands explicitly sets `--provenance=false`,
      `--sbom=false`, `--platform linux/amd64,linux/arm64`, `--output type=oci,tar=false,...`, never uses
      `--push` or registry output, never invokes GitHub Artifact Attestations, and runs the collector with
      `--strict-oci-index`.
    """
    _assert_no_reserved_env_keys(wf_name, "workflow.env", wf_data.get("env"))

    buildx_cmds: list[str] = []
    collector_cmds: list[str] = []
    all_run_chunks: list[str] = []

    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        _assert_no_reserved_env_keys(wf_name, f"{job_name}.env", job.get("env"))
        for s_idx, step in enumerate(job.get("steps", [])):
            if not isinstance(step, dict):
                continue
            _assert_no_reserved_env_keys(wf_name, f"{job_name}.steps[{s_idx}].env", step.get("env"))
            uses = str(step.get("uses", ""))
            assert not FORBIDDEN_R4_REGISTRY_RE.search(uses), (
                f"{wf_name}:{job_name}: R4 harness must never use registry/push action `{uses}`"
            )
            assert not FORBIDDEN_R4_ATTESTATION_RE.search(uses), (
                f"{wf_name}:{job_name}: R4 harness must never invoke GitHub Artifact Attestations `{uses}`"
            )
            run_cmd = str(step.get("run", ""))
            if not run_cmd:
                continue
            all_run_chunks.append(run_cmd)
            collapsed = re.sub(r"\\\r?\n\s*", " ", run_cmd)
            for raw_line in collapsed.splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                assert not FORBIDDEN_R4_REGISTRY_RE.search(line), (
                    f"{wf_name}:{job_name}: R4 harness forbids registry output/push: `{line}`"
                )
                assert not FORBIDDEN_R4_ATTESTATION_RE.search(line), (
                    f"{wf_name}:{job_name}: R4 harness forbids GitHub Artifact Attestations: `{line}`"
                )
                if re.search(r"\bdocker\s+buildx\s+build\b", line):
                    buildx_cmds.append(line)
                if "collect_container_supply_chain.py" in line:
                    collector_cmds.append(line)

    combined_runs = "\n".join(all_run_chunks)
    for native_var in REQUIRED_R4_NATIVE_ENV_REFS:
        assert f"${{{native_var}}}" in combined_runs or f"${native_var}" in combined_runs, (
            f"{wf_name}: R4 harness steps must reference native runner variable `{native_var}` directly"
        )

    assert len(buildx_cmds) == len(R4_EXPECTED_BUILDX_TARGETS), (
        f"{wf_name}: R4 harness must declare exactly {len(R4_EXPECTED_BUILDX_TARGETS)} explicit "
        f"`docker buildx build` commands (one per FERQORA production image), got {len(buildx_cmds)}"
    )

    matched_targets: set[str] = set()
    for cmd in buildx_cmds:
        assert "--push" not in cmd and "push=true" not in cmd and "type=registry" not in cmd and "--load" not in cmd, (
            f"{wf_name}: Buildx command must never push, load, or enable registry output: `{cmd}`"
        )
        assert re.search(r"--provenance=false(?:\s|$)", cmd), (
            f"{wf_name}: Buildx command must explicitly set `--provenance=false`: `{cmd}`"
        )
        assert not re.search(r"--provenance=(?:true|mode=)", cmd), (
            f"{wf_name}: Buildx command must not enable provenance: `{cmd}`"
        )
        assert re.search(r"--sbom=false(?:\s|$)", cmd), (
            f"{wf_name}: Buildx command must explicitly set `--sbom=false`: `{cmd}`"
        )
        assert not re.search(r"--sbom=true", cmd), (
            f"{wf_name}: Buildx command must not enable BuildKit SBOM attestation: `{cmd}`"
        )
        assert re.search(r"--platform(?:=|\s+)['\"]?linux/amd64,linux/arm64['\"]?(?:\s|$)", cmd), (
            f"{wf_name}: Buildx command must explicitly target `--platform linux/amd64,linux/arm64`: `{cmd}`"
        )
        assert re.search(r"--output(?:=|\s+)['\"]?type=oci,tar=false,dest=[^'\"\s]+['\"]?(?:\s|$)", cmd), (
            f"{wf_name}: Buildx command must explicitly use `--output type=oci,tar=false,dest=...`: `{cmd}`"
        )
        for img_name, dockerfile in R4_EXPECTED_BUILDX_TARGETS:
            if dockerfile in cmd and f"/{img_name}" in cmd:
                assert img_name not in matched_targets, (
                    f"{wf_name}: duplicate Buildx build command for `{img_name}`"
                )
                matched_targets.add(img_name)
                break
        else:
            raise AssertionError(
                f"{wf_name}: Buildx command does not match an authoritative FERQORA production image/Dockerfile: `{cmd}`"
            )

    missing_targets = [img for img, _ in R4_EXPECTED_BUILDX_TARGETS if img not in matched_targets]
    assert not missing_targets, f"{wf_name}: missing explicit Buildx build commands for: {missing_targets}"

    assert collector_cmds, f"{wf_name}: R4 harness must invoke scripts/collect_container_supply_chain.py"
    for c_cmd in collector_cmds:
        assert "--strict-oci-index" in c_cmd, (
            f"{wf_name}: R4 collector invocation must enforce `--strict-oci-index`: `{c_cmd}`"
        )


P5_14_EXPECTED_JOBS: dict[str, dict[str, Any]] = {
    "preflight-and-mirror-verify": {
        "runs_on": "ubuntu-24.04",
        "timeout": 10,
        "needs": set(),
    },
    "build-native-amd64": {
        "runs_on": "ubuntu-24.04",
        "timeout": 45,
        "needs": {"preflight-and-mirror-verify"},
        "platform": "linux/amd64",
        "expected_arch": "x86_64",
    },
    "build-native-arm64": {
        "runs_on": "ubuntu-24.04-arm",
        "timeout": 60,
        "needs": {"preflight-and-mirror-verify"},
        "platform": "linux/arm64",
        "expected_arch": "aarch64",
    },
    "aggregate-verify-and-bundle": {
        "runs_on": "ubuntu-24.04",
        "timeout": 30,
        "needs": {"preflight-and-mirror-verify", "build-native-amd64", "build-native-arm64"},
    },
}
FORBIDDEN_P5_14_QEMU_RE = re.compile(
    r"(docker/setup-qemu-action|tonistiigi/binfmt|qemu-user-static)",
    re.IGNORECASE,
)


def _normalize_needs(raw_needs: Any) -> set[str]:
    if raw_needs is None:
        return set()
    if isinstance(raw_needs, str):
        return {raw_needs}
    if isinstance(raw_needs, list):
        return {str(x) for x in raw_needs}
    raise AssertionError(f"Unsupported `needs:` value: {raw_needs!r}")


def _validate_p5_14_native_dual_arch_contract(
    wf_name: str,
    wf_data: dict[str, Any],
    jobs: dict[str, Any],
    raw_text: str,
) -> None:
    """
    AUTH-R6-08-C1 native dual-architecture P5-14 workflow contract validator.
    Enforces:
    - Top-level `permissions: {}` (deny-all default); every job has `{contents: read}` only.
    - Exact 4-job native DAG (`preflight-and-mirror-verify`, `build-native-amd64`,
      `build-native-arm64`, `aggregate-verify-and-bundle`) with exact standard runner labels
      (`ubuntu-24.04` / `ubuntu-24.04-arm`) and exact timeouts (10, 45, 60, 30).
    - ZERO QEMU actions or emulation utilities anywhere in the workflow.
    - Native architecture assertions (`uname -m` + Docker architecture) in both build jobs.
    - Exact 5 native `--platform linux/amd64` and 5 native `--platform linux/arm64` Buildx
      commands (`--provenance=false --sbom=false --output type=oci,tar=false,dest=...`).
    - Deterministic `scripts/merge_oci_layouts.py pack-arch` + `merge`, 1-day intermediate
      single-file `archive: false` TAR transport, 200,000,000-byte combined ceiling, SHA-256
      verification before and after download, `collect_container_supply_chain.py --strict-oci-index`,
      unsigned release bundle verification, and 14-day sanitized final evidence upload.
    """
    assert wf_data.get("permissions") == {}, (
        f"{wf_name}: top-level permissions must be strictly empty `{{}}`, got {wf_data.get('permissions')!r}"
    )
    _assert_no_reserved_env_keys(wf_name, "workflow.env", wf_data.get("env"))

    assert not FORBIDDEN_P5_14_QEMU_RE.search(raw_text), (
        f"{wf_name}: QEMU setup/emulation is strictly forbidden in the native dual-architecture P5-14 pipeline"
    )

    assert set(jobs.keys()) == set(P5_14_EXPECTED_JOBS.keys()), (
        f"{wf_name}: P5-14 native workflow must define exact 4 jobs "
        f"{sorted(P5_14_EXPECTED_JOBS.keys())}, got {sorted(jobs.keys())}"
    )

    all_run_chunks: list[str] = []

    for job_name, spec in P5_14_EXPECTED_JOBS.items():
        job = jobs[job_name]
        assert isinstance(job, dict), f"{wf_name}:{job_name}: job must be a mapping"
        _assert_no_reserved_env_keys(wf_name, f"{job_name}.env", job.get("env"))

        assert job.get("runs-on") == spec["runs_on"], (
            f"{wf_name}:{job_name}: must use standard runner `{spec['runs_on']}`, got `{job.get('runs-on')}`"
        )
        assert job.get("timeout-minutes") == spec["timeout"], (
            f"{wf_name}:{job_name}: timeout-minutes must be `{spec['timeout']}`, got `{job.get('timeout-minutes')}`"
        )
        assert _normalize_needs(job.get("needs")) == spec["needs"], (
            f"{wf_name}:{job_name}: job `needs` must be {sorted(spec['needs'])}, got {job.get('needs')!r}"
        )
        assert job.get("environment") is None, (
            f"{wf_name}:{job_name}: P5-14 verification job must not declare deployment environments"
        )
        assert job.get("permissions") == {"contents": "read"}, (
            f"{wf_name}:{job_name}: permissions must be strictly {{'contents': 'read'}}, got {job.get('permissions')!r}"
        )

        job_buildx_cmds: list[str] = []
        job_runs: list[str] = []
        upload_steps: list[dict[str, Any]] = []
        download_steps: list[dict[str, Any]] = []

        for s_idx, step in enumerate(job.get("steps", [])):
            if not isinstance(step, dict):
                continue
            _assert_no_reserved_env_keys(wf_name, f"{job_name}.steps[{s_idx}].env", step.get("env"))
            uses = str(step.get("uses", ""))
            assert not FORBIDDEN_P5_14_QEMU_RE.search(uses), (
                f"{wf_name}:{job_name}: QEMU action `{uses}` is forbidden in P5-14 native pipeline"
            )
            assert not FORBIDDEN_R4_REGISTRY_RE.search(uses), (
                f"{wf_name}:{job_name}: P5-14 must never use registry/push action `{uses}`"
            )
            assert not FORBIDDEN_R4_ATTESTATION_RE.search(uses), (
                f"{wf_name}:{job_name}: P5-14 must never invoke GitHub Artifact Attestations `{uses}`"
            )
            if uses.startswith("actions/upload-artifact@"):
                upload_steps.append(step)
            if uses.startswith("actions/download-artifact@"):
                download_steps.append(step)

            run_cmd = str(step.get("run", ""))
            if not run_cmd:
                continue
            job_runs.append(run_cmd)
            all_run_chunks.append(run_cmd)
            collapsed = re.sub(r"\\\r?\n\s*", " ", run_cmd)
            for raw_line in collapsed.splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                assert not FORBIDDEN_R4_REGISTRY_RE.search(line), (
                    f"{wf_name}:{job_name}: P5-14 forbids registry output/push: `{line}`"
                )
                assert not FORBIDDEN_R4_ATTESTATION_RE.search(line), (
                    f"{wf_name}:{job_name}: P5-14 forbids GitHub Artifact Attestations: `{line}`"
                )
                if re.search(r"\bdocker\s+buildx\s+build\b", line):
                    job_buildx_cmds.append(line)

        job_run_text = "\n".join(job_runs)

        if job_name == "preflight-and-mirror-verify":
            assert not job_buildx_cmds, f"{wf_name}:{job_name}: preflight job must not run docker buildx build"
            for required_cmd in (
                "scripts/validate_workflows.py",
                "tests/contract/validate_secrets.py",
                "tests/contract/test_oci_merge_and_native_pipeline.py",
                "scripts/extract_alpine_keys_from_base_images.sh",
                "verify-https-mirror",
            ):
                assert required_cmd in job_run_text, (
                    f"{wf_name}:{job_name}: missing required preflight step `{required_cmd}`"
                )
            assert len(upload_steps) == 1, f"{wf_name}:{job_name}: expected 1 compact preflight evidence upload"
            assert (upload_steps[0].get("with") or {}).get("retention-days") == 1, (
                f"{wf_name}:{job_name}: intermediate preflight evidence must set retention-days: 1"
            )

        elif job_name in ("build-native-amd64", "build-native-arm64"):
            expected_plat = spec["platform"]
            expected_arch = spec["expected_arch"]
            outputs = job.get("outputs") or {}
            for out_key in ("tar_filename", "tar_sha256", "tar_bytes"):
                assert out_key in outputs, f"{wf_name}:{job_name}: missing required job output `{out_key}`"

            assert "uname -m" in job_run_text, (
                f"{wf_name}:{job_name}: must explicitly assert native architecture via `uname -m`"
            )
            assert "docker info" in job_run_text and "{{.Architecture}}" in job_run_text, (
                f"{wf_name}:{job_name}: must explicitly assert native Docker architecture metadata"
            )
            jenv = job.get("env") or {}
            assert jenv.get("EXPECTED_UNAME_ARCH") == expected_arch, (
                f"{wf_name}:{job_name}: EXPECTED_UNAME_ARCH must be `{expected_arch}`"
            )
            assert jenv.get("APK_REPOSITORY_BASE") == "${{ vars.FERQORA_APK_REPOSITORY_BASE }}", (
                f"{wf_name}:{job_name}: must bind APK_REPOSITORY_BASE to vars.FERQORA_APK_REPOSITORY_BASE"
            )
            assert str(jenv.get("MAX_ARCH_TAR_BYTES")) == "100000000", (
                f"{wf_name}:{job_name}: MAX_ARCH_TAR_BYTES must be strictly '100000000', got {jenv.get('MAX_ARCH_TAR_BYTES')!r}"
            )
            assert len(job_buildx_cmds) == len(R4_EXPECTED_BUILDX_TARGETS), (
                f"{wf_name}:{job_name}: must declare exactly {len(R4_EXPECTED_BUILDX_TARGETS)} explicit "
                f"`docker buildx build` commands for `{expected_plat}`, got {len(job_buildx_cmds)}"
            )
            matched_targets: set[str] = set()
            for cmd in job_buildx_cmds:
                assert "--push" not in cmd and "push=true" not in cmd and "type=registry" not in cmd and "--load" not in cmd, (
                    f"{wf_name}:{job_name}: Buildx command must never push, load, or enable registry output: `{cmd}`"
                )
                assert re.search(r"--provenance=false(?:\s|$)", cmd), (
                    f"{wf_name}:{job_name}: Buildx command must explicitly set `--provenance=false`: `{cmd}`"
                )
                assert not re.search(r"--provenance=(?:true|mode=)", cmd), (
                    f"{wf_name}:{job_name}: Buildx command must not enable provenance: `{cmd}`"
                )
                assert re.search(r"--sbom=false(?:\s|$)", cmd), (
                    f"{wf_name}:{job_name}: Buildx command must explicitly set `--sbom=false`: `{cmd}`"
                )
                assert not re.search(r"--sbom=true", cmd), (
                    f"{wf_name}:{job_name}: Buildx command must not enable SBOM attestation: `{cmd}`"
                )
                assert re.search(
                    rf"--platform(?:=|\s+)['\"]?{re.escape(expected_plat)}['\"]?(?:\s|$)",
                    cmd,
                ), (
                    f"{wf_name}:{job_name}: Buildx command must target native `--platform {expected_plat}` only: `{cmd}`"
                )
                assert re.search(r"--output(?:=|\s+)['\"]?type=oci,tar=false,dest=[^'\"\s]+['\"]?(?:\s|$)", cmd), (
                    f"{wf_name}:{job_name}: Buildx command must use `--output type=oci,tar=false,dest=...`: `{cmd}`"
                )
                for img_name, dockerfile in R4_EXPECTED_BUILDX_TARGETS:
                    if dockerfile in cmd and f"/{img_name}" in cmd:
                        assert img_name not in matched_targets, (
                            f"{wf_name}:{job_name}: duplicate Buildx build command for `{img_name}`"
                        )
                        matched_targets.add(img_name)
                        break
                else:
                    raise AssertionError(
                        f"{wf_name}:{job_name}: Buildx command does not match authoritative FERQORA image: `{cmd}`"
                    )
            missing_targets = [img for img, _ in R4_EXPECTED_BUILDX_TARGETS if img not in matched_targets]
            assert not missing_targets, f"{wf_name}:{job_name}: missing Buildx commands for: {missing_targets}"

            assert "scripts/merge_oci_layouts.py pack-arch" in job_run_text, (
                f"{wf_name}:{job_name}: must pack single-arch OCI layouts via `scripts/merge_oci_layouts.py pack-arch`"
            )
            assert "--max-bytes" in job_run_text, (
                f"{wf_name}:{job_name}: pack-arch must explicitly enforce `--max-bytes` before upload"
            )
            assert "sha256sum" in job_run_text, (
                f"{wf_name}:{job_name}: must verify TAR SHA-256 before upload"
            )
            assert len(upload_steps) == 1, f"{wf_name}:{job_name}: expected exactly 1 single-arch TAR upload step"
            u_with = upload_steps[0].get("with") or {}
            assert u_with.get("archive") is False, (
                f"{wf_name}:{job_name}: single-file TAR upload must set `archive: false`"
            )
            assert u_with.get("retention-days") == 1, (
                f"{wf_name}:{job_name}: intermediate TAR upload must set `retention-days: 1`"
            )
            assert u_with.get("if-no-files-found") == "error", (
                f"{wf_name}:{job_name}: intermediate TAR upload must set `if-no-files-found: error`"
            )

        elif job_name == "aggregate-verify-and-bundle":
            assert not job_buildx_cmds, f"{wf_name}:{job_name}: aggregation job must not run docker buildx build"
            jenv = job.get("env") or {}
            assert str(jenv.get("MAX_ARCH_TAR_BYTES")) == "100000000", (
                f"{wf_name}:{job_name}: MAX_ARCH_TAR_BYTES must be strictly '100000000', got {jenv.get('MAX_ARCH_TAR_BYTES')!r}"
            )
            assert str(jenv.get("MAX_COMBINED_TRANSPORT_BYTES")) == "200000000", (
                f"{wf_name}:{job_name}: MAX_COMBINED_TRANSPORT_BYTES must be strictly '200000000'"
            )
            assert len(download_steps) == 3, (
                f"{wf_name}:{job_name}: expected 3 download-artifact steps (preflight + amd64 + arm64), got {len(download_steps)}"
            )
            for d_step in download_steps:
                d_with = d_step.get("with") or {}
                assert d_with.get("digest-mismatch") == "error", (
                    f"{wf_name}:{job_name}: download-artifact must set `digest-mismatch: error`"
                )
            for required_snippet in (
                "scripts/merge_oci_layouts.py merge",
                "--max-per-arch-bytes",
                "--max-combined-bytes",
                "scripts/collect_container_supply_chain.py",
                "--strict-oci-index",
                "scripts/generate_release_artifacts.py",
                "scripts/verify-release-artifacts.sh",
                "--allow-unsigned-local",
                "sha256sum",
            ):
                assert required_snippet in job_run_text, (
                    f"{wf_name}:{job_name}: missing required aggregation snippet `{required_snippet}`"
                )
            assert len(upload_steps) == 1, f"{wf_name}:{job_name}: expected 1 final sanitized evidence upload"
            u_with = upload_steps[0].get("with") or {}
            assert u_with.get("retention-days") == 14, (
                f"{wf_name}:{job_name}: final evidence artifact must set `retention-days: 14`"
            )

    combined_runs = "\n".join(all_run_chunks)
    for native_var in REQUIRED_R4_NATIVE_ENV_REFS:
        assert f"${{{native_var}}}" in combined_runs or f"${native_var}" in combined_runs, (
            f"{wf_name}: P5-14 workflow steps must reference native runner variable `{native_var}` directly"
        )


def _strip_outer_parens(expr: str) -> str:
    s = expr.strip()
    if s.startswith("${{") and s.endswith("}}"):
        s = s[3:-2].strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        in_quote = False
        closes_at_end = True
        for i, ch in enumerate(s):
            if ch == "'":
                in_quote = not in_quote
            elif not in_quote:
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0 and i < len(s) - 1:
                        closes_at_end = False
                        break
        if closes_at_end and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s


def _split_top_level(expr: str, op: str) -> list[str]:
    """Split a GitHub Actions boolean expression on top-level `||` or `&&` outside quotes/parens."""
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_quote = False
    i = 0
    n = len(expr)
    op_len = len(op)
    while i < n:
        ch = expr[i]
        if ch == "'":
            in_quote = not in_quote
            buf.append(ch)
            i += 1
        elif not in_quote:
            if ch == "(":
                depth += 1
                buf.append(ch)
                i += 1
            elif ch == ")":
                depth -= 1
                if depth < 0:
                    raise AssertionError(f"Unbalanced parentheses in job if expression: {expr!r}")
                buf.append(ch)
                i += 1
            elif depth == 0 and expr[i : i + op_len] == op:
                parts.append("".join(buf).strip())
                buf = []
                i += op_len
            else:
                buf.append(ch)
                i += 1
        else:
            buf.append(ch)
            i += 1
    if in_quote or depth != 0:
        raise AssertionError(f"Malformed quotes or parentheses in job if expression: {expr!r}")
    tail = "".join(buf).strip()
    if tail or parts:
        parts.append(tail)
    return parts


def _parse_equality_conjuncts(branch_expr: str) -> dict[str, str]:
    """
    Parse one `||` disjunct into exact `lhs == 'literal'` conjuncts.
    Rejects empty clauses, tautologies, `always()`, `!=`, and unparseable/decorative bypasses.
    """
    branch = _strip_outer_parens(branch_expr)
    assert branch, "Empty disjunct in signing job `if:` condition"
    conjuncts = _split_top_level(branch, "&&")
    assert conjuncts and all(c for c in conjuncts), f"Malformed && clause in `{branch_expr}`"

    equalities: dict[str, str] = {}
    for raw_c in conjuncts:
        c = _strip_outer_parens(raw_c)
        assert "||" not in c, f"Nested `||` inside conjunct `{c}` not permitted in strict signing guard"
        m = EQUALITY_CLAUSE_RE.match(c)
        if m:
            lhs, rhs = m.group(1), m.group(2)
        else:
            rm = REVERSED_EQUALITY_CLAUSE_RE.match(c)
            assert rm, (
                f"Unsupported or non-equality signing guard clause `{c}`; "
                "future signing jobs must use explicit exact-equality clauses only"
            )
            rhs, lhs = rm.group(1), rm.group(2)
        assert lhs not in equalities or equalities[lhs] == rhs, (
            f"Contradictory equality clauses for `{lhs}` in signing guard"
        )
        equalities[lhs] = rhs
    return equalities


def validate_future_signing_job_policy(
    wf_name: str,
    job_name: str,
    job: dict[str, Any],
    triggers: dict[str, Any] | None = None,
    top_permissions: Any = None,
) -> dict[str, str]:
    """
    P5-13B-A5-R3 hardened future signing security invariant (separately testable while the
    active release workflow remains quarantined).

    Explicitly separates declarative YAML checks (`ENVIRONMENT_DECLARATION: STRUCTURALLY_VALID`)
    from external GitHub server-side enforcement (`ENVIRONMENT_SERVER_PROTECTION: EXTERNAL_VERIFICATION_REQUIRED`).
    """
    assert isinstance(job, dict), f"{wf_name}:{job_name}: signing job must be a mapping"

    # B1. Top-level least-privilege enforcement (must NEVER elevate OIDC/publication at workflow level)
    if top_permissions is not None:
        assert top_permissions != "write-all", f"{wf_name}: forbidden top-level write-all permissions"
        if isinstance(top_permissions, dict):
            assert top_permissions.get("id-token") != "write", (
                f"{wf_name}: id-token: write must NEVER be granted at top-level workflow permissions"
            )
            assert top_permissions.get("attestations") != "write", (
                f"{wf_name}: attestations: write must NEVER be granted at top-level workflow permissions"
            )
            assert top_permissions.get("contents") != "write", (
                f"{wf_name}: contents: write must NEVER be granted at top-level workflow permissions"
            )
            assert top_permissions.get("packages") != "write", (
                f"{wf_name}: packages: write must NEVER be granted at top-level workflow permissions"
            )

    # B1. Job-level OIDC requirement & strict least-privilege scope enforcement
    jperms = job.get("permissions")
    assert isinstance(jperms, dict) and jperms != "write-all", (
        f"{wf_name}:{job_name}: future signing job must declare explicit least-privilege permissions mapping"
    )
    assert jperms.get("id-token") == "write", (
        f"{wf_name}:{job_name}: future keyless signing job must explicitly declare job-level `id-token: write`"
    )
    assert jperms.get("contents") != "write", f"{wf_name}:{job_name}: signing job must not hold contents: write"
    assert jperms.get("packages") != "write", f"{wf_name}:{job_name}: signing job must not hold packages: write"
    for scope, level in jperms.items():
        allowed_levels = ALLOWED_FUTURE_SIGNER_PERMS.get(scope)
        assert allowed_levels is not None and level in allowed_levels, (
            f"{wf_name}:{job_name}: forbidden or excessive permission `{scope}: {level}` on future signing job"
        )

    # B3. Declarative Protected Environment binding (does NOT prove server-side GitHub enforcement)
    env_cfg = job.get("environment")
    env_name = env_cfg.get("name") if isinstance(env_cfg, dict) else env_cfg
    assert env_name == "release-signing", (
        f"{wf_name}:{job_name}: future signing job must declare Protected Environment 'release-signing'"
    )

    # B2. Structural trigger checks (no PR/workflow_run/schedule/push/tag-only trigger bypass)
    assert isinstance(triggers, dict) and triggers, (
        f"{wf_name}: future signing workflow triggers must be explicitly provided and validated"
    )
    assert "pull_request" not in triggers, f"{wf_name}: future signing workflow must never run on pull_request"
    assert "pull_request_target" not in triggers, f"{wf_name}: future signing workflow must never run on pull_request_target"
    assert "workflow_run" not in triggers, f"{wf_name}: future signing workflow must never run on workflow_run"
    assert "schedule" not in triggers, f"{wf_name}: future signing workflow must never run on schedule"
    assert "push" not in triggers, (
        f"{wf_name}: automatic push/tag trigger alone cannot authorize future keyless signing"
    )
    assert set(triggers.keys()) == {"workflow_dispatch"}, (
        f"{wf_name}: future signing triggers must be explicit workflow_dispatch only, got {sorted(triggers.keys())}"
    )
    wd_cfg = triggers.get("workflow_dispatch")
    if isinstance(wd_cfg, dict) and wd_cfg.get("inputs"):
        wd_inputs = wd_cfg["inputs"]
        sm_cfg = wd_inputs.get("signing_mode") or {}
        assert sm_cfg.get("default") == "dry-run-unsigned", (
            f"{wf_name}: future signing workflow_dispatch signing_mode MUST default to 'dry-run-unsigned'"
        )
        rekor_cfg = wd_inputs.get("confirm_rekor_public_disclosure") or {}
        assert (rekor_cfg.get("default") or "") == "", (
            f"{wf_name}: future signing workflow_dispatch confirm_rekor_public_disclosure MUST default to empty string"
        )

    # B2. Structural parsing of `job.if`: every single `||` branch must enforce all 4 boundaries
    job_if_raw = job.get("if")
    assert isinstance(job_if_raw, str) and job_if_raw.strip(), (
        f"{wf_name}:{job_name}: future signing job must declare an explicit non-empty `if:` authorization guard"
    )
    disjuncts = _split_top_level(_strip_outer_parens(job_if_raw), "||")
    assert disjuncts, f"{wf_name}:{job_name}: empty `if:` condition"
    for branch in disjuncts:
        eqs = _parse_equality_conjuncts(branch)
        assert eqs.get("github.event_name") == "workflow_dispatch", (
            f"{wf_name}:{job_name}: branch `{branch}` must enforce `github.event_name == 'workflow_dispatch'` "
            "(tag pushes alone cannot authorize signing)"
        )
        assert eqs.get("github.ref") in TRUSTED_FUTURE_REF_EXACT, (
            f"{wf_name}:{job_name}: branch `{branch}` must enforce pinned trusted ref equality "
            f"(got `github.ref == {eqs.get('github.ref')!r}`; arbitrary branch dispatch forbidden)"
        )
        assert eqs.get("inputs.signing_mode") == "authorized-oidc-sign", (
            f"{wf_name}:{job_name}: branch `{branch}` must enforce `inputs.signing_mode == 'authorized-oidc-sign'`"
        )
        assert eqs.get("inputs.confirm_rekor_public_disclosure") == REQUIRED_REKOR_CONFIRMATION_VALUE, (
            f"{wf_name}:{job_name}: branch `{branch}` must enforce exact conditional equality on "
            "`inputs.confirm_rekor_public_disclosure` (decorative strings are rejected)"
        )

    # B1/B4. Inspect entire serialized job (env + steps) for long-lived keys, tlog bypasses, publication
    serialized_job = yaml.safe_dump(job)
    assert not FORBIDDEN_LONG_LIVED_SIGNING_KEY_RE.search(serialized_job), (
        f"{wf_name}:{job_name}: future signing job must never reference long-lived signing keys"
    )
    assert not FORBIDDEN_TLOG_BYPASS_RE.search(serialized_job), (
        f"{wf_name}:{job_name}: future signing job must never disable Rekor/SCT or use synthetic trust roots"
    )
    assert not FORBIDDEN_PUBLICATION_RE.search(serialized_job), (
        f"{wf_name}:{job_name}: future signing job must not publish GitHub Releases or OCI images"
    )

    step_runs = [str(s.get("run", "")) for s in job.get("steps", []) if isinstance(s, dict)]
    job_runs = "\n".join(step_runs)
    assert "--tlog-upload=true" in job_runs, (
        f"{wf_name}:{job_name}: future public-good signing job must explicitly require --tlog-upload=true"
    )

    sign_idx = next((i for i, r in enumerate(step_runs) if "cosign sign-blob" in r), -1)
    assert sign_idx >= 0, f"{wf_name}:{job_name}: future signing job missing cosign sign-blob step"
    post_sign_runs = "\n".join(step_runs[sign_idx + 1 :])
    assert "--allow-unsigned-local" not in post_sign_runs, (
        f"{wf_name}:{job_name}: post-signing verification must NEVER pass --allow-unsigned-local"
    )
    for req_flag in (
        "--certificate-identity",
        "--certificate-oidc-issuer",
        "--expected-repository",
        "--expected-workflow",
        "--expected-commit",
        "--expected-builder-id",
    ):
        assert req_flag in post_sign_runs, (
            f"{wf_name}:{job_name}: post-signing verification step missing required flag '{req_flag}'"
        )

    return {
        "ENVIRONMENT_DECLARATION": "STRUCTURALLY_VALID",
        "ENVIRONMENT_SERVER_PROTECTION": "EXTERNAL_VERIFICATION_REQUIRED",
        "FUTURE_SIGNER_ID_TOKEN_PERMISSION": "JOB_LEVEL_WRITE_VERIFIED",
        "TAG_SIGNING_AUTHORIZATION_GUARD": "STRUCTURAL_EXACT_MATCH_VERIFIED",
    }


def validate_workflows_dir(wf_dir: Path) -> tuple[list[str], int, int]:
    files = sorted(wf_dir.glob("*.yml"))
    assert files, f"No workflow files found under {wf_dir}"

    total_jobs = 0
    total_pinned_actions = 0

    for wf in files:
        raw_text = wf.read_text(encoding="utf-8")
        assert not SECRET_LEAK_RE.search(raw_text), f"{wf.name}: possible hardcoded secret detected"
        assert not FORBIDDEN_CI_STRIPE_SECRET_RE.search(raw_text), (
            f"{wf.name}: P5-10C policy forbids storing or referencing STRIPE_* secrets in GitHub Actions workflows"
        )
        assert not FORBIDDEN_CI_LIVE_IGNORED_RE.search(raw_text), (
            f"{wf.name}: P5-10C policy forbids executing --ignored live Stripe tests in GitHub Actions CI"
        )
        assert not FORBIDDEN_LONG_LIVED_SIGNING_KEY_RE.search(raw_text), (
            f"{wf.name}: P5-11A/R2 policy forbids long-lived signing key secrets; use keyless OIDC only when authorized"
        )
        assert not FORBIDDEN_TLOG_BYPASS_RE.search(raw_text), (
            f"{wf.name}: P5-11A/R2 policy forbids disabling Rekor/SCT verification or using synthetic trust roots in workflows"
        )
        assert not FORBIDDEN_PUBLICATION_RE.search(raw_text), (
            f"{wf.name}: P5-11B/R2 policy forbids accidental GitHub Release or OCI registry publication commands/actions"
        )

        data = yaml.safe_load(raw_text)
        assert isinstance(data, dict), f"{wf.name}: invalid YAML mapping"

        triggers = data.get("on", data.get(True))
        assert triggers, f"{wf.name}: missing trigger section"
        if isinstance(triggers, dict):
            assert "pull_request_target" not in triggers, f"{wf.name}: forbidden pull_request_target trigger"
            assert "workflow_run" not in triggers, f"{wf.name}: forbidden workflow_run trigger (CI pass must not auto-trigger release)"
            if wf.name == "release.yml":
                assert "pull_request" not in triggers, "release.yml must never execute on pull_request"
                assert "push" not in triggers, (
                    "P5-13B-A5-R2 quarantine forbids automatic push/tag triggers in release.yml"
                )
                assert set(triggers.keys()) == {"workflow_dispatch"}, (
                    f"Quarantined release.yml must declare ONLY unsigned workflow_dispatch, got {sorted(triggers.keys())}"
                )
                wd_cfg = triggers.get("workflow_dispatch")
                assert isinstance(wd_cfg, dict), "release.yml workflow_dispatch must be a mapping"
                wd_inputs = wd_cfg.get("inputs") or {}
                assert "confirm_rekor_public_disclosure" not in wd_inputs, (
                    "P5-13B-A5-R2 quarantine forbids Rekor confirmation input in active release.yml"
                )
                signing_mode_cfg = wd_inputs.get("signing_mode") or {}
                assert signing_mode_cfg.get("default") == "dry-run-unsigned", (
                    "release.yml workflow_dispatch signing_mode MUST default to 'dry-run-unsigned'"
                )
                mode_options = signing_mode_cfg.get("options")
                assert mode_options == ["dry-run-unsigned"], (
                    f"Quarantined release.yml signing_mode options must be strictly ['dry-run-unsigned'], got {mode_options}"
                )
                for inp_name, inp_cfg in wd_inputs.items():
                    inp_dump = yaml.safe_dump(inp_cfg or {})
                    assert "authorized-oidc-sign" not in inp_dump, (
                        f"release.yml input '{inp_name}' must not offer 'authorized-oidc-sign' under quarantine"
                    )
            if wf.name in ("stripe-test-mode.yml", "stripe-test-mode-live.yml"):
                assert set(triggers.keys()) == {"workflow_dispatch"}, (
                    f"{wf.name} must trigger ONLY on explicit workflow_dispatch, got {sorted(triggers.keys())}"
                )
            if wf.name == "p5-13b-a5-r4-runner-verification.yml":
                # P5-13B-A5-R4 isolated runner verification harness policy
                assert set(triggers.keys()) == {"push"}, (
                    f"{wf.name} must trigger ONLY on `push` to the exact R4 branch, got {sorted(triggers.keys())}"
                )
                push_cfg = triggers.get("push")
                assert isinstance(push_cfg, dict) and set(push_cfg.keys()) == {"branches"}, (
                    f"{wf.name} push trigger must specify ONLY `branches` (no tags/paths), got {push_cfg}"
                )
                assert push_cfg.get("branches") == ["feat/phase-5-13b-a5-r4-runner-verification"], (
                    f"{wf.name} push.branches must match exact R4 branch only, got {push_cfg.get('branches')}"
                )
                assert not re.search(r"\bsecrets\.[A-Za-z_]", raw_text), (
                    f"{wf.name}: R4 verification harness must not reference secrets"
                )
                assert "--skip-db-update" not in raw_text, (
                    f"{wf.name}: R4 remote runner must allow normal Trivy DB update (no --skip-db-update)"
                )
                assert "--scanners secret" not in raw_text, (
                    f"{wf.name}: R4 remote runner must run full vulnerability DB scans (not --scanners secret)"
                )
                assert "--synthetic-container-supply-chain" not in raw_text, (
                    f"{wf.name}: R4 remote runner must not use synthetic supply-chain fixtures"
                )
                assert "--push" not in raw_text, f"{wf.name}: R4 remote runner must never use --push"
            if wf.name == "p5-14-dual-arch-mirror-verification.yml":
                # P5-14 dedicated dual-arch immutable mirror verification harness policy (AUTH-R6-08-B)
                assert set(triggers.keys()) == {"push"}, (
                    f"{wf.name} must trigger ONLY on `push` to the exact verification branch, got {sorted(triggers.keys())}"
                )
                push_cfg = triggers.get("push")
                assert isinstance(push_cfg, dict) and set(push_cfg.keys()) == {"branches"}, (
                    f"{wf.name} push trigger must specify ONLY `branches` (no tags/paths), got {push_cfg}"
                )
                assert push_cfg.get("branches") == ["verify/phase-5-14-dual-arch-verification-run"], (
                    f"{wf.name} push.branches must match exact P5-14 verification branch only, got {push_cfg.get('branches')}"
                )
                assert not re.search(r"\bsecrets\.[A-Za-z_]", raw_text), (
                    f"{wf.name}: P5-14 verification harness must not reference secrets"
                )
                assert "verify-https-mirror" in raw_text, (
                    f"{wf.name}: P5-14 verification harness must run scripts/verify_apk_mirror.py verify-https-mirror"
                )
                assert "--alpine-keys-dir" in raw_text, (
                    f"{wf.name}: P5-14 verification harness must verify official Alpine RSA keys"
                )
                assert "vars.FERQORA_APK_REPOSITORY_BASE" in raw_text, (
                    f"{wf.name}: P5-14 verification harness must consume explicit vars.FERQORA_APK_REPOSITORY_BASE"
                )
                assert "|| 'https://dl-cdn.alpinelinux.org" not in raw_text, (
                    f"{wf.name}: P5-14 verification harness must not fall back to rolling dl-cdn.alpinelinux.org"
                )
                assert "--skip-db-update" not in raw_text, (
                    f"{wf.name}: P5-14 remote runner must allow normal Trivy DB update (no --skip-db-update)"
                )
                assert "--scanners secret" not in raw_text, (
                    f"{wf.name}: P5-14 remote runner must run full vulnerability DB scans"
                )
                assert "--synthetic-container-supply-chain" not in raw_text, (
                    f"{wf.name}: P5-14 remote runner must not use synthetic supply-chain fixtures"
                )
                assert "--push" not in raw_text, f"{wf.name}: P5-14 remote runner must never use --push"

        assert "permissions" in data, f"{wf.name}: missing top-level least-privilege permissions"
        top_perms = data["permissions"]
        assert top_perms != "write-all", f"{wf.name}: forbidden write-all permissions"
        if isinstance(top_perms, dict):
            assert top_perms.get("id-token") != "write", f"{wf.name}: id-token: write must never be top-level"
            assert top_perms.get("attestations") != "write", f"{wf.name}: attestations: write must never be top-level"
            assert top_perms.get("packages") != "write", f"{wf.name}: packages: write must not be top-level"
            assert top_perms.get("contents") != "write", f"{wf.name}: contents: write must not be top-level"

        assert "concurrency" in data, f"{wf.name}: missing concurrency configuration"

        jobs = data.get("jobs", {})
        assert jobs, f"{wf.name}: no jobs defined"
        if wf.name == "p5-13b-a5-r4-runner-verification.yml":
            _validate_r4_buildx_and_oci_contract(wf.name, data, jobs)
        if wf.name == "p5-14-dual-arch-mirror-verification.yml":
            _validate_p5_14_native_dual_arch_contract(wf.name, data, jobs, raw_text)
        if wf.name == "ci.yml":
            # CI-2: Every job in ci.yml that builds production Docker images (directly or via Compose E2E)
            # MUST bind APK_REPOSITORY_BASE to vars.FERQORA_APK_REPOSITORY_BASE and fail closed if unset/rolling CDN.
            ci_apk_build_jobs = (
                "docker-build-and-security-scan",
                "e2e-p5-01-clean-room-install",
                "e2e-p5-03-pilot-readiness-dr",
                "e2e-p5-04-rpo-rto-drill",
            )
            for bjob_name in ci_apk_build_jobs:
                assert bjob_name in jobs, f"ci.yml: expected build/E2E job `{bjob_name}`"
                bjob_yaml = yaml.safe_dump(jobs[bjob_name])
                assert "vars.FERQORA_APK_REPOSITORY_BASE" in bjob_yaml, (
                    f"ci.yml:{bjob_name}: must propagate `APK_REPOSITORY_BASE: ${{{{ vars.FERQORA_APK_REPOSITORY_BASE }}}}`"
                )
                assert "APK_REPOSITORY_BASE" in bjob_yaml, (
                    f"ci.yml:{bjob_name}: missing APK_REPOSITORY_BASE environment binding"
                )
                assert "|| 'https://dl-cdn.alpinelinux.org" not in bjob_yaml and ":-https://dl-cdn.alpinelinux.org" not in bjob_yaml, (
                    f"ci.yml:{bjob_name}: rolling dl-cdn.alpinelinux.org fallback is forbidden"
                )
                if bjob_name.startswith("e2e-"):
                    jenv = jobs[bjob_name].get("env") or {}
                    assert jenv.get("APK_REPOSITORY_BASE") == "${{ vars.FERQORA_APK_REPOSITORY_BASE }}", (
                        f"ci.yml:{bjob_name}: job-level env must set APK_REPOSITORY_BASE to `${{{{ vars.FERQORA_APK_REPOSITORY_BASE }}}}`"
                    )
            # CI-1: docker-build-and-security-scan must use static key extraction (no ARM64 docker run)
            db_yaml = yaml.safe_dump(jobs["docker-build-and-security-scan"])
            assert "scripts/extract_alpine_keys_from_base_images.sh" in db_yaml, (
                "ci.yml:docker-build-and-security-scan must use scripts/extract_alpine_keys_from_base_images.sh for static ARM64/AMD64 key extraction"
            )
            # AUTH-R6-07-R1: contracts-security-sdks runs validate_migrations.py & verify_owner_approval_projection.py,
            # which check historical Git commit ancestry & blobs; its checkout MUST set fetch-depth: 0.
            cs_steps = jobs["contracts-security-sdks"].get("steps") or []
            cs_checkouts = [s for s in cs_steps if str(s.get("uses", "")).startswith("actions/checkout@")]
            assert cs_checkouts and (cs_checkouts[0].get("with") or {}).get("fetch-depth") == 0, (
                "ci.yml:contracts-security-sdks checkout must set `fetch-depth: 0` for Git provenance validators"
            )
        for job_name, job in jobs.items():
            total_jobs += 1
            assert isinstance(job, dict), f"{wf.name}:{job_name}: job must be a mapping"
            assert "timeout-minutes" in job and isinstance(job["timeout-minutes"], int) and 1 <= job["timeout-minutes"] <= 90, (
                f"{wf.name}:{job_name}: missing or out-of-range timeout-minutes (1..=90)"
            )
            assert "permissions" in job, f"{wf.name}:{job_name}: missing explicit job-level permissions"
            jperms = job["permissions"]
            assert jperms != "write-all", f"{wf.name}:{job_name}: forbidden write-all permissions"
            if isinstance(jperms, dict):
                assert jperms.get("id-token") != "write", (
                    f"{wf.name}:{job_name}: id-token: write forbidden under P5-13B-A5-R2 quarantine"
                )
                assert jperms.get("attestations") != "write", (
                    f"{wf.name}:{job_name}: attestations: write forbidden under P5-13B-A5-R2 quarantine"
                )
                assert jperms.get("packages") != "write", (
                    f"{wf.name}:{job_name}: packages: write forbidden before authorized publishing gate"
                )
                assert jperms.get("contents") != "write", (
                    f"{wf.name}:{job_name}: contents: write forbidden (no automatic release publication)"
                )

            if wf.name == "release.yml":
                assert "sign" not in job_name.lower() and "attest" not in job_name.lower(), (
                    f"{wf.name}:{job_name}: active release signing/attestation job forbidden under P5-13B-A5-R2 quarantine"
                )
                env_cfg = job.get("environment")
                assert env_cfg is None, (
                    f"{wf.name}:{job_name}: environment declaration forbidden under quarantine (prevents auto-creating unprotected environment)"
                )

            if wf.name == "p5-13b-a5-r4-runner-verification.yml":
                assert job.get("runs-on") == "ubuntu-latest", (
                    f"{wf.name}:{job_name}: verification harness must run on GitHub-hosted ubuntu-latest only"
                )
                assert job.get("environment") is None, (
                    f"{wf.name}:{job_name}: verification harness must not declare deployment environments"
                )
                assert isinstance(jperms, dict) and jperms == {"contents": "read"}, (
                    f"{wf.name}:{job_name}: verification harness permissions must be strictly {{'contents': 'read'}}, got {jperms}"
                )

            qemu_configured = False
            for step in job.get("steps", []):
                uses = step.get("uses", "")
                if uses:
                    assert not FORBIDDEN_QUARANTINE_SIGN_ACTION_RE.search(uses), (
                        f"{wf.name}:{job_name}: signing/attestation action '{uses}' forbidden under P5-13B-A5-R2 quarantine"
                    )
                if uses and not uses.startswith("./") and not uses.startswith("docker://"):
                    assert "@" in uses, f"{wf.name}:{job_name}: unpinned action {uses}"
                    ref = uses.split("@", 1)[1].strip()
                    assert SHA_RE.match(ref), (
                        f"{wf.name}:{job_name}: action '{uses}' is NOT pinned to a 40-char commit SHA"
                    )
                    total_pinned_actions += 1
                    if uses.startswith("docker/setup-qemu-action@"):
                        qemu_configured = True

                    if uses.startswith("actions/checkout@"):
                        with_cfg = step.get("with") or {}
                        assert with_cfg.get("persist-credentials") is False, (
                            f"{wf.name}:{job_name}: actions/checkout must set persist-credentials: false"
                        )

                run_cmd = step.get("run", "")
                if run_cmd:
                    m = UNTRUSTED_INTERP_RE.search(run_cmd)
                    assert not m, (
                        f"{wf.name}:{job_name}: unsafe expression interpolation '{m.group(0)}' inside shell run block; pass via env:"
                    )
                    m_sign = FORBIDDEN_QUARANTINE_SIGN_RUN_RE.search(run_cmd)
                    assert not m_sign, (
                        f"{wf.name}:{job_name}: active signing/Fulcio/Rekor invocation '{m_sign.group(0)}' forbidden under P5-13B-A5-R2 quarantine"
                    )
                    # CI-1 guard: executing a foreign-arch ARM64 container via `docker run` on ubuntu-latest
                    # without prior SHA-pinned `docker/setup-qemu-action` fails with `exec format error`.
                    collapsed_run = re.sub(r"\\\r?\n\s*", " ", run_cmd)
                    for rline in collapsed_run.splitlines():
                        if re.search(r"\bdocker\s+run\b", rline) and re.search(r"--platform(?:=|\s+)['\"]?linux/arm64", rline):
                            assert qemu_configured, (
                                f"{wf.name}:{job_name}: `docker run --platform linux/arm64` requires prior SHA-pinned "
                                f"docker/setup-qemu-action or static `docker create` + `docker cp` extraction (CI-1)"
                            )

    return [f.name for f in files], total_jobs, total_pinned_actions


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--workflows-dir", default=str(DEFAULT_WF_DIR))
    args = parser.parse_args()
    names, total_jobs, total_pinned_actions = validate_workflows_dir(Path(args.workflows_dir))
    print(
        f"WORKFLOWS_VALIDATED: count={len(names)} ({', '.join(names)}), "
        f"jobs={total_jobs}, pinned_actions={total_pinned_actions}, security_checks=PASS, "
        f"release_quarantine=ENFORCED"
    )


if __name__ == "__main__":
    main()
