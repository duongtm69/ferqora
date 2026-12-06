#!/usr/bin/env python3
"""
FERQORA P5-13A — Container Reproducibility & Base-Image Lockfile Validator.

Enforces fail-closed supply-chain rules across:
1. deploy/compose/base-images.lock.json (schema, SHA-256 index & multi-arch platform digests, Trivy scanner pin, APK locks)
2. deploy/compose/Dockerfile.{api,worker,admin,storefront,proxy} (exact base-image digest parity, zero unpinned apk add/upgrade, SOURCE_DATE_EPOCH, non-root USER, HEALTHCHECK, /etc/ferqora-apk-manifest.txt)
3. deploy/compose/docker-compose.yml & deploy/pilot/docker-compose.pilot.yml (postgres:16-alpine digest parity)
4. scripts/generate_release_artifacts.py (consumes base-images.lock.json with zero stale hardcoded digests)
5. .github/workflows/ci.yml & .github/workflows/release.yml (pinned Trivy digest, CRITICAL+HIGH gating)
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
LOCKFILE_PATH = ROOT / "deploy" / "compose" / "base-images.lock.json"

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
FROM_RE = re.compile(
    r"^FROM\s+(?:--platform=\S+\s+)?(?P<ref>\S+)(?:\s+AS\s+(?P<stage>[A-Za-z0-9_-]+))?\s*$",
    re.IGNORECASE,
)
APK_PKG_PIN_RE = re.compile(r"^(?P<name>[a-zA-Z0-9._+-]+)=(?P<version>[0-9][a-zA-Z0-9._+-]*)$")


class ReproducibilityValidationError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


def fail(code: str, message: str) -> None:
    raise ReproducibilityValidationError(code, message)


def parse_dockerfile_statements(text: str) -> list[tuple[int, str]]:
    """Join backslash-continued lines while preserving starting line numbers."""
    statements: list[tuple[int, str]] = []
    current: list[str] = []
    start_line = 1
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not current:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = lineno
        if stripped.startswith("#"):
            continue
        if stripped.endswith("\\"):
            current.append(stripped[:-1].strip())
        else:
            current.append(stripped)
            statements.append((start_line, " ".join(part for part in current if part)))
            current = []
    if current:
        statements.append((start_line, " ".join(part for part in current if part)))
    return statements


def extract_apk_commands(run_body: str) -> list[str]:
    """Extract all `apk ...` subcommands from a shell RUN instruction."""
    commands: list[str] = []
    # Split on &&, ;, ||, or pipes
    for segment in re.split(r"\s*(?:&&|\|\||;|\|)\s*", run_body):
        seg = segment.strip()
        if seg.startswith("apk ") or seg == "apk":
            commands.append(seg)
    return commands


def parse_pinned_apk_add(
    cmd: str,
    dockerfile_rel: str,
    lineno: int,
    expected_alpine_branch: str | None = None,
    build_arg_name: str = "APK_REPOSITORY_BASE",
) -> dict[str, str]:
    tokens = cmd.split()
    if len(tokens) < 2 or tokens[0] != "apk":
        fail("INVALID_APK_COMMAND", f"{dockerfile_rel}:{lineno}: invalid apk command `{cmd}`")
    subcmd = tokens[1]
    if subcmd == "upgrade":
        fail(
            "UNPINNED_APK_UPGRADE_FORBIDDEN",
            f"{dockerfile_rel}:{lineno}: `apk upgrade` is prohibited; pin exact upgraded package revisions via `apk add --no-cache <pkg>=<ver>`",
        )
    if subcmd == "info":
        return {}
    if subcmd != "add":
        fail(
            "UNSUPPORTED_APK_SUBCOMMAND",
            f"{dockerfile_rel}:{lineno}: unsupported apk subcommand `{subcmd}` in `{cmd}`",
        )
    if "--allow-untrusted" in tokens[2:]:
        fail(
            "UNTRUSTED_APK_FORBIDDEN",
            f"{dockerfile_rel}:{lineno}: `--allow-untrusted` is prohibited; APK packages must be cryptographically signed",
        )
    if "--no-cache" not in tokens[2:]:
        fail(
            "APK_NO_CACHE_REQUIRED",
            f"{dockerfile_rel}:{lineno}: `apk add` must use `--no-cache`",
        )
    pkgs: dict[str, str] = {}
    repositories_file: str | None = None
    explicit_repos: list[str] = []
    i = 2
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--no-cache":
            i += 1
            continue
        if tok == "--repositories-file":
            if i + 1 >= len(tokens):
                fail("INVALID_APK_COMMAND", f"{dockerfile_rel}:{lineno}: missing value for `--repositories-file`")
            repositories_file = tokens[i + 1].strip("'\"")
            i += 2
            continue
        if tok == "--repository":
            if i + 1 >= len(tokens):
                fail("INVALID_APK_COMMAND", f"{dockerfile_rel}:{lineno}: missing value for `--repository`")
            explicit_repos.append(tokens[i + 1].strip("'\""))
            i += 2
            continue
        if tok.startswith("-"):
            fail(
                "UNSUPPORTED_APK_FLAG",
                f"{dockerfile_rel}:{lineno}: unexpected apk flag `{tok}` in `{cmd}`",
            )
        m = APK_PKG_PIN_RE.match(tok)
        if not m:
            fail(
                "UNPINNED_APK_PACKAGE_FORBIDDEN",
                f"{dockerfile_rel}:{lineno}: package `{tok}` is not pinned to an exact `<pkg>=<version>` constraint",
            )
        name = m.group("name")
        version = m.group("version")
        if name in pkgs:
            fail(
                "DUPLICATE_APK_PACKAGE_PIN",
                f"{dockerfile_rel}:{lineno}: duplicate package `{name}` in `{cmd}`",
            )
        pkgs[name] = version
        i += 1
    if not pkgs:
        fail(
            "EMPTY_APK_ADD_COMMAND",
            f"{dockerfile_rel}:{lineno}: `apk add` specified zero packages",
        )
    if repositories_file != "/dev/null":
        fail(
            "APK_REPOSITORIES_FILE_ISOLATION_REQUIRED",
            f"{dockerfile_rel}:{lineno}: `apk add` must set `--repositories-file /dev/null` to prevent silent fallback to mutable /etc/apk/repositories",
        )
    if expected_alpine_branch:
        expected_repos = [
            f"${{{build_arg_name}}}/{expected_alpine_branch}/main",
            f"${{{build_arg_name}}}/{expected_alpine_branch}/community",
        ]
        if explicit_repos != expected_repos:
            fail(
                "APK_REPOSITORY_BRANCH_MISMATCH",
                f"{dockerfile_rel}:{lineno}: explicit --repository list {explicit_repos} != expected {expected_repos}",
            )
    return pkgs


def validate_lockfile_structure(lock: dict[str, Any]) -> None:
    if lock.get("schema_version") != "ferqora.base-images.lock.v1":
        fail("INVALID_LOCKFILE_SCHEMA", f"Unexpected schema_version: {lock.get('schema_version')}")
    required_platforms = lock.get("required_platforms")
    if required_platforms != ["linux/amd64", "linux/arm64"]:
        fail(
            "MISSING_REQUIRED_PLATFORM",
            f"Lockfile required_platforms must be ['linux/amd64', 'linux/arm64'], got {required_platforms}",
        )
    if not isinstance(lock.get("source_date_epoch"), int) or lock["source_date_epoch"] <= 0:
        fail("INVALID_SOURCE_DATE_EPOCH", "Lockfile must define a positive integer source_date_epoch")

    repo_policy = lock.get("apk_repository_policy")
    if not isinstance(repo_policy, dict):
        fail("MISSING_APK_REPOSITORY_POLICY", "Lockfile must define `apk_repository_policy`")
    if repo_policy.get("build_arg_name") != "APK_REPOSITORY_BASE":
        fail("INVALID_APK_REPOSITORY_POLICY", "apk_repository_policy.build_arg_name must be APK_REPOSITORY_BASE")
    if "default_repository_base" in repo_policy:
        fail(
            "ROLLING_CDN_FALLBACK_FORBIDDEN",
            "apk_repository_policy must not define a default_repository_base (explicit immutable mirror required)",
        )
    if (
        repo_policy.get("explicit_mirror_required") is not True
        or repo_policy.get("default_repository_base_forbidden") is not True
        or repo_policy.get("rolling_cdn_fallback_forbidden") is not True
        or repo_policy.get("immutable_mirror_supported") is not True
        or repo_policy.get("fallback_to_base_repositories_forbidden") is not True
        or repo_policy.get("allow_untrusted_forbidden") is not True
    ):
        fail("INVALID_APK_REPOSITORY_POLICY", "apk_repository_policy boolean security flags must all be true")
    if repo_policy.get("required_apk_architectures") != ["x86_64", "aarch64"]:
        fail("INVALID_APK_REPOSITORY_POLICY", "required_apk_architectures must be ['x86_64', 'aarch64']")
    if repo_policy.get("required_repositories_per_branch") != ["main", "community"]:
        fail("INVALID_APK_REPOSITORY_POLICY", "required_repositories_per_branch must be ['main', 'community']")

    base_images = lock.get("base_images")
    if not isinstance(base_images, dict) or not base_images:
        fail("EMPTY_BASE_IMAGES_LOCK", "Lockfile base_images must be a non-empty object")

    expected_bases = {
        "rust:1-alpine",
        "alpine:3.20",
        "node:22-alpine",
        "nginx:alpine",
        "postgres:16-alpine",
    }
    if set(base_images.keys()) != expected_bases:
        fail(
            "UNREGISTERED_BASE_IMAGE",
            f"Lockfile base_images keys {sorted(base_images.keys())} != expected {sorted(expected_bases)}",
        )

    for image_name, meta in base_images.items():
        if meta.get("image") != image_name:
            fail("BASE_IMAGE_NAME_MISMATCH", f"base_images[{image_name}].image mismatch")
        index_digest = meta.get("index_digest", "")
        if not SHA256_RE.match(index_digest):
            fail("INVALID_BASE_IMAGE_DIGEST", f"{image_name} has invalid index_digest `{index_digest}`")
        expected_ref = f"{image_name}@{index_digest}"
        if meta.get("pinned_reference") != expected_ref:
            fail(
                "PINNED_REFERENCE_MISMATCH",
                f"{image_name} pinned_reference `{meta.get('pinned_reference')}` != `{expected_ref}`",
            )
        for superseded in meta.get("superseded_digests", []):
            if superseded == index_digest:
                fail(
                    "SUPERSEDED_DIGEST_ACTIVE",
                    f"{image_name} active index_digest `{index_digest}` is listed in superseded_digests",
                )
        platforms = meta.get("platforms")
        if not isinstance(platforms, dict):
            fail("MISSING_REQUIRED_PLATFORM", f"{image_name} missing platforms map")
        seen_platform_digests: set[str] = set()
        for plat in required_platforms:
            if plat not in platforms:
                fail("MISSING_REQUIRED_PLATFORM", f"{image_name} missing platform `{plat}`")
            pmeta = platforms[plat]
            pdigest = pmeta.get("digest", "")
            if not SHA256_RE.match(pdigest):
                fail("INVALID_PLATFORM_DIGEST", f"{image_name} ({plat}) has invalid digest `{pdigest}`")
            if pdigest == index_digest:
                fail(
                    "PLATFORM_MANIFEST_INCONSISTENT",
                    f"{image_name} ({plat}) platform digest equals index digest `{index_digest}`",
                )
            if pdigest in seen_platform_digests:
                fail(
                    "PLATFORM_MANIFEST_INCONSISTENT",
                    f"{image_name} has duplicate platform digest `{pdigest}` across architectures",
                )
            seen_platform_digests.add(pdigest)
            expected_os, expected_arch = plat.split("/", 1)
            if pmeta.get("os") != expected_os or pmeta.get("architecture") != expected_arch:
                fail(
                    "WRONG_IMAGE_ARCHITECTURE",
                    f"{image_name} ({plat}) os/architecture `{pmeta.get('os')}/{pmeta.get('architecture')}` mismatch",
                )

    scanner = lock.get("security_scanner", {}).get("trivy", {})
    if scanner.get("image") != "aquasec/trivy":
        fail("TRIVY_SCANNER_DIGEST_MISMATCH", "security_scanner.trivy.image must be aquasec/trivy")
    trivy_digest = scanner.get("index_digest", "")
    if not SHA256_RE.match(trivy_digest):
        fail("TRIVY_SCANNER_DIGEST_MISMATCH", f"Invalid Trivy index_digest `{trivy_digest}`")
    if scanner.get("pinned_reference") != f"aquasec/trivy@{trivy_digest}":
        fail("TRIVY_SCANNER_DIGEST_MISMATCH", "Trivy pinned_reference does not match index_digest")
    for plat in required_platforms:
        pmeta = scanner.get("platforms", {}).get(plat)
        if not isinstance(pmeta, dict) or not SHA256_RE.match(pmeta.get("digest", "")):
            fail("TRIVY_SCANNER_DIGEST_MISMATCH", f"Trivy missing valid platform digest for {plat}")


def validate_dockerfiles(root: Path, lock: dict[str, Any]) -> None:
    base_images = lock["base_images"]
    apk_profiles = lock["shared_apk_profiles"]
    prod_images = lock["production_images"]
    expected_services = {
        "ferqora-api",
        "ferqora-worker",
        "ferqora-admin",
        "ferqora-storefront",
        "ferqora-proxy",
    }
    if set(prod_images.keys()) != expected_services:
        fail(
            "PRODUCTION_IMAGE_INVENTORY_MISMATCH",
            f"production_images keys {sorted(prod_images.keys())} != {sorted(expected_services)}",
        )

    for image_key, spec in prod_images.items():
        dockerfile_rel = spec["dockerfile"]
        dockerfile_path = root / dockerfile_rel
        if not dockerfile_path.is_file():
            fail("MISSING_DOCKERFILE", f"Missing Dockerfile: {dockerfile_rel}")

        statements = parse_dockerfile_statements(dockerfile_path.read_text(encoding="utf-8"))
        from_stages: list[tuple[int, str, str, str | None]] = []
        stage_apk_pins: list[dict[str, str]] = []
        stage_has_apk_repo_arg: list[bool] = []
        repo_policy = lock["apk_repository_policy"]
        apk_arg_name = repo_policy["build_arg_name"]
        expected_apk_arg_stmt = f"ARG {apk_arg_name}"
        has_user = False
        user_val = ""
        has_healthcheck = False
        has_apk_manifest_write = False
        has_source_date_epoch = False

        for lineno, stmt in statements:
            if stmt.upper().startswith("FROM "):
                m = FROM_RE.match(stmt)
                if not m:
                    fail("MALFORMED_FROM_INSTRUCTION", f"{dockerfile_rel}:{lineno}: `{stmt}`")
                ref = m.group("ref")
                stage = m.group("stage")
                if "@sha256:" not in ref:
                    fail(
                        "FLOATING_BASE_IMAGE_TAG_FORBIDDEN",
                        f"{dockerfile_rel}:{lineno}: base image `{ref}` is not pinned with `@sha256:<64-hex>`",
                    )
                img_name, digest = ref.split("@", 1)
                if not SHA256_RE.match(digest):
                    fail(
                        "INVALID_BASE_IMAGE_DIGEST",
                        f"{dockerfile_rel}:{lineno}: invalid SHA-256 digest `{digest}` in `{ref}`",
                    )
                if img_name not in base_images:
                    fail(
                        "UNREGISTERED_BASE_IMAGE",
                        f"{dockerfile_rel}:{lineno}: base image `{img_name}` is not registered in base-images.lock.json",
                    )
                expected_digest = base_images[img_name]["index_digest"]
                if digest != expected_digest:
                    fail(
                        "DOCKERFILE_BASE_DIGEST_MISMATCH",
                        f"{dockerfile_rel}:{lineno}: `{img_name}` digest `{digest}` != lockfile `{expected_digest}`",
                    )
                from_stages.append((lineno, img_name, digest, stage))
                stage_apk_pins.append({})
                stage_has_apk_repo_arg.append(False)
            elif stmt.upper().startswith("RUN "):
                if not stage_apk_pins:
                    fail("RUN_BEFORE_FROM", f"{dockerfile_rel}:{lineno}: RUN before FROM")
                run_body = stmt[4:].strip()
                if "/etc/ferqora-apk-manifest.txt" in run_body and "apk info -vv" in run_body:
                    has_apk_manifest_write = True
                cur_base_img = from_stages[-1][1]
                cur_branch = base_images[cur_base_img]["alpine_branch"]
                for apk_cmd in extract_apk_commands(run_body):
                    pins = parse_pinned_apk_add(
                        apk_cmd,
                        dockerfile_rel,
                        lineno,
                        expected_alpine_branch=cur_branch,
                        build_arg_name=apk_arg_name,
                    )
                    if pins and not stage_has_apk_repo_arg[-1]:
                        fail(
                            "MISSING_APK_REPOSITORY_BASE_ARG",
                            f"{dockerfile_rel}:{lineno}: stage invoking `apk add` must declare `{expected_apk_arg_stmt}` first",
                        )
                    if pins and f'test -n "${{{apk_arg_name}}}"' not in run_body:
                        fail(
                            "MISSING_APK_REPOSITORY_NONEMPTY_GUARD",
                            f"{dockerfile_rel}:{lineno}: RUN invoking `apk add` must guard `test -n \"${{{apk_arg_name}}}\"` to fail closed when mirror URL is unset",
                        )
                    stage_apk_pins[-1].update(pins)
            elif stmt.upper().startswith("USER "):
                has_user = True
                user_val = stmt[5:].strip()
            elif stmt.upper().startswith("HEALTHCHECK "):
                has_healthcheck = True
            elif stmt.upper().startswith(f"ARG {apk_arg_name}="):
                fail(
                    "APK_REPOSITORY_DEFAULT_FORBIDDEN",
                    f"{dockerfile_rel}:{lineno}: `{stmt}` must not embed a default repository URL; use bare `{expected_apk_arg_stmt}`",
                )
            elif stmt.upper() == expected_apk_arg_stmt.upper():
                if not stage_has_apk_repo_arg:
                    fail("ARG_BEFORE_FROM", f"{dockerfile_rel}:{lineno}: `{stmt}` must appear inside a stage")
                if stmt != expected_apk_arg_stmt:
                    fail(
                        "APK_REPOSITORY_BASE_MISMATCH",
                        f"{dockerfile_rel}:{lineno}: `{stmt}` != `{expected_apk_arg_stmt}`",
                    )
                stage_has_apk_repo_arg[-1] = True
            elif stmt.upper().startswith("ARG SOURCE_DATE_EPOCH="):
                expected_arg = f"ARG SOURCE_DATE_EPOCH={lock['source_date_epoch']}"
                if stmt != expected_arg:
                    fail(
                        "SOURCE_DATE_EPOCH_MISMATCH",
                        f"{dockerfile_rel}:{lineno}: `{stmt}` != `{expected_arg}`",
                    )
                has_source_date_epoch = True

        # Check builder + runtime base images
        if spec["builder_base_image"] is None:
            if len(from_stages) != 1:
                fail("STAGE_COUNT_MISMATCH", f"{dockerfile_rel}: expected 1 stage, found {len(from_stages)}")
            runtime_base = from_stages[0][1]
            runtime_pins = stage_apk_pins[0]
        else:
            if len(from_stages) != 2:
                fail("STAGE_COUNT_MISMATCH", f"{dockerfile_rel}: expected 2 stages, found {len(from_stages)}")
            builder_base = from_stages[0][1]
            if builder_base != spec["builder_base_image"]:
                fail(
                    "DOCKERFILE_BASE_DIGEST_MISMATCH",
                    f"{dockerfile_rel}: builder base `{builder_base}` != `{spec['builder_base_image']}`",
                )
            builder_profile_name = spec["builder_apk_profile"]
            if builder_profile_name:
                expected_builder_pins = apk_profiles[builder_profile_name]["pinned_apk_packages"]
                if stage_apk_pins[0] != expected_builder_pins:
                    fail(
                        "APK_LOCK_MISMATCH",
                        f"{dockerfile_rel}: builder apk pins {stage_apk_pins[0]} != lockfile {expected_builder_pins}",
                    )
            else:
                if stage_apk_pins[0]:
                    fail(
                        "UNEXPECTED_BUILDER_APK_PACKAGES",
                        f"{dockerfile_rel}: unexpected builder apk pins {stage_apk_pins[0]}",
                    )
            runtime_base = from_stages[1][1]
            runtime_pins = stage_apk_pins[1]

        if runtime_base != spec["runtime_base_image"]:
            fail(
                "DOCKERFILE_BASE_DIGEST_MISMATCH",
                f"{dockerfile_rel}: runtime base `{runtime_base}` != `{spec['runtime_base_image']}`",
            )
        runtime_profile = apk_profiles[spec["runtime_apk_profile"]]
        expected_runtime_pins = runtime_profile["pinned_apk_packages"]
        if runtime_pins != expected_runtime_pins:
            fail(
                "APK_LOCK_MISMATCH",
                f"{dockerfile_rel}: runtime apk pins {runtime_pins} != lockfile {expected_runtime_pins}",
            )
        # Ensure all pinned packages exist with identical version in expected_installed_packages
        installed = runtime_profile["expected_installed_packages"]
        for pkg_name, pkg_ver in expected_runtime_pins.items():
            if installed.get(pkg_name) != pkg_ver:
                fail(
                    "APK_INVENTORY_INCONSISTENT",
                    f"Profile {spec['runtime_apk_profile']} pin {pkg_name}={pkg_ver} != installed {installed.get(pkg_name)}",
                )

        if not has_user or user_val != spec["runtime_user"]:
            fail(
                "RUNTIME_USER_MISMATCH",
                f"{dockerfile_rel}: USER `{user_val}` != expected `{spec['runtime_user']}`",
            )
        if not has_healthcheck:
            fail("MISSING_HEALTHCHECK", f"{dockerfile_rel}: missing HEALTHCHECK instruction")
        if not has_apk_manifest_write:
            fail(
                "MISSING_APK_MANIFEST_GENERATION",
                f"{dockerfile_rel}: missing `/etc/ferqora-apk-manifest.txt` generation in runtime stage",
            )
        if not has_source_date_epoch:
            fail("MISSING_SOURCE_DATE_EPOCH", f"{dockerfile_rel}: missing ARG SOURCE_DATE_EPOCH")


IMAGE_LINE_RE = re.compile(r"^\s*image:\s*(\S+)\s*$")


def validate_compose_files(root: Path, lock: dict[str, Any]) -> None:
    expected_pg_ref = lock["base_images"]["postgres:16-alpine"]["pinned_reference"]
    base_compose = root / "deploy" / "compose" / "docker-compose.yml"
    if not base_compose.is_file():
        fail("MISSING_COMPOSE_FILE", "Missing deploy/compose/docker-compose.yml")
    base_compose_text = base_compose.read_text(encoding="utf-8")
    if expected_pg_ref not in base_compose_text:
        fail(
            "COMPOSE_BASE_DIGEST_MISMATCH",
            f"deploy/compose/docker-compose.yml does not reference canonical `{expected_pg_ref}`",
        )
    # Enforce explicit fail-closed APK_REPOSITORY_BASE build arg on every build service (CI-2)
    expected_compose_apk_arg = "APK_REPOSITORY_BASE: ${APK_REPOSITORY_BASE:?APK_REPOSITORY_BASE is required}"
    build_blocks = re.findall(r"^\s{2}([a-zA-Z0-9_-]+):\s*\n(?:\s{4}.*\n)*?\s{4}build:\s*\n((?:\s{6}.*\n)*)", base_compose_text, flags=re.M)
    expected_build_services = {"migrate", "ferqora-api", "ferqora-worker", "admin", "storefront", "proxy"}
    found_build_services = {svc for svc, _ in build_blocks}
    if found_build_services != expected_build_services:
        fail(
            "COMPOSE_BUILD_SERVICE_MISMATCH",
            f"deploy/compose/docker-compose.yml build services {sorted(found_build_services)} != {sorted(expected_build_services)}",
        )
    for svc, block in build_blocks:
        if expected_compose_apk_arg not in block:
            fail(
                "COMPOSE_APK_REPOSITORY_BASE_REQUIRED",
                f"deploy/compose/docker-compose.yml service `{svc}` build.args must declare `{expected_compose_apk_arg}` (no empty or rolling CDN fallback)",
            )
    for rel in (
        "deploy/compose/docker-compose.yml",
        "deploy/compose/docker-compose.dev.yml",
        "deploy/pilot/docker-compose.pilot.yml",
    ):
        path = root / rel
        if not path.is_file():
            fail("MISSING_COMPOSE_FILE", f"Missing compose file: {rel}")
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            m = IMAGE_LINE_RE.match(line)
            if not m:
                continue
            ref = m.group(1).strip("'\"")
            if "@sha256:" not in ref:
                fail(
                    "FLOATING_BASE_IMAGE_TAG_FORBIDDEN",
                    f"{rel}:{lineno}: compose image `{ref}` is not pinned with `@sha256:...`",
                )
            img_name, digest = ref.split("@", 1)
            if img_name not in lock["base_images"]:
                fail(
                    "UNREGISTERED_BASE_IMAGE",
                    f"{rel}:{lineno}: compose image `{img_name}` is not registered in base-images.lock.json",
                )
            expected_digest = lock["base_images"][img_name]["index_digest"]
            if digest != expected_digest:
                fail(
                    "COMPOSE_BASE_DIGEST_MISMATCH",
                    f"{rel}:{lineno}: `{img_name}` digest `{digest}` != lockfile `{expected_digest}`",
                )


def validate_workflows_container_policy(root: Path, lock: dict[str, Any]) -> None:
    trivy_ref = lock["security_scanner"]["trivy"]["pinned_reference"]
    ci_path = root / ".github" / "workflows" / "ci.yml"
    rel_path = root / ".github" / "workflows" / "release.yml"
    if not ci_path.is_file() or not rel_path.is_file():
        fail("MISSING_WORKFLOW", "ci.yml or release.yml missing")
    ci_text = ci_path.read_text(encoding="utf-8")
    rel_text = rel_path.read_text(encoding="utf-8")
    if "validate_container_reproducibility.py" not in ci_text:
        fail(
            "CI_MISSING_CONTAINER_REPRO_CHECK",
            ".github/workflows/ci.yml must execute tests/contract/validate_container_reproducibility.py",
        )
    if "validate_container_reproducibility.py" not in rel_text:
        fail(
            "RELEASE_MISSING_CONTAINER_REPRO_CHECK",
            ".github/workflows/release.yml must execute tests/contract/validate_container_reproducibility.py",
        )
    if trivy_ref not in ci_text or trivy_ref not in rel_text:
        fail(
            "TRIVY_SCANNER_DIGEST_MISMATCH",
            f"Both ci.yml and release.yml must pin `{trivy_ref}` for container/provenance scanning",
        )
    if "dl-cdn.alpinelinux.org" in (root / "deploy" / "compose" / "docker-compose.yml").read_text(encoding="utf-8"):
        fail(
            "ROLLING_CDN_FALLBACK_FORBIDDEN",
            "deploy/compose/docker-compose.yml must not fall back to rolling dl-cdn.alpinelinux.org",
        )
    if "|| 'https://dl-cdn.alpinelinux.org" in ci_text or ':-https://dl-cdn.alpinelinux.org' in ci_text:
        fail(
            "ROLLING_CDN_FALLBACK_FORBIDDEN",
            ".github/workflows/ci.yml must not silently fall back to rolling dl-cdn.alpinelinux.org",
        )


def validate_release_generator_parity(root: Path, lock: dict[str, Any]) -> None:
    gen_path = root / "scripts" / "generate_release_artifacts.py"
    text = gen_path.read_text(encoding="utf-8")
    for img_name, meta in lock["base_images"].items():
        for superseded in meta.get("superseded_digests", []):
            if superseded in text:
                fail(
                    "STALE_BASE_IMAGE_DIGEST_IN_GENERATOR",
                    f"scripts/generate_release_artifacts.py contains superseded digest `{superseded}` for `{img_name}`",
                )
    if "base-images.lock.json" not in text:
        fail(
            "GENERATOR_NOT_BOUND_TO_LOCKFILE",
            "scripts/generate_release_artifacts.py must load base-image digests from deploy/compose/base-images.lock.json",
        )


def validate_all(root: Path = ROOT) -> dict[str, Any]:
    lock_path = root / "deploy" / "compose" / "base-images.lock.json"
    if not lock_path.is_file():
        fail("MISSING_BASE_IMAGE_LOCKFILE", f"Missing lockfile: {lock_path}")
    try:
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        fail("MALFORMED_BASE_IMAGE_LOCKFILE", f"Invalid JSON in {lock_path}: {exc}")

    validate_lockfile_structure(lock)
    validate_dockerfiles(root, lock)
    validate_compose_files(root, lock)
    validate_release_generator_parity(root, lock)
    validate_workflows_container_policy(root, lock)
    return lock


def main() -> int:
    try:
        lock = validate_all(ROOT)
    except ReproducibilityValidationError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    print(
        "PASS: container reproducibility & base-image lockfile verified "
        f"({len(lock['base_images'])} base images, {len(lock['production_images'])} Dockerfiles, "
        f"platforms={lock['required_platforms']}, trivy={lock['security_scanner']['trivy']['pinned_reference']})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
