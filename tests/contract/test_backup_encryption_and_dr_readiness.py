#!/usr/bin/env python3
"""
FERQORA A3 Local DR Readiness & Authenticated Backup Envelope v2 Contract Tests
(P5-14 + P5-14-R1 Hardening).

Verifies (100% offline, zero cloud providers, zero credentials committed):
 1. Mode != 0600 key files rejected fail-closed (`INSECURE_KEY_PERMISSIONS`).
 2. Weak/short (< 32 byte) key files rejected fail-closed (`WEAK_KEY_LENGTH`).
 3. `seal` -> `verify` -> `unseal` preserves exact byte-for-byte backup fidelity,
    enforces mode 0600 on all emitted artifacts, and emits `ferqora.backup.envelope.v2`.
 4. Ciphertext bit-flip rejected BEFORE decryption on BOTH `verify` & `unseal`
    with zero output published (`HMAC_MISMATCH`).
 5. Tampered `.hmac` sidecar rejected on BOTH `verify` & `unseal` (`MANIFEST_HMAC_MISMATCH` / `HMAC_MISMATCH`).
 6. Wrong key rejected on BOTH `verify` & `unseal` (`HMAC_MISMATCH`).
 7. Tampered `source_filename` rejected on BOTH `verify` & `unseal` (`HMAC_MISMATCH`).
 8. Tampered `sealed_at_utc` timestamp rejected on BOTH `verify` & `unseal` (`HMAC_MISMATCH`).
 9. Tampered `cipher` identifier rejected on BOTH `verify` & `unseal` (`INVALID_CIPHER`).
10. Tampered `plaintext_bytes` rejected on BOTH `verify` & `unseal` (both unauthenticated
    `HMAC_MISMATCH` AND re-signed-with-key `PLAINTEXT_SIZE_MISMATCH`).
11. Tampered `plaintext_sha256` rejected on BOTH `verify` & `unseal` (both unauthenticated
    `HMAC_MISMATCH` AND re-signed-with-key `PLAINTEXT_SHA256_MISMATCH`).
12. Tampered `ciphertext_bytes` and `ciphertext_sha256` rejected on BOTH `verify` & `unseal`
    (including re-signed-with-key `MANIFEST_CIPHERTEXT_SIZE_MISMATCH` & `MANIFEST_CIPHERTEXT_MISMATCH`).
13. Duplicate JSON keys in manifest rejected on BOTH `verify` & `unseal` (`DUPLICATE_MANIFEST_KEY`).
14. Missing required schema field & unexpected extra field rejected on BOTH `verify` & `unseal`
    (`MISSING_MANIFEST_FIELD` / `UNEXPECTED_MANIFEST_FIELD`).
15. Oversized manifest (> 16 KiB) & legacy unauthenticated `ferqora.backup.envelope.v1`
    rejected fail-closed on BOTH `verify` & `unseal` (`OVERSIZED_MANIFEST` / `UNSUPPORTED_LEGACY_MANIFEST_V1`).
16. `deploy/pilot/scripts/backup-check.sh` passes under A3 Option B (`MAX_AGE_HOURS=2`)
    for fresh mode-0600 backups and fails closed on stale (`> 2h`) or corrupted dumps.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENC_SCRIPT = ROOT / "deploy/pilot/scripts/encrypt-and-verify-backup.sh"
CHK_SCRIPT = ROOT / "deploy/pilot/scripts/backup-check.sh"

AUTH_FIELDS = (
    "schema_version",
    "cipher",
    "mac_algorithm",
    "source_filename",
    "encrypted_filename",
    "plaintext_bytes",
    "plaintext_sha256",
    "ciphertext_bytes",
    "ciphertext_sha256",
    "sealed_at_utc",
)


def run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True)


def expect_fail(cmd: list[str], expected_code: str, label: str) -> None:
    res = run(cmd)
    combined = res.stdout + "\n" + res.stderr
    assert res.returncode != 0, f"{label}: expected failure [{expected_code}], got rc=0: {combined}"
    assert expected_code in combined, f"{label}: expected '{expected_code}' in output, got: {combined}"


def expect_verify_and_unseal_fail(
    enc_file: Path,
    key_file: Path,
    out_dir: Path,
    expected_code: str,
    label: str,
) -> None:
    expect_fail(
        ["bash", str(ENC_SCRIPT), "verify", str(enc_file), str(key_file)],
        expected_code,
        f"{label}:verify",
    )
    out_dump = out_dir / f"must_not_exist_{label.replace(':', '_')}.dump"
    expect_fail(
        ["bash", str(ENC_SCRIPT), "unseal", str(enc_file), str(key_file), str(out_dump)],
        expected_code,
        f"{label}:unseal",
    )
    assert not out_dump.exists(), f"{label}: unseal published output despite failure: {out_dump}"


def resign_manifest_with_key(enc_file: Path, manifest: dict, key_file: Path) -> None:
    """Recomputes a valid v2 HMAC for a mutated manifest (proving post-MAC & field checks hold too)."""
    raw_key = key_file.read_bytes()
    mac_key = hashlib.sha256(b"ferqora-backup-mac-v2\x00" + raw_key).digest()
    auth_meta = {k: manifest[k] for k in AUTH_FIELDS}
    canon = json.dumps(auth_meta, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ct_bytes = enc_file.read_bytes()
    h = hmac.new(mac_key, b"ferqora-backup-etm-manifest-v2\x00", hashlib.sha256)
    h.update(struct.pack(">Q", len(canon)))
    h.update(canon)
    h.update(struct.pack(">Q", len(ct_bytes)))
    h.update(ct_bytes)
    mac_hex = h.hexdigest()
    manifest["hmac_sha256"] = mac_hex
    Path(f"{enc_file}.hmac").write_text(mac_hex + "\n", encoding="utf-8")
    Path(f"{enc_file}.manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main() -> int:
    assert ENC_SCRIPT.is_file(), f"Missing {ENC_SCRIPT}"
    assert CHK_SCRIPT.is_file(), f"Missing {CHK_SCRIPT}"

    tmp = Path(tempfile.mkdtemp(prefix="ferqora_backup_dr_v2_test_"))
    checks = 0
    try:
        dump_dir = tmp / "dumps"
        out_dir = tmp / "sealed"
        unseal_probe_dir = tmp / "unseal_probes"
        dump_dir.mkdir(mode=0o700)
        out_dir.mkdir(mode=0o700)
        unseal_probe_dir.mkdir(mode=0o700)

        payload = b"PGDMP_SYNTHETIC_FERQORA_BACKUP_V18_" + os.urandom(65536)
        dump_file = dump_dir / "ferqora_pilot_20261201_000000.dump"
        dump_file.write_bytes(payload)
        os.chmod(dump_file, 0o600)
        dump_sha = hashlib.sha256(payload).hexdigest()
        (dump_dir / f"{dump_file.name}.sha256").write_text(f"{dump_sha}  {dump_file.name}\n", encoding="utf-8")
        os.chmod(dump_dir / f"{dump_file.name}.sha256", 0o600)

        good_key = tmp / "backup.key"
        good_key.write_bytes(os.urandom(64))
        os.chmod(good_key, 0o600)

        # 1. Insecure key permissions rejected fail-closed
        bad_perm_key = tmp / "bad_perm.key"
        bad_perm_key.write_bytes(os.urandom(64))
        os.chmod(bad_perm_key, 0o644)
        expect_fail(
            ["bash", str(ENC_SCRIPT), "seal", str(dump_file), str(bad_perm_key), str(out_dir)],
            "INSECURE_KEY_PERMISSIONS",
            "DR-01:insecure_key_mode",
        )
        checks += 1

        # 2. Short key (< 32 bytes) rejected fail-closed
        short_key = tmp / "short.key"
        short_key.write_bytes(b"too-short-key")
        os.chmod(short_key, 0o600)
        expect_fail(
            ["bash", str(ENC_SCRIPT), "seal", str(dump_file), str(short_key), str(out_dir)],
            "WEAK_KEY_LENGTH",
            "DR-02:short_key_length",
        )
        checks += 1

        # 3. Seal -> Verify -> Unseal v2 round-trip & mode 0600 enforcement
        res_seal = run(["bash", str(ENC_SCRIPT), "seal", str(dump_file), str(good_key), str(out_dir)])
        assert res_seal.returncode == 0 and "BACKUP_SEALED_OK" in res_seal.stdout, res_seal.stderr
        enc_file = out_dir / f"{dump_file.name}.enc"
        mac_file = Path(f"{enc_file}.hmac")
        man_file = Path(f"{enc_file}.manifest.json")
        for f in (enc_file, mac_file, man_file):
            assert f.is_file(), f"Missing sealed artifact {f}"
            assert stat.S_IMODE(f.stat().st_mode) == 0o600, f"Expected 0600 on {f}"
        manifest = json.loads(man_file.read_text(encoding="utf-8"))
        assert manifest["schema_version"] == "ferqora.backup.envelope.v2"
        assert manifest["mac_algorithm"] == "hmac-sha256-encrypt-then-mac-manifest-v2"
        assert manifest["plaintext_sha256"] == dump_sha
        assert manifest["plaintext_bytes"] == len(payload)
        assert manifest["ciphertext_bytes"] == enc_file.stat().st_size

        res_ver = run(["bash", str(ENC_SCRIPT), "verify", str(enc_file), str(good_key)])
        assert res_ver.returncode == 0 and "BACKUP_ENVELOPE_VERIFIED" in res_ver.stdout, res_ver.stderr

        unsealed = tmp / "restored.dump"
        res_unseal = run(["bash", str(ENC_SCRIPT), "unseal", str(enc_file), str(good_key), str(unsealed)])
        assert res_unseal.returncode == 0 and "BACKUP_UNSEALED_OK" in res_unseal.stdout, res_unseal.stderr
        assert stat.S_IMODE(unsealed.stat().st_mode) == 0o600
        assert unsealed.read_bytes() == payload
        checks += 1

        def clone_sealed(tag: str) -> tuple[Path, Path, Path]:
            d = tmp / f"case_{tag}"
            shutil.copytree(out_dir, d)
            e = d / enc_file.name
            return e, Path(f"{e}.hmac"), Path(f"{e}.manifest.json")

        # 4. Single-bit ciphertext tampering rejected BEFORE decryption on verify & unseal
        e4, _, _ = clone_sealed("ct_flip")
        ct = bytearray(e4.read_bytes())
        ct[-1] ^= 0x01
        e4.write_bytes(bytes(ct))
        expect_verify_and_unseal_fail(e4, good_key, unseal_probe_dir, "HMAC_MISMATCH", "DR-04:ct_flip")
        checks += 1

        # 5. Tampered .hmac sidecar (disagreeing with manifest AND matching tampered manifest) rejected
        e5a, m5a, _ = clone_sealed("hmac_sidecar_only")
        m5a.write_text("0" * 64 + "\n", encoding="utf-8")
        expect_verify_and_unseal_fail(e5a, good_key, unseal_probe_dir, "MANIFEST_HMAC_MISMATCH", "DR-05a:sidecar_hmac")
        e5b, m5b, man5b = clone_sealed("hmac_both")
        m5b.write_text("0" * 64 + "\n", encoding="utf-8")
        d5b = json.loads(man5b.read_text(encoding="utf-8"))
        d5b["hmac_sha256"] = "0" * 64
        man5b.write_text(json.dumps(d5b, indent=2) + "\n", encoding="utf-8")
        expect_verify_and_unseal_fail(e5b, good_key, unseal_probe_dir, "HMAC_MISMATCH", "DR-05b:both_hmac")
        checks += 1

        # 6. Wrong key rejected on verify & unseal
        wrong_key = tmp / "wrong.key"
        wrong_key.write_bytes(os.urandom(64))
        os.chmod(wrong_key, 0o600)
        expect_verify_and_unseal_fail(enc_file, wrong_key, unseal_probe_dir, "HMAC_MISMATCH", "DR-06:wrong_key")
        checks += 1

        # 7. Tampered source_filename rejected on verify & unseal
        e7, _, man7 = clone_sealed("tamper_source_filename")
        d7 = json.loads(man7.read_text(encoding="utf-8"))
        d7["source_filename"] = "forged_other_store.dump"
        man7.write_text(json.dumps(d7, indent=2) + "\n", encoding="utf-8")
        expect_verify_and_unseal_fail(e7, good_key, unseal_probe_dir, "HMAC_MISMATCH", "DR-07:source_filename")
        checks += 1

        # 8. Tampered sealed_at_utc timestamp rejected on verify & unseal
        e8, _, man8 = clone_sealed("tamper_timestamp")
        d8 = json.loads(man8.read_text(encoding="utf-8"))
        d8["sealed_at_utc"] = "2099-01-01T00:00:00Z"
        man8.write_text(json.dumps(d8, indent=2) + "\n", encoding="utf-8")
        expect_verify_and_unseal_fail(e8, good_key, unseal_probe_dir, "HMAC_MISMATCH", "DR-08:timestamp")
        checks += 1

        # 9. Tampered cipher identifier rejected on verify & unseal
        e9, _, man9 = clone_sealed("tamper_cipher")
        d9 = json.loads(man9.read_text(encoding="utf-8"))
        d9["cipher"] = "aes-128-ecb-none"
        man9.write_text(json.dumps(d9, indent=2) + "\n", encoding="utf-8")
        expect_verify_and_unseal_fail(e9, good_key, unseal_probe_dir, "INVALID_CIPHER", "DR-09:cipher")
        checks += 1

        # 10. Tampered plaintext_bytes rejected (both unauthenticated & re-signed-with-key on BOTH verify & unseal)
        e10a, _, man10a = clone_sealed("tamper_plain_bytes_unauth")
        d10a = json.loads(man10a.read_text(encoding="utf-8"))
        d10a["plaintext_bytes"] = len(payload) + 1
        man10a.write_text(json.dumps(d10a, indent=2) + "\n", encoding="utf-8")
        expect_verify_and_unseal_fail(e10a, good_key, unseal_probe_dir, "HMAC_MISMATCH", "DR-10a:plain_bytes_unauth")

        e10b, _, man10b = clone_sealed("tamper_plain_bytes_resigned")
        d10b = json.loads(man10b.read_text(encoding="utf-8"))
        d10b["plaintext_bytes"] = len(payload) + 1
        resign_manifest_with_key(e10b, d10b, good_key)
        expect_verify_and_unseal_fail(
            e10b, good_key, unseal_probe_dir, "PLAINTEXT_SIZE_MISMATCH", "DR-10b:plain_bytes_resigned"
        )
        checks += 1

        # 11. Tampered plaintext_sha256 rejected (both unauthenticated & re-signed-with-key on BOTH verify & unseal)
        e11a, _, man11a = clone_sealed("tamper_plain_sha_unauth")
        d11a = json.loads(man11a.read_text(encoding="utf-8"))
        d11a["plaintext_sha256"] = "f" * 64
        man11a.write_text(json.dumps(d11a, indent=2) + "\n", encoding="utf-8")
        expect_verify_and_unseal_fail(e11a, good_key, unseal_probe_dir, "HMAC_MISMATCH", "DR-11a:plain_sha_unauth")

        e11b, _, man11b = clone_sealed("tamper_plain_sha_resigned")
        d11b = json.loads(man11b.read_text(encoding="utf-8"))
        d11b["plaintext_sha256"] = "f" * 64
        resign_manifest_with_key(e11b, d11b, good_key)
        expect_verify_and_unseal_fail(
            e11b, good_key, unseal_probe_dir, "PLAINTEXT_SHA256_MISMATCH", "DR-11b:plain_sha_resigned"
        )
        checks += 1

        # 12. Tampered ciphertext_bytes & ciphertext_sha256 rejected on verify & unseal
        e12a, _, man12a = clone_sealed("tamper_ct_size")
        d12a = json.loads(man12a.read_text(encoding="utf-8"))
        d12a["ciphertext_bytes"] = d12a["ciphertext_bytes"] + 16
        man12a.write_text(json.dumps(d12a, indent=2) + "\n", encoding="utf-8")
        expect_verify_and_unseal_fail(
            e12a, good_key, unseal_probe_dir, "MANIFEST_CIPHERTEXT_SIZE_MISMATCH", "DR-12a:ct_size"
        )

        e12b, _, man12b = clone_sealed("tamper_ct_sha_resigned")
        d12b = json.loads(man12b.read_text(encoding="utf-8"))
        d12b["ciphertext_sha256"] = "a" * 64
        resign_manifest_with_key(e12b, d12b, good_key)
        expect_verify_and_unseal_fail(
            e12b, good_key, unseal_probe_dir, "MANIFEST_CIPHERTEXT_MISMATCH", "DR-12b:ct_sha_resigned"
        )
        checks += 1

        # 13. Duplicate JSON keys rejected on verify & unseal
        e13, _, man13 = clone_sealed("dup_json_keys")
        raw13 = man13.read_text(encoding="utf-8").rstrip()
        assert raw13.endswith("}")
        dup_raw = raw13[:-1] + ',\n  "source_filename": "evil_duplicate.dump"\n}\n'
        man13.write_text(dup_raw, encoding="utf-8")
        expect_verify_and_unseal_fail(e13, good_key, unseal_probe_dir, "DUPLICATE_MANIFEST_KEY", "DR-13:dup_keys")
        checks += 1

        # 14. Missing required field & unknown extra field rejected on verify & unseal
        e14a, _, man14a = clone_sealed("missing_field")
        d14a = json.loads(man14a.read_text(encoding="utf-8"))
        del d14a["sealed_at_utc"]
        man14a.write_text(json.dumps(d14a, indent=2) + "\n", encoding="utf-8")
        expect_verify_and_unseal_fail(e14a, good_key, unseal_probe_dir, "MISSING_MANIFEST_FIELD", "DR-14a:missing_field")

        e14b, _, man14b = clone_sealed("extra_field")
        d14b = json.loads(man14b.read_text(encoding="utf-8"))
        d14b["injected_field"] = "unexpected"
        man14b.write_text(json.dumps(d14b, indent=2) + "\n", encoding="utf-8")
        expect_verify_and_unseal_fail(
            e14b, good_key, unseal_probe_dir, "UNEXPECTED_MANIFEST_FIELD", "DR-14b:extra_field"
        )
        checks += 1

        # 15. Oversized manifest & legacy unauthenticated v1 manifest rejected fail-closed
        e15a, _, man15a = clone_sealed("oversized_manifest")
        man15a.write_text(man15a.read_text(encoding="utf-8") + (" " * 17000), encoding="utf-8")
        expect_verify_and_unseal_fail(e15a, good_key, unseal_probe_dir, "OVERSIZED_MANIFEST", "DR-15a:oversized")

        e15b, _, man15b = clone_sealed("legacy_v1_rejected")
        d15b = json.loads(man15b.read_text(encoding="utf-8"))
        d15b["schema_version"] = "ferqora.backup.envelope.v1"
        man15b.write_text(json.dumps(d15b, indent=2) + "\n", encoding="utf-8")
        expect_verify_and_unseal_fail(
            e15b, good_key, unseal_probe_dir, "UNSUPPORTED_LEGACY_MANIFEST_V1", "DR-15b:legacy_v1"
        )
        checks += 1

        # 16. backup-check.sh A3 Option B (MAX_AGE_HOURS=2) fresh pass, stale fail, and corrupted dump fail
        res_chk_ok = run(["bash", str(CHK_SCRIPT), str(dump_dir), "2"])
        assert res_chk_ok.returncode == 0 and "BACKUP_CHECK_PASSED" in res_chk_ok.stdout, res_chk_ok.stderr

        old_ts = time.time() - (4 * 3600)
        os.utime(dump_file, (old_ts, old_ts))
        expect_fail(
            ["bash", str(CHK_SCRIPT), str(dump_dir), "2"],
            "threshold: 2h",
            "DR-16a:stale_backup_exceeds_option_b_2h",
        )

        # Reset mtime to fresh, then corrupt dump bytes -> checksum mismatch rejected
        now_ts = time.time()
        os.utime(dump_file, (now_ts, now_ts))
        corrupt = bytearray(dump_file.read_bytes())
        corrupt[0] ^= 0xFF
        dump_file.write_bytes(bytes(corrupt))
        expect_fail(
            ["bash", str(CHK_SCRIPT), str(dump_dir), "2"],
            "checksum mismatch",
            "DR-16b:corrupted_dump_rejected",
        )
        checks += 1

        print(
            f"BACKUP_ENCRYPTION_AND_DR_READINESS_PASSED: checks={checks}/16, "
            f"schema=ferqora.backup.envelope.v2, mode=OFFLINE_LOCAL_ONLY"
        )
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
