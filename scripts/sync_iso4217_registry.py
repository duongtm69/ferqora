#!/usr/bin/env python3
"""
FERQORA Authoritative ISO 4217 Currency Registry Synchronization & Verification Tool.

Reads the official ISO 4217 Maintenance Agency (SIX Financial Information AG) XML tables
(`list-one.xml` and `list-three.xml`) to generate the versioned repository dataset
`specs/iso4217-currencies.json`, and deterministically generates or verifies:

1. `crates/ferqora-foundation/src/currency_data.rs` (Rust compile-time static registry)
2. `packages/sdk-ts/src/currencyData.ts` (TypeScript SDK static registry)
3. `db/migrations/0012_phase5_global_iso4217_currencies.up.sql` (PostgreSQL 16 migration)

Runtime code has ZERO external network dependency. This script is run offline only
when updating the versioned ISO 4217 dataset (`--from-xml ... --generate`) or in CI
to assert strict cross-layer parity (`--check`).
"""

from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DATASET_PATH = ROOT / "specs" / "iso4217-currencies.json"
RUST_OUT = ROOT / "crates" / "ferqora-foundation" / "src" / "currency_data.rs"
TS_OUT = ROOT / "packages" / "sdk-ts" / "src" / "index.ts"
SQL_UP_OUT = ROOT / "db" / "migrations" / "0012_phase5_global_iso4217_currencies.up.sql"

TS_BEGIN_MARKER = "// === BEGIN GENERATED ISO 4217 REGISTRY (scripts/sync_iso4217_registry.py) ==="
TS_END_MARKER = "// === END GENERATED ISO 4217 REGISTRY ==="

# Existing 7 legacy currency symbols from db/migrations/0001_initial_schema.up.sql
# plus standard, unambiguous display symbols for widely traded currencies.
# Currencies not listed here use their canonical 3-letter ISO 4217 code as symbol.
DISPLAY_SYMBOLS: dict[str, str] = {
    "USD": "$",
    "EUR": "€",
    "GBP": "£",
    "VND": "₫",
    "JPY": "¥",
    "SGD": "S$",
    "KWD": "KD",
    "AUD": "A$",
    "CAD": "CA$",
    "NZD": "NZ$",
    "HKD": "HK$",
    "TWD": "NT$",
    "CNY": "CN¥",
    "KRW": "₩",
    "INR": "₹",
    "THB": "฿",
    "PHP": "₱",
    "MYR": "RM",
    "IDR": "Rp",
    "BRL": "R$",
    "MXN": "MX$",
    "PLN": "zł",
    "TRY": "₺",
    "ILS": "₪",
    "NGN": "₦",
    "UAH": "₴",
    "CRC": "₡",
    "PYG": "₲",
    "KZT": "₸",
    "GEL": "₾",
    "AZN": "₼",
    "LAK": "₭",
    "MNT": "₮",
    "KHR": "៛",
    "GHS": "₵",
    "RUB": "₽",
    "CHF": "CHF",
    "SEK": "SEK",
    "NOK": "NOK",
    "DKK": "DKK",
    "CZK": "Kč",
    "HUF": "Ft",
    "RON": "RON",
    "ZAR": "ZAR",
    "AED": "AED",
    "SAR": "SAR",
    "QAR": "QAR",
    "BHD": "BHD",
    "OMR": "OMR",
    "JOD": "JOD",
    "TND": "TND",
    "IQD": "IQD",
    "LYD": "LYD",
}

# ISO 4217 currencies with non-decimal (1/5) sub-units encoded as minor_unit=2 in Table A.1
NON_DECIMAL_SUBUNIT_CODES = {"MGA", "MRU"}

# Recent historic/withdrawn ISO 4217 codes tracked explicitly in the registry
# so callers receive WITHDRAWN_CURRENCY rather than an opaque UNSUPPORTED_CURRENCY.
TRACKED_WITHDRAWN_CODES = {
    "ANG",
    "BGN",
    "BYR",
    "CUC",
    "HRK",
    "LTL",
    "LVL",
    "MRO",
    "SLL",
    "STD",
    "VEF",
    "ZWL",
}

PRECIOUS_METAL_CODES = {"XAG", "XAU", "XPD", "XPT"}
TESTING_CODES = {"XTS"}
NO_CURRENCY_CODES = {"XXX"}


def normalize_ws(value: str) -> str:
    return " ".join(value.replace("\xa0", " ").split())


def classify_non_commerce(code: str, is_fund: bool) -> str:
    if is_fund:
        return "fund"
    if code in PRECIOUS_METAL_CODES:
        return "precious_metal"
    if code in TESTING_CODES:
        return "testing"
    if code in NO_CURRENCY_CODES:
        return "no_currency"
    return "supranational_unit"


def build_dataset_from_xml(list_one_path: Path, list_three_path: Path, retrieved_date: str) -> dict[str, Any]:
    tree1 = ET.parse(list_one_path)
    root1 = tree1.getroot()
    list_one_published = root1.attrib["Pblshd"].strip()

    tree3 = ET.parse(list_three_path)
    root3 = tree3.getroot()
    list_three_published = root3.attrib["Pblshd"].strip()

    entries: dict[str, dict[str, Any]] = {}
    for node in root1.findall("./CcyTbl/CcyNtry"):
        ccy_el = node.find("Ccy")
        if ccy_el is None or not ccy_el.text:
            continue
        code = ccy_el.text.strip()
        name_el = node.find("CcyNm")
        assert name_el is not None and name_el.text
        name = normalize_ws(name_el.text)
        is_fund = name_el.attrib.get("IsFund") == "true"
        nbr_el = node.find("CcyNbr")
        assert nbr_el is not None and nbr_el.text
        numeric_code = nbr_el.text.strip().zfill(3)
        mnr_el = node.find("CcyMnrUnts")
        assert mnr_el is not None and mnr_el.text
        mnr_raw = mnr_el.text.strip()
        minor_units: int | None = None if mnr_raw == "N.A." else int(mnr_raw)

        if code not in entries:
            is_commerce = (not is_fund) and (minor_units is not None)
            if is_commerce:
                assert minor_units in (0, 2, 3), f"Unexpected commerce minor_units for {code}: {minor_units}"
            entries[code] = {
                "code": code,
                "numeric_code": numeric_code,
                "name": name,
                "minor_units": minor_units,
                "status": "active" if is_commerce else "non_commerce",
                "category": "commerce" if is_commerce else classify_non_commerce(code, is_fund),
                "symbol": DISPLAY_SYMBOLS.get(code, code),
                "non_decimal_subunit": code in NON_DECIMAL_SUBUNIT_CODES,
                "withdrawn_date": None,
            }
        else:
            existing = entries[code]
            assert existing["numeric_code"] == numeric_code, f"Numeric mismatch for {code}"
            assert existing["minor_units"] == minor_units, f"Minor-unit mismatch for {code}"

    # Add tracked recent historic/withdrawn currencies from ISO 4217 List Three
    historic_candidates: dict[str, dict[str, Any]] = {}
    for node in root3.findall("./HstrcCcyTbl/HstrcCcyNtry"):
        ccy_el = node.find("Ccy")
        if ccy_el is None or not ccy_el.text:
            continue
        code = ccy_el.text.strip()
        if code not in TRACKED_WITHDRAWN_CODES or code in entries:
            continue
        name_el = node.find("CcyNm")
        nbr_el = node.find("CcyNbr")
        w_el = node.find("WthdrwlDt")
        name = normalize_ws(name_el.text) if (name_el is not None and name_el.text) else code
        numeric_code = (
            nbr_el.text.strip().zfill(3)
            if (nbr_el is not None and nbr_el.text and nbr_el.text.strip().isdigit())
            else None
        )
        withdrawn_date = w_el.text.strip() if (w_el is not None and w_el.text) else None
        # Keep the latest withdrawal record if multiple territories appear
        prev = historic_candidates.get(code)
        if prev is None or (withdrawn_date or "") > (prev["withdrawn_date"] or ""):
            historic_candidates[code] = {
                "code": code,
                "numeric_code": numeric_code,
                "name": name,
                "minor_units": None,
                "status": "withdrawn",
                "category": "historic",
                "symbol": code,
                "non_decimal_subunit": False,
                "withdrawn_date": withdrawn_date,
            }

    for code, entry in historic_candidates.items():
        entries[code] = entry

    sorted_entries = [entries[k] for k in sorted(entries.keys())]
    active_count = sum(1 for e in sorted_entries if e["status"] == "active")
    non_commerce_count = sum(1 for e in sorted_entries if e["status"] == "non_commerce")
    withdrawn_count = sum(1 for e in sorted_entries if e["status"] == "withdrawn")

    return {
        "schema_version": 1,
        "dataset_version": f"{list_one_published}.1",
        "authoritative_source": (
            "ISO 4217 Maintenance Agency (SIX Financial Information AG) — "
            "List One (list-one.xml) & List Three (list-three.xml)"
        ),
        "source_urls": {
            "list_one": "https://www.six-group.com/dam/download/financial-information/data-center/iso-currrency/lists/list-one.xml",
            "list_three": "https://www.six-group.com/dam/download/financial-information/data-center/iso-currrency/lists/list-three.xml",
        },
        "list_one_published": list_one_published,
        "list_three_published": list_three_published,
        "retrieved_date": retrieved_date,
        "counts": {
            "total": len(sorted_entries),
            "active_commerce": active_count,
            "non_commerce": non_commerce_count,
            "withdrawn_tracked": withdrawn_count,
        },
        "currencies": sorted_entries,
    }


def rust_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def sql_escape(s: str) -> str:
    return s.replace("'", "''")


def render_rust(dataset: dict[str, Any]) -> str:
    entries = dataset["currencies"]
    active_entries = [e for e in entries if e["status"] == "active"]
    status_map = {
        "active": "CurrencyStatus::Active",
        "deprecated": "CurrencyStatus::Deprecated",
        "withdrawn": "CurrencyStatus::Withdrawn",
        "non_commerce": "CurrencyStatus::NonCommerce",
    }
    cat_map = {
        "commerce": "CurrencyCategory::Commerce",
        "fund": "CurrencyCategory::Fund",
        "precious_metal": "CurrencyCategory::PreciousMetal",
        "supranational_unit": "CurrencyCategory::SupranationalUnit",
        "testing": "CurrencyCategory::Testing",
        "no_currency": "CurrencyCategory::NoCurrency",
        "historic": "CurrencyCategory::Historic",
    }

    lines = [
        "// @generated by scripts/sync_iso4217_registry.py from specs/iso4217-currencies.json.",
        "// DO NOT EDIT MANUALLY. Run `python3 scripts/sync_iso4217_registry.py --generate`.",
        "",
        "use crate::currency::{CurrencyCategory, CurrencyMetadata, CurrencyStatus};",
        "",
        f'pub const CURRENCY_DATASET_VERSION: &str = "{rust_escape(dataset["dataset_version"])}";',
        f'pub const CURRENCY_DATASET_SOURCE: &str = "{rust_escape(dataset["authoritative_source"])}";',
        f'pub const CURRENCY_DATASET_LIST_ONE_PUBLISHED: &str = "{rust_escape(dataset["list_one_published"])}";',
        f'pub const CURRENCY_DATASET_LIST_THREE_PUBLISHED: &str = "{rust_escape(dataset["list_three_published"])}";',
        f'pub const CURRENCY_DATASET_RETRIEVED_DATE: &str = "{rust_escape(dataset["retrieved_date"])}";',
        f'pub const ACTIVE_COMMERCE_CURRENCY_COUNT: usize = {len(active_entries)};',
        f'pub const ISO4217_REGISTRY_TOTAL_COUNT: usize = {len(entries)};',
        "",
        "/// Complete sorted ISO 4217 registry (List One active commerce + List One non-commerce",
        "/// funds/metals/supranational/testing/no-currency + tracked List Three withdrawn codes).",
        "pub static ISO4217_CURRENCIES: &[CurrencyMetadata] = &[",
    ]
    for e in entries:
        num = f'Some("{rust_escape(e["numeric_code"])}")' if e["numeric_code"] is not None else "None"
        mnr = f'Some({e["minor_units"]})' if e["minor_units"] is not None else "None"
        wd = f'Some("{rust_escape(e["withdrawn_date"])}")' if e["withdrawn_date"] is not None else "None"
        nds = "true" if e["non_decimal_subunit"] else "false"
        lines.append("    CurrencyMetadata {")
        lines.append(f'        code: "{rust_escape(e["code"])}",')
        lines.append(f"        numeric_code: {num},")
        lines.append(f'        name: "{rust_escape(e["name"])}",')
        lines.append(f"        minor_units: {mnr},")
        lines.append(f'        status: {status_map[e["status"]]},')
        lines.append(f'        category: {cat_map[e["category"]]},')
        lines.append(f'        symbol: "{rust_escape(e["symbol"])}",')
        lines.append(f"        non_decimal_subunit: {nds},")
        lines.append(f"        withdrawn_date: {wd},")
        lines.append("    },")
    lines.append("];")
    lines.append("")
    lines.append("/// Sorted subset of active circulating ISO 4217 commerce currencies supported by FERQORA.")
    lines.append("pub static ACTIVE_COMMERCE_CURRENCIES: &[CurrencyMetadata] = &[")
    for e in active_entries:
        num = f'Some("{rust_escape(e["numeric_code"])}")'
        mnr = f'Some({e["minor_units"]})'
        nds = "true" if e["non_decimal_subunit"] else "false"
        lines.append("    CurrencyMetadata {")
        lines.append(f'        code: "{rust_escape(e["code"])}",')
        lines.append(f"        numeric_code: {num},")
        lines.append(f'        name: "{rust_escape(e["name"])}",')
        lines.append(f"        minor_units: {mnr},")
        lines.append("        status: CurrencyStatus::Active,")
        lines.append("        category: CurrencyCategory::Commerce,")
        lines.append(f'        symbol: "{rust_escape(e["symbol"])}",')
        lines.append(f"        non_decimal_subunit: {nds},")
        lines.append("        withdrawn_date: None,")
        lines.append("    },")
    lines.append("];")
    lines.append("")
    return "\n".join(lines)


def render_ts_block(dataset: dict[str, Any]) -> str:
    entries = dataset["currencies"]
    active_entries = [e for e in entries if e["status"] == "active"]
    lines = [
        TS_BEGIN_MARKER,
        "// DO NOT EDIT MANUALLY. Run `python3 scripts/sync_iso4217_registry.py --generate`.",
        "",
        "export type CurrencyStatus = 'active' | 'deprecated' | 'withdrawn' | 'non_commerce';",
        "export type CurrencyCategory =",
        "  | 'commerce'",
        "  | 'fund'",
        "  | 'precious_metal'",
        "  | 'supranational_unit'",
        "  | 'testing'",
        "  | 'no_currency'",
        "  | 'historic';",
        "",
        "export interface CurrencyMetadata {",
        "  readonly code: string;",
        "  readonly numeric_code: string | null;",
        "  readonly name: string;",
        "  readonly minor_units: number | null;",
        "  readonly status: CurrencyStatus;",
        "  readonly category: CurrencyCategory;",
        "  readonly symbol: string;",
        "  readonly non_decimal_subunit: boolean;",
        "  readonly withdrawn_date: string | null;",
        "}",
        "",
        f"export const CURRENCY_DATASET_VERSION = {json.dumps(dataset['dataset_version'])} as const;",
        f"export const CURRENCY_DATASET_SOURCE = {json.dumps(dataset['authoritative_source'])} as const;",
        f"export const CURRENCY_DATASET_LIST_ONE_PUBLISHED = {json.dumps(dataset['list_one_published'])} as const;",
        f"export const CURRENCY_DATASET_RETRIEVED_DATE = {json.dumps(dataset['retrieved_date'])} as const;",
        "",
        "export const ISO4217_CURRENCY_LIST: readonly CurrencyMetadata[] = [",
    ]
    for e in entries:
        lines.append(f"  {json.dumps(e, ensure_ascii=False)},")
    lines.append("] as const;")
    lines.append("")
    lines.append(
        "export const ACTIVE_COMMERCE_CURRENCY_LIST: readonly CurrencyMetadata[] = "
        "ISO4217_CURRENCY_LIST.filter((entry) => entry.status === 'active');"
    )
    lines.append("")
    lines.append(
        "export const ISO4217_CURRENCY_MAP: Readonly<Record<string, CurrencyMetadata>> = "
        "Object.fromEntries(ISO4217_CURRENCY_LIST.map((entry) => [entry.code, entry]));"
    )
    lines.append("")
    lines.append(f"export const ACTIVE_COMMERCE_CURRENCY_COUNT = {len(active_entries)} as const;")
    lines.append(TS_END_MARKER)
    return "\n".join(lines)


def splice_ts_block(existing: str, generated_block: str) -> str:
    start = existing.find(TS_BEGIN_MARKER)
    end = existing.find(TS_END_MARKER)
    if start == -1 or end == -1 or end < start:
        raise ValueError(
            f"Missing ISO 4217 generated block markers in {TS_OUT.relative_to(ROOT)}"
        )
    end_after = end + len(TS_END_MARKER)
    return existing[:start] + generated_block + existing[end_after:]


def render_sql_up(dataset: dict[str, Any]) -> str:
    active_entries = [e for e in dataset["currencies"] if e["status"] == "active"]
    ver = dataset["dataset_version"]
    pub = dataset["list_one_published"]
    lines = [
        "-- =============================================================================",
        "-- FERQORA Migration 0012: Phase 5-12A Global ISO 4217 Currency Registry",
        "-- =============================================================================",
        "-- @generated by scripts/sync_iso4217_registry.py from specs/iso4217-currencies.json.",
        f"-- Authoritative source: ISO 4217 Maintenance Agency (SIX Financial Information AG), List One ({pub}).",
        f"-- Dataset version: {ver} | Active circulating commerce currencies: {len(active_entries)}.",
        "--",
        "-- Additive, backward-compatible migration:",
        "--   1. Adds lifecycle & dataset metadata columns (`status`, `category`,",
        "--      `non_decimal_subunit`, `dataset_version`, `updated_at`) to `currencies`.",
        "--   2. Preserves all 7 existing seeded rows (`USD`, `EUR`, `GBP`, `VND`, `JPY`, `SGD`, `KWD`)",
        "--      and all existing foreign-key references across stores, prices, carts, orders, and payments.",
        f"--   3. Seeds all {len(active_entries)} active ISO 4217 circulating commerce currencies (`minor_unit IN (0, 2, 3)`).",
        "--   4. Non-commerce ISO codes (funds, precious metals, SDR, XTS, XXX) and withdrawn codes",
        "--      are NOT activated for commerce in `currencies` and remain rejected by domain validation.",
        "-- =============================================================================",
        "",
        "BEGIN;",
        "",
        "ALTER TABLE currencies",
        "    ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'active'",
        "        CHECK (status IN ('active', 'deprecated', 'withdrawn', 'non_commerce')),",
        "    ADD COLUMN IF NOT EXISTS category TEXT NOT NULL DEFAULT 'commerce'",
        "        CHECK (category IN ('commerce', 'fund', 'precious_metal', 'supranational_unit', 'testing', 'no_currency', 'historic')),",
        "    ADD COLUMN IF NOT EXISTS non_decimal_subunit BOOLEAN NOT NULL DEFAULT false,",
        f"    ADD COLUMN IF NOT EXISTS dataset_version TEXT NOT NULL DEFAULT '{sql_escape(ver)}',",
        "    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();",
        "",
        "CREATE INDEX IF NOT EXISTS idx_currencies_status_active",
        "    ON currencies (status, active, code);",
        "",
        "INSERT INTO currencies (",
        "    code, numeric_code, name, minor_unit, symbol, active, status, category, non_decimal_subunit, dataset_version",
        ") VALUES",
    ]
    row_lines = []
    for e in active_entries:
        nds = "true" if e["non_decimal_subunit"] else "false"
        row_lines.append(
            f"    ('{sql_escape(e['code'])}', '{sql_escape(e['numeric_code'])}', "
            f"'{sql_escape(e['name'])}', {e['minor_units']}, '{sql_escape(e['symbol'])}', "
            f"true, 'active', 'commerce', {nds}, '{sql_escape(ver)}')"
        )
    lines.append(",\n".join(row_lines))
    lines.extend(
        [
            "ON CONFLICT (code) DO UPDATE SET",
            "    numeric_code = EXCLUDED.numeric_code,",
            "    minor_unit = EXCLUDED.minor_unit,",
            "    symbol = EXCLUDED.symbol,",
            "    active = EXCLUDED.active,",
            "    status = EXCLUDED.status,",
            "    category = EXCLUDED.category,",
            "    non_decimal_subunit = EXCLUDED.non_decimal_subunit,",
            "    dataset_version = EXCLUDED.dataset_version,",
            "    updated_at = now();",
            "",
            "INSERT INTO schema_version (version, name, checksum_sha256)",
            "VALUES (",
            "    12,",
            "    '0012_phase5_global_iso4217_currencies',",
            "    encode(digest('0012_phase5_global_iso4217_currencies_v1', 'sha256'), 'hex')",
            ")",
            "ON CONFLICT (version) DO NOTHING;",
            "",
            "COMMIT;",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync or verify FERQORA ISO 4217 currency registry.")
    parser.add_argument("--from-xml", type=Path, help="Path to SIX list-one.xml")
    parser.add_argument("--list-three", type=Path, help="Path to SIX list-three.xml")
    parser.add_argument("--retrieved-date", default="2026-11-23", help="Retrieval date (YYYY-MM-DD)")
    parser.add_argument("--generate", action="store_true", help="Generate Rust, TS, and SQL outputs")
    parser.add_argument("--check", action="store_true", help="Verify parity without writing files")
    args = parser.parse_args()

    if args.from_xml:
        if not args.list_three:
            parser.error("--list-three is required when using --from-xml")
        dataset = build_dataset_from_xml(args.from_xml, args.list_three, args.retrieved_date)
        DATASET_PATH.write_text(json.dumps(dataset, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(
            f"ISO4217_DATASET_WRITTEN: version={dataset['dataset_version']} "
            f"active={dataset['counts']['active_commerce']} "
            f"non_commerce={dataset['counts']['non_commerce']} "
            f"withdrawn={dataset['counts']['withdrawn_tracked']}"
        )
    else:
        dataset = json.loads(DATASET_PATH.read_text(encoding="utf-8"))

    rust_expected = render_rust(dataset)
    ts_block = render_ts_block(dataset)
    ts_expected = splice_ts_block(TS_OUT.read_text(encoding="utf-8"), ts_block)
    sql_expected = render_sql_up(dataset)

    if args.generate:
        RUST_OUT.write_text(rust_expected, encoding="utf-8")
        TS_OUT.write_text(ts_expected, encoding="utf-8")
        SQL_UP_OUT.write_text(sql_expected, encoding="utf-8")
        print(
            f"ISO4217_ARTIFACTS_GENERATED: rust={RUST_OUT.relative_to(ROOT)}, "
            f"ts={TS_OUT.relative_to(ROOT)}, sql={SQL_UP_OUT.relative_to(ROOT)}"
        )

    if args.check:
        mismatches = []
        for label, path, expected in [
            ("rust", RUST_OUT, rust_expected),
            ("ts", TS_OUT, ts_expected),
            ("sql", SQL_UP_OUT, sql_expected),
        ]:
            if not path.exists() or path.read_text(encoding="utf-8") != expected:
                mismatches.append(f"{label} ({path.relative_to(ROOT)})")
        if mismatches:
            print(f"ISO4217_PARITY_ERROR: drift detected in {', '.join(mismatches)}", file=sys.stderr)
            return 1
        print(
            f"ISO4217_REGISTRY_PARITY_VERIFIED: version={dataset['dataset_version']}, "
            f"active={dataset['counts']['active_commerce']}, "
            f"non_commerce={dataset['counts']['non_commerce']}, "
            f"withdrawn={dataset['counts']['withdrawn_tracked']}, targets=rust+ts+sql"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
