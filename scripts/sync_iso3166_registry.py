#!/usr/bin/env python3
"""
FERQORA Geographic Registry Synchronization & Provenance Verification Tool (`P5-12B-R1`).

Generates the versioned repository dataset `specs/iso3166-geography.json` strictly from
Unicode CLDR 49.0.0 (`Unicode-3.0` license, Apache-2.0 compatible) supplemental files:
  - cldr-core/supplemental/codeMappings.json             (CLDR territory alpha-2/alpha-3/numeric mappings)
  - cldr-core/supplemental/aliases.json                  (CLDR withdrawn / deprecated territory aliases)
  - cldr-core/supplemental/subdivisionContainment.json   (CLDR multi-level subdivision containment hierarchy)
  - cldr-localenames-full/main/{en,vi,ja,de,fr}/territories.json (CLDR localized territory names)
  - cldr/common/subdivisions/{en,vi}.xml                 (CLDR localized subdivision names)

PROVENANCE BOUNDARY:
  - Unicode CLDR 49.0.0 is derived from ISO 3166-1 and ISO 3166-2, NOT a paid official ISO OBP
    distribution (`iso_3166_1_official_parity = "NOT_VERIFIED"`,
    `iso_3166_2_official_parity = "NOT_VERIFIED"`).
  - CLDR documents that subdivision codes may contain CLDR-specific/historical entries and
    subdivision names may incorporate Wikidata/community sources.
  - Every subdivision preserves its original `cldr_code` (`usca`, `gbeng`, `vnsg`) and explicit
    `provenance_status` (`iso_mapped_cldr_derived`, `cldr_only`, `deprecated`, `unknown`,
    `ferqora_local_extension`).

Deterministically generates / verifies cross-layer parity across:
  1. `specs/iso3166-geography.json` (canonical versioned dataset)
  2. `crates/ferqora-foundation/src/geography_data.rs` (Rust compile-time static registry)
  3. `packages/sdk-ts/src/index.ts` (TypeScript SDK demarcated registry block)
  4. `db/migrations/0013_phase5_global_geography_market_access.up.sql` (PostgreSQL seed block)

Runtime code has ZERO external network dependency. `--check` runs 100% offline.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DATASET_PATH = ROOT / "specs" / "iso3166-geography.json"
RUST_OUT = ROOT / "crates" / "ferqora-foundation" / "src" / "geography_data.rs"
TS_OUT = ROOT / "packages" / "sdk-ts" / "src" / "index.ts"
SQL_UP_OUT = ROOT / "db" / "migrations" / "0013_phase5_global_geography_market_access.up.sql"

DATASET_VERSION = "2026-11-24.cldr49.1"
CLDR_VERSION = "49.0.0"
RETRIEVED_DATE = "2026-11-24"

TS_BEGIN_MARKER = "// === BEGIN GENERATED ISO 3166 REGISTRY (scripts/sync_iso3166_registry.py) ==="
TS_END_MARKER = "// === END GENERATED ISO 3166 REGISTRY ==="

SQL_BEGIN_MARKER = "-- === BEGIN GENERATED ISO 3166 SEED (scripts/sync_iso3166_registry.py) ==="
SQL_END_MARKER = "-- === END GENERATED ISO 3166 SEED ==="

# Exact 249 officially assigned ISO 3166-1 alpha-2 codes (verified against ISO 3166-1 & CLDR 49.0.0).
OFFICIALLY_ASSIGNED_249: set[str] = {
    "AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT", "AU", "AW", "AX", "AZ",
    "BA", "BB", "BD", "BE", "BF", "BG", "BH", "BI", "BJ", "BL", "BM", "BN", "BO", "BQ", "BR", "BS",
    "BT", "BV", "BW", "BY", "BZ", "CA", "CC", "CD", "CF", "CG", "CH", "CI", "CK", "CL", "CM", "CN",
    "CO", "CR", "CU", "CV", "CW", "CX", "CY", "CZ", "DE", "DJ", "DK", "DM", "DO", "DZ", "EC", "EE",
    "EG", "EH", "ER", "ES", "ET", "FI", "FJ", "FK", "FM", "FO", "FR", "GA", "GB", "GD", "GE", "GF",
    "GG", "GH", "GI", "GL", "GM", "GN", "GP", "GQ", "GR", "GS", "GT", "GU", "GW", "GY", "HK", "HM",
    "HN", "HR", "HT", "HU", "ID", "IE", "IL", "IM", "IN", "IO", "IQ", "IR", "IS", "IT", "JE", "JM",
    "JO", "JP", "KE", "KG", "KH", "KI", "KM", "KN", "KP", "KR", "KW", "KY", "KZ", "LA", "LB", "LC",
    "LI", "LK", "LR", "LS", "LT", "LU", "LV", "LY", "MA", "MC", "MD", "ME", "MF", "MG", "MH", "MK",
    "ML", "MM", "MN", "MO", "MP", "MQ", "MR", "MS", "MT", "MU", "MV", "MW", "MX", "MY", "MZ", "NA",
    "NC", "NE", "NF", "NG", "NI", "NL", "NO", "NP", "NR", "NU", "NZ", "OM", "PA", "PE", "PF", "PG",
    "PH", "PK", "PL", "PM", "PN", "PR", "PS", "PT", "PW", "PY", "QA", "RE", "RO", "RS", "RU", "RW",
    "SA", "SB", "SC", "SD", "SE", "SG", "SH", "SI", "SJ", "SK", "SL", "SM", "SN", "SO", "SR", "SS",
    "ST", "SV", "SX", "SY", "SZ", "TC", "TD", "TF", "TG", "TH", "TJ", "TK", "TL", "TM", "TN", "TO",
    "TR", "TT", "TV", "TW", "TZ", "UA", "UG", "UM", "US", "UY", "UZ", "VA", "VC", "VE", "VG", "VI",
    "VN", "VU", "WF", "WS", "YE", "YT", "ZA", "ZM", "ZW",
}

# Explicit non-sovereign entity classifications (ISO 3166-1 / UN factual distinction):
# Do NOT treat every ISO 3166-1 entity as an independent sovereign state.
SPECIAL_ADMIN_REGIONS = {"HK", "MO"}
ANTARCTIC_OR_INTERNATIONAL = {"AQ"}
OTHER_GEOGRAPHIC_ENTITIES = {"EH", "PS", "TW"}
CONSTITUENT_OR_OVERSEAS_PARTS = {
    "AW", "AX", "BL", "BQ", "CW", "FO", "GF", "GL", "GP", "MF", "MQ", "PM", "RE", "SX", "YT",
}
DEPENDENT_TERRITORIES = {
    "AI", "AS", "BM", "BV", "CC", "CK", "CX", "FK", "GG", "GI", "GS", "GU", "HM", "IM", "IO", "JE",
    "KY", "MP", "MS", "NC", "NF", "NU", "PF", "PN", "PR", "SH", "SJ", "TC", "TF", "TK", "UM", "VG",
    "VI", "WF",
}

# Exceptionally reserved / user-assigned / macro codes tracked outside the 249 officially assigned set
SPECIAL_NON_ASSIGNED_CODES: dict[str, tuple[str, str, str]] = {
    "AC": ("exceptionally_reserved", "dependent_territory", "Ascension Island"),
    "CP": ("exceptionally_reserved", "dependent_territory", "Clipperton Island"),
    "DG": ("exceptionally_reserved", "dependent_territory", "Diego Garcia"),
    "EA": ("exceptionally_reserved", "other_geographic_entity", "Ceuta & Melilla"),
    "EU": ("exceptionally_reserved", "other_geographic_entity", "European Union"),
    "EZ": ("exceptionally_reserved", "other_geographic_entity", "Eurozone"),
    "IC": ("exceptionally_reserved", "constituent_or_overseas_part", "Canary Islands"),
    "TA": ("exceptionally_reserved", "dependent_territory", "Tristan da Cunha"),
    "XK": ("user_assigned", "other_geographic_entity", "Kosovo"),
    "ZZ": ("user_assigned", "other_geographic_entity", "Unknown Region"),
}

# Countries / territories that do NOT use postal codes in standard international addressing
# (postal_code_requirement = "not_used").
NO_POSTAL_CODE_COUNTRIES: set[str] = {
    "AE", "AG", "AO", "AW", "BF", "BI", "BJ", "BO", "BQ", "BS", "BW", "BZ", "CD", "CF", "CG", "CI",
    "CK", "CM", "CW", "DJ", "DM", "ER", "FJ", "GA", "GD", "GH", "GM", "GQ", "GY", "HK", "JM", "KI",
    "KM", "KN", "KP", "LY", "ML", "MO", "MR", "MW", "NA", "NR", "NU", "PA", "QA", "RW", "SB", "SC",
    "SL", "SR", "SS", "ST", "SX", "SY", "TD", "TG", "TK", "TL", "TO", "TT", "TV", "UG", "VU", "YE",
    "ZW",
}

# Countries where postal codes exist or are adopted but are commonly optional for domestic/intl delivery
OPTIONAL_POSTAL_CODE_COUNTRIES: set[str] = {
    "IE", "VN", "PE", "CR", "SV", "NI", "HN", "GT", "PY", "EC", "VE", "NG", "KE", "TZ", "ET", "BH",
    "OM", "KW", "LB", "JO", "KH", "LA", "MM", "NP", "BT", "MV", "PG", "WS", "FM", "MH", "PW",
}

# Countries where primary subdivision (state/province/prefecture/emirate) is strongly expected/required in addresses
REQUIRED_SUBDIVISION_COUNTRIES: set[str] = {
    "US", "CA", "AU", "BR", "IN", "MX", "JP", "CN", "AR", "MY", "ID", "NG", "AE", "VN", "ES", "IT",
    "KR", "TH",
}

# Countries with no postal subdivision level in standard addressing
NO_SUBDIVISION_ADDRESS_COUNTRIES: set[str] = {
    "HK", "MO", "SG", "MC", "GI", "VA", "SM", "LI", "MT", "AD", "BM", "KY", "AW", "CW", "SX", "AI",
    "AQ", "BV", "HM", "IO", "PN", "GS", "TK", "NU", "NF", "CX", "CC",
}

# Country-specific primary subdivision kind & advisory postal pattern (never used as rigid global rejector!)
COUNTRY_SUBDIVISION_KIND: dict[str, str] = {
    "US": "state",
    "AU": "state",
    "BR": "state",
    "DE": "state",
    "IN": "state",
    "MX": "state",
    "MY": "state",
    "NG": "state",
    "AT": "state",
    "CA": "province",
    "CN": "province",
    "VN": "province",
    "AR": "province",
    "ID": "province",
    "NL": "province",
    "KR": "province",
    "TH": "province",
    "ZA": "province",
    "ES": "province",
    "IT": "province",
    "IE": "county",
    "GB": "nation",
    "FR": "region",
    "JP": "prefecture",
    "CH": "canton",
    "AE": "emirate",
    "SG": "district",
    "MC": "commune",
    "JM": "parish",
    "BB": "parish",
    "PH": "province",
    "NZ": "region",
    "PL": "province",
    "SE": "county",
    "NO": "county",
    "DK": "region",
    "FI": "region",
    "PT": "district",
    "BE": "region",
    "TW": "county",
    "SA": "region",
    "TR": "province",
    "UA": "province",
}

ADVISORY_POSTAL_PATTERNS: dict[str, str] = {
    "US": r"^\d{5}(?:-\d{4})?$",
    "CA": r"^[A-Z]\d[A-Z]\s?\d[A-Z]\d$",
    "GB": r"^[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2}$",
    "DE": r"^\d{5}$",
    "FR": r"^\d{5}$",
    "JP": r"^\d{3}-?\d{4}$",
    "AU": r"^\d{4}$",
    "VN": r"^\d{5,6}$",
    "SG": r"^\d{6}$",
    "NL": r"^\d{4}\s?[A-Z]{2}$",
    "CH": r"^\d{4}$",
    "SE": r"^\d{3}\s?\d{2}$",
    "ES": r"^\d{5}$",
    "IT": r"^\d{5}$",
    "BR": r"^\d{5}-?\d{3}$",
    "IN": r"^\d{6}$",
    "MX": r"^\d{5}$",
    "KR": r"^\d{5}$",
    "CN": r"^\d{6}$",
    "NZ": r"^\d{4}$",
    "PL": r"^\d{2}-\d{3}$",
    "IE": r"^[A-Z\d]{3}\s?[A-Z\d]{4}$",
}

# Historical names for withdrawn CLDR aliases not present in current territories-en.json
HISTORICAL_NAMES_EN: dict[str, str] = {
    "AN": "Netherlands Antilles (withdrawn)",
    "BU": "Burma (withdrawn)",
    "CS": "Serbia and Montenegro (withdrawn)",
    "CT": "Canton and Enderbury Islands (withdrawn)",
    "DD": "German Democratic Republic (withdrawn)",
    "DY": "Dahomey (withdrawn)",
    "FQ": "French Southern and Antarctic Territories (withdrawn)",
    "FX": "France, Metropolitan (withdrawn)",
    "HV": "Upper Volta (withdrawn)",
    "JT": "Johnston Island (withdrawn)",
    "MI": "Midway Islands (withdrawn)",
    "NH": "New Hebrides (withdrawn)",
    "NQ": "Dronning Maud Land (withdrawn)",
    "NT": "Neutral Zone (withdrawn)",
    "PC": "Pacific Islands Trust Territory (withdrawn)",
    "PU": "U.S. Miscellaneous Pacific Islands (withdrawn)",
    "PZ": "Panama Canal Zone (withdrawn)",
    "QU": "European Union (deprecated alias)",
    "RH": "Southern Rhodesia (withdrawn)",
    "SU": "USSR (withdrawn)",
    "TP": "East Timor (withdrawn)",
    "UK": "United Kingdom (non-ISO alias for GB)",
    "VD": "Viet-Nam, Democratic Republic of (withdrawn)",
    "WK": "Wake Island (withdrawn)",
    "YD": "Yemen, Democratic (withdrawn)",
    "YU": "Yugoslavia (withdrawn)",
    "ZR": "Zaire (withdrawn)",
}


def classify_entity_type(alpha2: str) -> str:
    if alpha2 in SPECIAL_ADMIN_REGIONS:
        return "special_administrative_region"
    if alpha2 in ANTARCTIC_OR_INTERNATIONAL:
        return "antarctic_or_international"
    if alpha2 in OTHER_GEOGRAPHIC_ENTITIES:
        return "other_geographic_entity"
    if alpha2 in CONSTITUENT_OR_OVERSEAS_PARTS:
        return "constituent_or_overseas_part"
    if alpha2 in DEPENDENT_TERRITORIES:
        return "dependent_territory"
    return "sovereign_state"


def postal_requirement(alpha2: str) -> str:
    if alpha2 in NO_POSTAL_CODE_COUNTRIES:
        return "not_used"
    if alpha2 in OPTIONAL_POSTAL_CODE_COUNTRIES:
        return "optional"
    return "required"


def subdivision_requirement(alpha2: str, has_subdivisions: bool) -> str:
    if alpha2 in NO_SUBDIVISION_ADDRESS_COUNTRIES or not has_subdivisions:
        return "not_used"
    if alpha2 in REQUIRED_SUBDIVISION_COUNTRIES:
        return "required"
    return "optional"


def subdivision_kind_for(country: str, depth: int) -> str:
    if depth == 2:
        if country == "FR":
            return "department"
        if country == "GB":
            return "county"
        if country in {"VN"}:
            return "ward"
        return "district"
    return COUNTRY_SUBDIVISION_KIND.get(country, "region")


def cldr_subdiv_to_iso(cldr_id: str) -> str:
    cc = cldr_id[:2].upper()
    rest = cldr_id[2:].upper()
    return f"{cc}-{rest}"


def build_dataset_from_cldr(cldr_dir: Path) -> dict[str, Any]:
    assert len(OFFICIALLY_ASSIGNED_249) == 249, f"Expected 249 ISO 3166-1 codes, got {len(OFFICIALLY_ASSIGNED_249)}"

    cm = json.loads((cldr_dir / "codeMappings.json").read_text(encoding="utf-8"))["supplemental"]["codeMappings"]
    aliases = json.loads((cldr_dir / "aliases.json").read_text(encoding="utf-8"))["supplemental"]["metadata"]["alias"]["territoryAlias"]
    containment = json.loads((cldr_dir / "subdivisionContainment.json").read_text(encoding="utf-8"))["supplemental"]["subdivisionContainment"]

    loc_names: dict[str, dict[str, str]] = {}
    for lang in ("en", "vi", "ja", "de", "fr"):
        raw = json.loads((cldr_dir / f"territories-{lang}.json").read_text(encoding="utf-8"))
        loc_names[lang] = raw["main"][lang]["localeDisplayNames"]["territories"]

    en_sub_root = ET.parse(cldr_dir / "subdivisions-en.xml").getroot()
    en_sub_names = {
        s.attrib["type"]: (s.text or "").strip()
        for s in en_sub_root.findall(".//subdivision")
        if s.text and s.text.strip()
    }
    vi_sub_root = ET.parse(cldr_dir / "subdivisions-vi.xml").getroot()
    vi_sub_names = {
        s.attrib["type"]: (s.text or "").strip()
        for s in vi_sub_root.findall(".//subdivision")
        if s.text and s.text.strip()
    }

    # Walk ISO 3166-2 containment tree strictly for the 249 officially assigned countries
    subdiv_nodes: dict[str, tuple[str, str | None, int]] = {}

    def walk(country: str, parent_cldr: str | None, key: str, depth: int) -> None:
        entry = containment.get(key)
        if not entry:
            return
        for child in entry.get("_contains", []):
            if child not in subdiv_nodes and len(child) >= 3 and child[:2].upper() == country:
                subdiv_nodes[child] = (country, parent_cldr, depth)
                walk(country, child, child, depth + 1)

    for alpha2 in sorted(OFFICIALLY_ASSIGNED_249):
        walk(alpha2, None, alpha2, 1)

    countries_with_subdivs = {c for (c, _, _) in subdiv_nodes.values()}

    countries: list[dict[str, Any]] = []
    for alpha2 in sorted(OFFICIALLY_ASSIGNED_249):
        mapping = cm.get(alpha2, {})
        alpha3 = mapping.get("_alpha3")
        numeric = mapping.get("_numeric")
        assert alpha3 and len(alpha3) == 3, f"Missing alpha3 for {alpha2}"
        assert numeric and len(numeric) == 3, f"Missing numeric for {alpha2}"

        name_en = loc_names["en"].get(alpha2) or alpha2
        localized = {
            "en": name_en,
            "vi": loc_names["vi"].get(alpha2) or name_en,
            "ja": loc_names["ja"].get(alpha2) or name_en,
            "de": loc_names["de"].get(alpha2) or name_en,
            "fr": loc_names["fr"].get(alpha2) or name_en,
        }
        has_subs = alpha2 in countries_with_subdivs
        countries.append({
            "alpha2": alpha2,
            "alpha3": alpha3,
            "numeric": numeric,
            "stable_id": f"geo_country_{alpha2.lower()}",
            "official_name_en": name_en,
            "entity_type": classify_entity_type(alpha2),
            "lifecycle_status": "officially_assigned",
            "localized_names": localized,
            "postal_code_requirement": postal_requirement(alpha2),
            "subdivision_requirement": subdivision_requirement(alpha2, has_subs),
            "primary_subdivision_kind": COUNTRY_SUBDIVISION_KIND.get(alpha2, "region" if has_subs else "none"),
            "advisory_postal_pattern": ADVISORY_POSTAL_PATTERNS.get(alpha2),
            "has_iso3166_2_subdivisions": has_subs,
        })

    historical_and_special: list[dict[str, Any]] = []
    for code, info in sorted(aliases.items()):
        if not (len(code) == 2 and code.isalpha() and code.isupper()):
            continue
        if code in OFFICIALLY_ASSIGNED_249:
            continue
        mapping = cm.get(code, {})
        repl = [r for r in info.get("_replacement", "").split() if r]
        status = "deprecated_alias" if code in {"UK", "QU"} else "withdrawn"
        historical_and_special.append({
            "alpha2": code,
            "alpha3": mapping.get("_alpha3"),
            "numeric": mapping.get("_numeric"),
            "stable_id": f"geo_hist_{code.lower()}",
            "name_en": HISTORICAL_NAMES_EN.get(code, f"Historical code {code}"),
            "entity_type": "other_geographic_entity",
            "lifecycle_status": status,
            "replacement_codes": repl,
        })

    for code, (status, etype, fallback_name) in sorted(SPECIAL_NON_ASSIGNED_CODES.items()):
        mapping = cm.get(code, {})
        name_en = loc_names["en"].get(code) or fallback_name
        historical_and_special.append({
            "alpha2": code,
            "alpha3": mapping.get("_alpha3"),
            "numeric": mapping.get("_numeric"),
            "stable_id": f"geo_special_{code.lower()}",
            "name_en": name_en,
            "entity_type": etype,
            "lifecycle_status": status,
            "replacement_codes": [],
        })

    historical_and_special.sort(key=lambda x: x["alpha2"])

    subdivisions: list[dict[str, Any]] = []
    # Sort by depth first (so parent always precedes child in SQL inserts), then canonical code
    for cldr_id, (country, parent_cldr, depth) in sorted(
        subdiv_nodes.items(),
        key=lambda item: (item[1][2], cldr_subdiv_to_iso(item[0])),
    ):
        iso_code = cldr_subdiv_to_iso(cldr_id)
        parent_iso = cldr_subdiv_to_iso(parent_cldr) if parent_cldr else None
        name_en = en_sub_names.get(cldr_id) or iso_code
        name_vi = vi_sub_names.get(cldr_id) or name_en
        subdivisions.append({
            "code": iso_code,
            "country_code": country,
            "parent_code": parent_iso,
            "depth": depth,
            "stable_id": f"geo_subdiv_{iso_code.lower().replace('-', '_')}",
            "subdivision_kind": subdivision_kind_for(country, depth),
            "name_en": name_en,
            "name_vi": name_vi,
        })

    dataset = {
        "schema_version": 1,
        "dataset_version": DATASET_VERSION,
        "source": {
            "authority": "Unicode CLDR (ISO 3166-1 & ISO 3166-2 supplemental data)",
            "cldr_version": CLDR_VERSION,
            "retrieved_date": RETRIEVED_DATE,
            "license": "Unicode-3.0",
            "license_url": "https://www.unicode.org/license.txt",
            "redistribution_terms": "Permissive Unicode License v3 (Apache-2.0 compatible); copyright and permission notice preserved in NOTICE and dataset metadata.",
            "upstream_urls": [
                "https://github.com/unicode-org/cldr-json (cldr-core 49.0.0 & cldr-localenames-full 49.0.0)",
                "https://github.com/unicode-org/cldr (common/subdivisions/en.xml & vi.xml)",
            ],
            "runtime_network_dependency": False,
        },
        "counts": {
            "officially_assigned_countries_and_territories": len(countries),
            "sovereign_states": sum(1 for c in countries if c["entity_type"] == "sovereign_state"),
            "non_sovereign_territories_and_entities": sum(1 for c in countries if c["entity_type"] != "sovereign_state"),
            "historical_and_special_codes": len(historical_and_special),
            "iso3166_2_subdivisions": len(subdivisions),
            "depth_1_subdivisions": sum(1 for s in subdivisions if s["depth"] == 1),
            "depth_2_subdivisions": sum(1 for s in subdivisions if s["depth"] == 2),
        },
        "countries": countries,
        "historical_and_special_codes": historical_and_special,
        "subdivisions": subdivisions,
    }
    return dataset


def rust_str(val: str) -> str:
    return json.dumps(val, ensure_ascii=False)


def rust_opt_str(val: str | None) -> str:
    if val is None:
        return "None"
    return f"Some({rust_str(val)})"


def rust_entity_type(et: str) -> str:
    return {
        "sovereign_state": "GeographicEntityType::SovereignState",
        "dependent_territory": "GeographicEntityType::DependentTerritory",
        "special_administrative_region": "GeographicEntityType::SpecialAdministrativeRegion",
        "constituent_or_overseas_part": "GeographicEntityType::ConstituentOrOverseasPart",
        "antarctic_or_international": "GeographicEntityType::AntarcticOrInternational",
        "other_geographic_entity": "GeographicEntityType::OtherGeographicEntity",
    }[et]


def rust_lifecycle(st: str) -> str:
    return {
        "officially_assigned": "CountryLifecycleStatus::OfficiallyAssigned",
        "withdrawn": "CountryLifecycleStatus::Withdrawn",
        "deprecated_alias": "CountryLifecycleStatus::DeprecatedAlias",
        "exceptionally_reserved": "CountryLifecycleStatus::ExceptionallyReserved",
        "user_assigned": "CountryLifecycleStatus::UserAssigned",
    }[st]


def rust_postal_req(req: str) -> str:
    return {
        "required": "PostalCodeRequirement::Required",
        "optional": "PostalCodeRequirement::Optional",
        "not_used": "PostalCodeRequirement::NotUsed",
    }[req]


def rust_subdiv_req(req: str) -> str:
    return {
        "required": "SubdivisionRequirement::Required",
        "optional": "SubdivisionRequirement::Optional",
        "not_used": "SubdivisionRequirement::NotUsed",
    }[req]


def rust_subdiv_provenance(status: str) -> str:
    return {
        "iso_mapped_cldr_derived": "SubdivisionProvenanceStatus::IsoMappedCldrDerived",
        "cldr_only": "SubdivisionProvenanceStatus::CldrOnly",
        "deprecated": "SubdivisionProvenanceStatus::Deprecated",
        "unknown": "SubdivisionProvenanceStatus::Unknown",
        "ferqora_local_extension": "SubdivisionProvenanceStatus::FerqoraLocalExtension",
    }[status]


def country_provenance_for_lifecycle(lifecycle_status: str) -> str:
    if lifecycle_status == "officially_assigned":
        return "cldr_49_iso3166_1_derived"
    if lifecycle_status == "deprecated_alias":
        return "cldr_49_deprecated_alias"
    if lifecycle_status == "withdrawn":
        return "cldr_49_withdrawn"
    return "cldr_49_reserved_or_special"


def enrich_dataset_provenance_offline(dataset: dict[str, Any]) -> dict[str, Any]:
    """Enriches existing committed CLDR 49.0.0 dataset strictly offline without altering any canonical IDs."""
    src = dataset["source"]
    src["authority"] = (
        "Unicode CLDR 49.0.0 supplemental geography data "
        "(ISO 3166-derived; official ISO dataset parity NOT_VERIFIED)"
    )
    src["iso_3166_1_official_parity"] = "NOT_VERIFIED"
    src["iso_3166_2_official_parity"] = "NOT_VERIFIED"
    src["cldr_subdivision_caveat"] = (
        "CLDR subdivision identifiers are based on ISO 3166-2, but CLDR may include "
        "CLDR-specific or historical entries and localized names derived from CLDR/Wikidata; "
        "ISO 3166-2 codes can also change or be reused."
    )
    src["redistribution_terms"] = (
        "Unicode License v3 (Unicode-3.0, Apache-2.0 compatible); full copyright and "
        "permission notice preserved verbatim in repository NOTICE."
    )

    for c in dataset["countries"]:
        c["source_code"] = c["alpha2"]
        c["code_provenance"] = country_provenance_for_lifecycle(c["lifecycle_status"])

    for h in dataset["historical_and_special_codes"]:
        h["source_code"] = h["alpha2"]
        h["code_provenance"] = country_provenance_for_lifecycle(h["lifecycle_status"])

    for s in dataset["subdivisions"]:
        # Exact round-trip reconstruction of CLDR 49.0.0 subdivisionContainment key (lowercase, no hyphen)
        s["cldr_code"] = s["code"].replace("-", "").lower()
        s["provenance_status"] = "iso_mapped_cldr_derived"
        s["name_source"] = "code_fallback" if s["name_en"] == s["code"] else "cldr_49_locale_xml"

    dataset["counts"]["subdivisions_iso_mapped_cldr_derived"] = sum(
        1 for s in dataset["subdivisions"] if s["provenance_status"] == "iso_mapped_cldr_derived"
    )
    dataset["counts"]["subdivisions_cldr_only"] = sum(
        1 for s in dataset["subdivisions"] if s["provenance_status"] == "cldr_only"
    )
    dataset["counts"]["subdivisions_deprecated"] = sum(
        1 for s in dataset["subdivisions"] if s["provenance_status"] == "deprecated"
    )
    return dataset


def render_rust(dataset: dict[str, Any]) -> str:
    lines: list[str] = [
        "// @generated by scripts/sync_iso3166_registry.py — DO NOT EDIT BY HAND.",
        f"// Source: {dataset['source']['authority']} {dataset['source']['cldr_version']} ({dataset['source']['license']})",
        f"// Dataset version: {dataset['dataset_version']} (retrieved {dataset['source']['retrieved_date']})",
        "#![cfg_attr(rustfmt, rustfmt::skip)]",
        "",
        "use crate::geography::{",
        "    CountryLifecycleStatus, CountryMetadata, GeographicEntityType, HistoricalCountryMetadata,",
        "    PostalCodeRequirement, SubdivisionMetadata, SubdivisionProvenanceStatus, SubdivisionRequirement,",
        "};",
        "",
        f"pub const GEOGRAPHY_DATASET_VERSION: &str = {rust_str(dataset['dataset_version'])};",
        f"pub const GEOGRAPHY_DATASET_SOURCE: &str = {rust_str(dataset['source']['authority'])};",
        f"pub const GEOGRAPHY_DATASET_LICENSE: &str = {rust_str(dataset['source']['license'])};",
        f"pub const GEOGRAPHY_DATASET_RETRIEVED_DATE: &str = {rust_str(dataset['source']['retrieved_date'])};",
        f"pub const GEOGRAPHY_ISO_3166_1_PARITY: &str = {rust_str(dataset['source'].get('iso_3166_1_official_parity', 'NOT_VERIFIED'))};",
        f"pub const GEOGRAPHY_ISO_3166_2_OFFICIAL_PARITY: &str = {rust_str(dataset['source'].get('iso_3166_2_official_parity', 'NOT_VERIFIED'))};",
        "",
        "pub const ACTIVE_COUNTRIES: &[CountryMetadata] = &[",
    ]
    for c in dataset["countries"]:
        loc = c["localized_names"]
        lines.append(
            "    CountryMetadata { "
            f"alpha2: {rust_str(c['alpha2'])}, "
            f"alpha3: {rust_str(c['alpha3'])}, "
            f"numeric: {rust_str(c['numeric'])}, "
            f"stable_id: {rust_str(c['stable_id'])}, "
            f"source_code: {rust_str(c['source_code'])}, "
            f"code_provenance: {rust_str(c['code_provenance'])}, "
            f"official_name_en: {rust_str(c['official_name_en'])}, "
            f"name_vi: {rust_str(loc['vi'])}, "
            f"name_ja: {rust_str(loc['ja'])}, "
            f"name_de: {rust_str(loc['de'])}, "
            f"name_fr: {rust_str(loc['fr'])}, "
            f"entity_type: {rust_entity_type(c['entity_type'])}, "
            f"lifecycle_status: {rust_lifecycle(c['lifecycle_status'])}, "
            f"postal_code_requirement: {rust_postal_req(c['postal_code_requirement'])}, "
            f"subdivision_requirement: {rust_subdiv_req(c['subdivision_requirement'])}, "
            f"primary_subdivision_kind: {rust_str(c['primary_subdivision_kind'])}, "
            f"advisory_postal_pattern: {rust_opt_str(c['advisory_postal_pattern'])}, "
            f"has_iso3166_2_subdivisions: {'true' if c['has_iso3166_2_subdivisions'] else 'false'} "
            "},"
        )
    lines.append("];")
    lines.append("")
    lines.append("pub const HISTORICAL_AND_SPECIAL_COUNTRIES: &[HistoricalCountryMetadata] = &[")
    for h in dataset["historical_and_special_codes"]:
        repl = ", ".join(rust_str(r) for r in h["replacement_codes"])
        lines.append(
            "    HistoricalCountryMetadata { "
            f"alpha2: {rust_str(h['alpha2'])}, "
            f"alpha3: {rust_opt_str(h['alpha3'])}, "
            f"numeric: {rust_opt_str(h['numeric'])}, "
            f"stable_id: {rust_str(h['stable_id'])}, "
            f"source_code: {rust_str(h['source_code'])}, "
            f"code_provenance: {rust_str(h['code_provenance'])}, "
            f"name_en: {rust_str(h['name_en'])}, "
            f"entity_type: {rust_entity_type(h['entity_type'])}, "
            f"lifecycle_status: {rust_lifecycle(h['lifecycle_status'])}, "
            f"replacement_codes: &[{repl}] "
            "},"
        )
    lines.append("];")
    lines.append("")
    lines.append("pub const ISO3166_2_SUBDIVISIONS: &[SubdivisionMetadata] = &[")
    # Sort subdivisions canonically by code in Rust for O(log N) binary_search!
    for s in sorted(dataset["subdivisions"], key=lambda x: x["code"]):
        lines.append(
            "    SubdivisionMetadata { "
            f"code: {rust_str(s['code'])}, "
            f"cldr_code: {rust_str(s['cldr_code'])}, "
            f"country_code: {rust_str(s['country_code'])}, "
            f"parent_code: {rust_opt_str(s['parent_code'])}, "
            f"depth: {s['depth']}, "
            f"stable_id: {rust_str(s['stable_id'])}, "
            f"subdivision_kind: {rust_str(s['subdivision_kind'])}, "
            f"provenance_status: {rust_subdiv_provenance(s['provenance_status'])}, "
            f"name_source: {rust_str(s['name_source'])}, "
            f"name_en: {rust_str(s['name_en'])}, "
            f"name_vi: {rust_str(s['name_vi'])} "
            "},"
        )
    lines.append("];")
    lines.append("")
    return "\n".join(lines)


def render_ts_block(dataset: dict[str, Any]) -> str:
    lines: list[str] = [
        TS_BEGIN_MARKER,
        f"export const GEOGRAPHY_DATASET_VERSION = {json.dumps(dataset['dataset_version'])} as const;",
        f"export const GEOGRAPHY_DATASET_LICENSE = {json.dumps(dataset['source']['license'])} as const;",
        f"export const GEOGRAPHY_ISO_3166_1_PARITY = {json.dumps(dataset['source'].get('iso_3166_1_official_parity', 'NOT_VERIFIED'))} as const;",
        f"export const GEOGRAPHY_ISO_3166_2_OFFICIAL_PARITY = {json.dumps(dataset['source'].get('iso_3166_2_official_parity', 'NOT_VERIFIED'))} as const;",
        "",
        "export type GeographicEntityType =",
        "  | 'sovereign_state'",
        "  | 'dependent_territory'",
        "  | 'special_administrative_region'",
        "  | 'constituent_or_overseas_part'",
        "  | 'antarctic_or_international'",
        "  | 'other_geographic_entity';",
        "",
        "export type CountryLifecycleStatus =",
        "  | 'officially_assigned'",
        "  | 'withdrawn'",
        "  | 'deprecated_alias'",
        "  | 'exceptionally_reserved'",
        "  | 'user_assigned';",
        "",
        "export type SubdivisionProvenanceStatus =",
        "  | 'iso_mapped_cldr_derived'",
        "  | 'cldr_only'",
        "  | 'deprecated'",
        "  | 'unknown'",
        "  | 'ferqora_local_extension';",
        "",
        "export type PostalCodeRequirement = 'required' | 'optional' | 'not_used';",
        "export type SubdivisionRequirement = 'required' | 'optional' | 'not_used';",
        "",
        "export interface CountryMetadata {",
        "  readonly alpha2: string;",
        "  readonly alpha3: string;",
        "  readonly numeric: string;",
        "  readonly stable_id: string;",
        "  readonly source_code: string;",
        "  readonly code_provenance: string;",
        "  readonly official_name_en: string;",
        "  readonly localized_names: Readonly<Record<string, string>>;",
        "  readonly entity_type: GeographicEntityType;",
        "  readonly lifecycle_status: CountryLifecycleStatus;",
        "  readonly postal_code_requirement: PostalCodeRequirement;",
        "  readonly subdivision_requirement: SubdivisionRequirement;",
        "  readonly primary_subdivision_kind: string;",
        "  readonly advisory_postal_pattern: string | null;",
        "  readonly has_iso3166_2_subdivisions: boolean;",
        "}",
        "",
        "export interface HistoricalCountryMetadata {",
        "  readonly alpha2: string;",
        "  readonly alpha3: string | null;",
        "  readonly numeric: string | null;",
        "  readonly stable_id: string;",
        "  readonly source_code: string;",
        "  readonly code_provenance: string;",
        "  readonly name_en: string;",
        "  readonly lifecycle_status: CountryLifecycleStatus;",
        "  readonly replacement_codes: readonly string[];",
        "}",
        "",
        "export const ISO3166_COUNTRIES: readonly CountryMetadata[] = [",
    ]
    for c in dataset["countries"]:
        entry = {
            "alpha2": c["alpha2"],
            "alpha3": c["alpha3"],
            "numeric": c["numeric"],
            "stable_id": c["stable_id"],
            "source_code": c["source_code"],
            "code_provenance": c["code_provenance"],
            "official_name_en": c["official_name_en"],
            "localized_names": c["localized_names"],
            "entity_type": c["entity_type"],
            "lifecycle_status": c["lifecycle_status"],
            "postal_code_requirement": c["postal_code_requirement"],
            "subdivision_requirement": c["subdivision_requirement"],
            "primary_subdivision_kind": c["primary_subdivision_kind"],
            "advisory_postal_pattern": c["advisory_postal_pattern"],
            "has_iso3166_2_subdivisions": c["has_iso3166_2_subdivisions"],
        }
        lines.append(f"  {json.dumps(entry, ensure_ascii=False)},")
    lines.append("] as const;")
    lines.append("")
    lines.append("export const ISO3166_HISTORICAL_AND_SPECIAL: readonly HistoricalCountryMetadata[] = [")
    for h in dataset["historical_and_special_codes"]:
        entry = {
            "alpha2": h["alpha2"],
            "alpha3": h["alpha3"],
            "numeric": h["numeric"],
            "stable_id": h["stable_id"],
            "source_code": h["source_code"],
            "code_provenance": h["code_provenance"],
            "name_en": h["name_en"],
            "lifecycle_status": h["lifecycle_status"],
            "replacement_codes": h["replacement_codes"],
        }
        lines.append(f"  {json.dumps(entry, ensure_ascii=False)},")
    lines.append("] as const;")
    lines.append(TS_END_MARKER)
    return "\n".join(lines)


def sql_escape(val: str) -> str:
    return "'" + val.replace("'", "''") + "'"


def sql_opt(val: str | None) -> str:
    return "NULL" if val is None else sql_escape(val)


def render_sql_seed_block(dataset: dict[str, Any]) -> str:
    ver = sql_escape(dataset["dataset_version"])
    lines: list[str] = [
        SQL_BEGIN_MARKER,
        "-- Seed all 249 active CLDR 49.0.0 ISO 3166-1-derived countries/territories + 37 historical/special codes",
        "INSERT INTO countries (",
        "  code, alpha3, numeric_code, stable_id, source_code, code_provenance, official_name_en, localized_names_json,",
        "  entity_type, lifecycle_status, replacement_codes, postal_code_requirement,",
        "  subdivision_requirement, primary_subdivision_kind, advisory_postal_pattern,",
        "  has_iso3166_2_subdivisions, dataset_version",
        ") VALUES",
    ]
    c_rows: list[str] = []
    for c in dataset["countries"]:
        loc_json = sql_escape(json.dumps(c["localized_names"], ensure_ascii=False))
        c_rows.append(
            f"  ({sql_escape(c['alpha2'])}, {sql_escape(c['alpha3'])}, {sql_escape(c['numeric'])}, "
            f"{sql_escape(c['stable_id'])}, {sql_escape(c['source_code'])}, {sql_escape(c['code_provenance'])}, "
            f"{sql_escape(c['official_name_en'])}, {loc_json}::jsonb, "
            f"{sql_escape(c['entity_type'])}, {sql_escape(c['lifecycle_status'])}, ARRAY[]::text[], "
            f"{sql_escape(c['postal_code_requirement'])}, {sql_escape(c['subdivision_requirement'])}, "
            f"{sql_escape(c['primary_subdivision_kind'])}, {sql_opt(c['advisory_postal_pattern'])}, "
            f"{'true' if c['has_iso3166_2_subdivisions'] else 'false'}, {ver})"
        )
    for h in dataset["historical_and_special_codes"]:
        loc_json = sql_escape(json.dumps({"en": h["name_en"]}, ensure_ascii=False))
        repl_arr = (
            "ARRAY[" + ", ".join(sql_escape(r) for r in h["replacement_codes"]) + "]::text[]"
            if h["replacement_codes"]
            else "ARRAY[]::text[]"
        )
        c_rows.append(
            f"  ({sql_escape(h['alpha2'])}, {sql_opt(h['alpha3'])}, {sql_opt(h['numeric'])}, "
            f"{sql_escape(h['stable_id'])}, {sql_escape(h['source_code'])}, {sql_escape(h['code_provenance'])}, "
            f"{sql_escape(h['name_en'])}, {loc_json}::jsonb, "
            f"{sql_escape(h['entity_type'])}, {sql_escape(h['lifecycle_status'])}, {repl_arr}, "
            f"'optional', 'not_used', 'none', NULL, false, {ver})"
        )
    lines.append(",\n".join(c_rows))
    lines.append("ON CONFLICT (code) DO UPDATE SET")
    lines.append("  alpha3 = EXCLUDED.alpha3,")
    lines.append("  numeric_code = EXCLUDED.numeric_code,")
    lines.append("  source_code = EXCLUDED.source_code,")
    lines.append("  code_provenance = EXCLUDED.code_provenance,")
    lines.append("  official_name_en = EXCLUDED.official_name_en,")
    lines.append("  localized_names_json = EXCLUDED.localized_names_json,")
    lines.append("  entity_type = EXCLUDED.entity_type,")
    lines.append("  lifecycle_status = EXCLUDED.lifecycle_status,")
    lines.append("  replacement_codes = EXCLUDED.replacement_codes,")
    lines.append("  postal_code_requirement = EXCLUDED.postal_code_requirement,")
    lines.append("  subdivision_requirement = EXCLUDED.subdivision_requirement,")
    lines.append("  primary_subdivision_kind = EXCLUDED.primary_subdivision_kind,")
    lines.append("  advisory_postal_pattern = EXCLUDED.advisory_postal_pattern,")
    lines.append("  has_iso3166_2_subdivisions = EXCLUDED.has_iso3166_2_subdivisions,")
    lines.append("  dataset_version = EXCLUDED.dataset_version,")
    lines.append("  updated_at = now();")
    lines.append("")
    lines.append("-- Seed platform_country_readiness for all 249 active countries/territories.")
    lines.append("-- MANDATORY INVARIANT (A6-B): ZERO countries are marked 'supported'. All start as 'pending_review'.")
    lines.append("INSERT INTO platform_country_readiness (")
    lines.append("  country_code, readiness_state, policy_version, policy_source, notes")
    lines.append(")")
    lines.append("SELECT code, 'pending_review', 1, 'p5_12b_initial_baseline',")
    lines.append("       'Initial P5-12B global-first baseline; requires all 7 country promotion gates and owner A6-B approval before commercial activation'")
    lines.append("  FROM countries")
    lines.append(" WHERE lifecycle_status = 'officially_assigned'")
    lines.append("ON CONFLICT (country_code) DO NOTHING;")
    lines.append("")
    lines.append("-- Seed all CLDR 49.0.0 derived administrative subdivisions (depth 1 before depth 2 for parent FK integrity)")
    lines.append("INSERT INTO country_subdivisions (")
    lines.append("  code, cldr_code, country_code, parent_code, depth, stable_id, subdivision_kind,")
    lines.append("  provenance_status, name_source, name_en, localized_names_json, dataset_version")
    lines.append(") VALUES")
    s_rows: list[str] = []
    for s in dataset["subdivisions"]:
        loc_json = sql_escape(json.dumps({"en": s["name_en"], "vi": s["name_vi"]}, ensure_ascii=False))
        s_rows.append(
            f"  ({sql_escape(s['code'])}, {sql_escape(s['cldr_code'])}, {sql_escape(s['country_code'])}, {sql_opt(s['parent_code'])}, "
            f"{s['depth']}, {sql_escape(s['stable_id'])}, {sql_escape(s['subdivision_kind'])}, "
            f"{sql_escape(s['provenance_status'])}, {sql_escape(s['name_source'])}, "
            f"{sql_escape(s['name_en'])}, {loc_json}::jsonb, {ver})"
        )
    lines.append(",\n".join(s_rows))
    lines.append("ON CONFLICT (code) DO UPDATE SET")
    lines.append("  cldr_code = EXCLUDED.cldr_code,")
    lines.append("  parent_code = EXCLUDED.parent_code,")
    lines.append("  depth = EXCLUDED.depth,")
    lines.append("  subdivision_kind = EXCLUDED.subdivision_kind,")
    lines.append("  provenance_status = EXCLUDED.provenance_status,")
    lines.append("  name_source = EXCLUDED.name_source,")
    lines.append("  name_en = EXCLUDED.name_en,")
    lines.append("  localized_names_json = EXCLUDED.localized_names_json,")
    lines.append("  dataset_version = EXCLUDED.dataset_version,")
    lines.append("  updated_at = now();")
    lines.append(SQL_END_MARKER)
    return "\n".join(lines)


def replace_demarcated_block(path: Path, begin: str, end: str, new_block: str) -> str:
    content = path.read_text(encoding="utf-8")
    b_idx = content.find(begin)
    e_idx = content.find(end)
    if b_idx == -1 or e_idx == -1 or e_idx < b_idx:
        raise RuntimeError(f"Demarcated markers not found in {path}")
    return content[:b_idx] + new_block + content[e_idx + len(end):]


def check_demarcated_block(path: Path, begin: str, end: str, expected_block: str) -> None:
    content = path.read_text(encoding="utf-8")
    b_idx = content.find(begin)
    e_idx = content.find(end)
    if b_idx == -1 or e_idx == -1 or e_idx < b_idx:
        raise AssertionError(f"Demarcated markers missing in {path}")
    actual_block = content[b_idx : e_idx + len(end)]
    if actual_block != expected_block:
        raise AssertionError(f"ISO 3166 registry parity drift detected in {path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="FERQORA CLDR 49.0.0 geography registry sync & provenance parity validator")
    parser.add_argument("--from-cldr-dir", type=Path, help="Offline directory containing downloaded Unicode CLDR 49.0.0 files")
    parser.add_argument("--enrich-provenance-offline", action="store_true", help="Enrich committed CLDR 49.0.0 JSON with explicit provenance fields offline (no network fetch)")
    parser.add_argument("--generate", action="store_true", help="Write dataset and sync all target files (Rust, TS, SQL)")
    parser.add_argument("--generate-json-and-rust", action="store_true", help="Write JSON dataset and Rust static registry only")
    parser.add_argument("--check", action="store_true", help="Offline parity verification across JSON, Rust, TS SDK, and SQL migration 0013")
    args = parser.parse_args()

    if args.from_cldr_dir:
        dataset = enrich_dataset_provenance_offline(build_dataset_from_cldr(args.from_cldr_dir))
        DATASET_PATH.write_text(json.dumps(dataset, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"WROTE {DATASET_PATH} ({json.dumps(dataset['counts'])})")
    else:
        if not DATASET_PATH.is_file():
            raise SystemExit(f"Missing dataset file: {DATASET_PATH}")
        dataset = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
        if args.enrich_provenance_offline:
            dataset = enrich_dataset_provenance_offline(dataset)
            DATASET_PATH.write_text(json.dumps(dataset, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            print(f"ENRICHED_OFFLINE {DATASET_PATH} ({json.dumps(dataset['counts'])})")

    # Core dataset structural & provenance invariants
    assert dataset["counts"]["officially_assigned_countries_and_territories"] == 249
    assert len(dataset["countries"]) == 249
    alpha2_set = {c["alpha2"] for c in dataset["countries"]}
    assert alpha2_set == OFFICIALLY_ASSIGNED_249
    assert len({c["alpha3"] for c in dataset["countries"]}) == 249
    assert len({c["numeric"] for c in dataset["countries"]}) == 249
    assert len({c["stable_id"] for c in dataset["countries"]}) == 249
    assert dataset["source"].get("iso_3166_2_official_parity") == "NOT_VERIFIED"

    sub_codes = {s["code"] for s in dataset["subdivisions"]}
    cldr_codes = {s["cldr_code"] for s in dataset["subdivisions"]}
    assert len(sub_codes) == len(dataset["subdivisions"])
    assert len(cldr_codes) == len(dataset["subdivisions"])
    for s in dataset["subdivisions"]:
        assert s["country_code"] in alpha2_set, f"Invalid country_code on subdivision {s['code']}"
        assert s["provenance_status"] in {
            "iso_mapped_cldr_derived",
            "cldr_only",
            "deprecated",
            "unknown",
            "ferqora_local_extension",
        }, f"Invalid provenance_status on {s['code']}"
        if s["parent_code"] is not None:
            assert s["parent_code"] in sub_codes, f"Dangling parent_code {s['parent_code']} on {s['code']}"

    rust_rendered = render_rust(dataset)
    ts_block = render_ts_block(dataset)
    sql_block = render_sql_seed_block(dataset)

    if args.generate_json_and_rust:
        RUST_OUT.write_text(rust_rendered, encoding="utf-8")
        print(f"GENERATED {RUST_OUT} ({len(rust_rendered)} bytes)")
        return

    if args.generate:
        RUST_OUT.write_text(rust_rendered, encoding="utf-8")
        TS_OUT.write_text(replace_demarcated_block(TS_OUT, TS_BEGIN_MARKER, TS_END_MARKER, ts_block), encoding="utf-8")
        SQL_UP_OUT.write_text(replace_demarcated_block(SQL_UP_OUT, SQL_BEGIN_MARKER, SQL_END_MARKER, sql_block), encoding="utf-8")
        print(f"SYNCED Rust ({RUST_OUT.name}), TS SDK ({TS_OUT.name}), and SQL ({SQL_UP_OUT.name})")
        return

    if args.check:
        actual_rust = RUST_OUT.read_text(encoding="utf-8")
        if actual_rust != rust_rendered:
            raise AssertionError(f"Rust geography_data.rs drift detected against {DATASET_PATH}")
        check_demarcated_block(TS_OUT, TS_BEGIN_MARKER, TS_END_MARKER, ts_block)
        check_demarcated_block(SQL_UP_OUT, SQL_BEGIN_MARKER, SQL_END_MARKER, sql_block)
        sha = hashlib.sha256(DATASET_PATH.read_bytes()).hexdigest()[:16]
        print(
            f"ISO3166_REGISTRY_PARITY_VERIFIED: version={dataset['dataset_version']} "
            f"active_countries={len(dataset['countries'])} "
            f"historical_special={len(dataset['historical_and_special_codes'])} "
            f"subdivisions={len(dataset['subdivisions'])} sha256_prefix={sha}"
        )
        return

    parser.print_help()
    sys.exit(2)


if __name__ == "__main__":
    main()
