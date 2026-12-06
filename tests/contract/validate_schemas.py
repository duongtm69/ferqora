#!/usr/bin/env python3
"""
Validates FERQORA Phase 0D/0E Extension Manifests, Theme Schemas, Localization Parity,
and Design Token WCAG 2.2 AA Contrast Ratios.
"""
import json
import re
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[2]


def srgb_to_linear(c: float) -> float:
    c = c / 255.0
    return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4


def relative_luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    return 0.2126 * srgb_to_linear(r) + 0.7152 * srgb_to_linear(g) + 0.0722 * srgb_to_linear(b)


def contrast_ratio(hex1: str, hex2: str) -> float:
    l1, l2 = relative_luminance(hex1), relative_luminance(hex2)
    lighter, darker = max(l1, l2), min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


def validate_extension_manifest():
    schema = json.loads((ROOT / "packages/theme-sdk/extension-manifest.schema.json").read_text())
    manifest = yaml.safe_load((ROOT / "extensions/examples/shipping-labels/manifest.yaml").read_text())

    for req in schema["required"]:
        assert req in manifest, f"Missing required manifest field: {req}"

    allowed_perms = set(schema["properties"]["permissions"]["items"]["enum"])
    for p in manifest["permissions"]:
        assert p in allowed_perms, f"Disallowed extension permission scope: {p}"

    allowed_subs = set(schema["properties"]["subscriptions"]["items"]["enum"])
    for s in manifest["subscriptions"]:
        assert s in allowed_subs, f"Disallowed webhook subscription event: {s}"

    assert manifest["webhook_target_url"].startswith("https://"), "Webhook URL must be HTTPS"
    assert re.match(schema["properties"]["id"]["pattern"], manifest["id"])


def validate_theme_and_locales():
    theme = json.loads((ROOT / "themes/default/theme.json").read_text())
    assert theme["id"] == "ferqora.default-editorial"
    hero_schema = json.loads((ROOT / "themes/default/schemas/hero.schema.json").read_text())
    feat_schema = json.loads((ROOT / "themes/default/schemas/featured-products.schema.json").read_text())
    assert hero_schema["type"] == "object" and feat_schema["type"] == "object"

    en = json.loads((ROOT / "themes/default/locales/en-US.json").read_text())
    vi = json.loads((ROOT / "themes/default/locales/vi-VN.json").read_text())
    assert set(en.keys()) == set(vi.keys()), "Locale key mismatch between en-US and vi-VN"


def validate_wcag_tokens():
    tokens = json.loads((ROOT / "packages/ui/tokens.json").read_text())["semantic"]
    pairs = [
        ("bg_canvas", "text_primary", 4.5),
        ("bg_surface", "text_primary", 4.5),
        ("bg_surface", "text_secondary", 4.5),
        ("brand_primary", "text_on_brand", 4.5),
        ("brand_primary_hover", "text_on_brand", 4.5),
        ("status_success_bg", "status_success_text", 4.5),
        ("status_warning_bg", "status_warning_text", 4.5),
        ("status_danger_bg", "status_danger_text", 4.5),
        ("status_danger_solid", "text_on_danger", 4.5),
    ]
    results = []
    for bg_key, fg_key, min_ratio in pairs:
        ratio = contrast_ratio(tokens[bg_key], tokens[fg_key])
        assert ratio >= min_ratio, f"WCAG AA failure for {bg_key}/{fg_key}: {ratio:.2f} < {min_ratio}"
        results.append(f"{bg_key}/{fg_key}={ratio:.2f}:1")
    return results


if __name__ == "__main__":
    validate_extension_manifest()
    validate_theme_and_locales()
    ratios = validate_wcag_tokens()
    print(f"SCHEMAS_AND_WCAG_VALIDATED: {', '.join(ratios)}")
