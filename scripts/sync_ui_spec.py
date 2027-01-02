#!/usr/bin/env python3
"""sync_ui_spec.py — Single source of truth codegen & drift guard for shared/ui-spec/.

Generates:
  - apps/web-pwa-nsite/public/horizon_spec.js
  - apps/mobile-client/android/app/src/main/assets/ui-spec/{tokens,modules,screens,i18n,locations}.json
  - apps/mobile-client/android/app/src/main/java/org/nostrcivic/mobile/generated/HorizonTokens.kt

Flags:
  --extract    Extract canonical shared/ui-spec/{i18n,locations}.json from PWA JS sources.
  --check      Verify zero drift between shared/ui-spec/ and all generated artifacts + i18n/locations sources.
  --self-test  Copy repo spec into a temp dir, plant token drift & missing i18n key, assert --check fails.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

GEOHASH7_RE = re.compile(r"^[0-9bcdefghjkmnpqrstuvwxyz]{7}$")
HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")


def extract_from_js(repo_root: Path, spec_dir: Path) -> None:
    i18n_js = repo_root / "apps/web-pwa-nsite/public/i18n.js"
    locations_js = repo_root / "apps/web-pwa-nsite/public/locations.js"
    script = """
import(process.argv[1]).then(async (i18n) => {
  const loc = await import(process.argv[2]);
  const out = {
    i18n: { version: 1, languages: i18n.LANGUAGES, translations: i18n.TRANSLATIONS },
    locations: { version: 1, states: loc.INDIA_LOCATIONS }
  };
  process.stdout.write(JSON.stringify(out, null, 2));
});
"""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", script, i18n_js.as_uri(), locations_js.as_uri()],
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(proc.stdout)
    spec_dir.mkdir(parents=True, exist_ok=True)
    (spec_dir / "i18n.json").write_text(
        json.dumps(data["i18n"], ensure_ascii=False, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    (spec_dir / "locations.json").write_text(
        json.dumps(data["locations"], ensure_ascii=False, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )


def validate_spec(spec_dir: Path) -> dict[str, dict]:
    loaded: dict[str, dict] = {}
    for name in ("tokens", "modules", "screens", "i18n", "locations"):
        path = spec_dir / f"{name}.json"
        if not path.is_file():
            raise ValueError(f"Missing spec file: {path}")
        loaded[name] = json.loads(path.read_text(encoding="utf-8"))

    # Validate tokens (exact light/dark key parity + #RRGGBB hex)
    tokens = loaded["tokens"]
    for theme_name in ("light", "dark"):
        theme = tokens.get("themes", {}).get(theme_name)
        if not isinstance(theme, dict) or not theme:
            raise ValueError(f"tokens.json missing theme '{theme_name}'")
        for k, v in theme.items():
            if not isinstance(v, str) or not HEX_COLOR_RE.match(v):
                raise ValueError(f"tokens.json {theme_name}.{k} must be #RRGGBB hex, got {v!r}")
    if set(tokens["themes"]["light"].keys()) != set(tokens["themes"]["dark"].keys()):
        raise ValueError("tokens.json light and dark themes must define identical keys")

    # Validate i18n (all 23 languages, zero missing keys relative to en-IN)
    i18n = loaded["i18n"]
    languages = i18n.get("languages", [])
    translations = i18n.get("translations", {})
    if len(languages) != 23:
        raise ValueError(f"Expected 23 languages in i18n.json, found {len(languages)}")
    en_keys = set(translations.get("en-IN", {}).keys())
    if len(en_keys) < 100:
        raise ValueError(f"Unexpectedly small en-IN catalog ({len(en_keys)} keys)")
    for lang in languages:
        code = lang["code"]
        lang_map = translations.get(code)
        if not isinstance(lang_map, dict):
            raise ValueError(f"Missing translation table for language '{code}'")
        missing = sorted(en_keys - set(lang_map.keys()))
        if missing:
            raise ValueError(f"Language '{code}' missing {len(missing)} key(s): {missing[:5]}")
        if lang.get("dir") not in ("ltr", "rtl"):
            raise ValueError(f"Language '{code}' has invalid dir {lang.get('dir')!r}")

    # Validate locations (36 states/UTs, strict Base32 geohash7)
    states = loaded["locations"].get("states", [])
    if len(states) != 36:
        raise ValueError(f"Expected 36 Indian States/UTs in locations.json, found {len(states)}")
    for st in states:
        for city in st.get("cities", []):
            gh = city.get("defaultGeohash7", "")
            if not GEOHASH7_RE.match(gh):
                raise ValueError(f"Invalid defaultGeohash7 '{gh}' for {st.get('code')}/{city.get('code')}")
            for ward in city.get("wards", []):
                wgh = ward.get("geohash7", "")
                if not GEOHASH7_RE.match(wgh):
                    raise ValueError(f"Invalid ward geohash7 '{wgh}' for {ward.get('id')}")

    # Validate modules
    mods = loaded["modules"].get("modules", [])
    if not mods:
        raise ValueError("modules.json has no modules")
    seen_ids: set[str] = set()
    for mod in mods:
        mid = mod["id"]
        if mid in seen_ids:
            raise ValueError(f"Duplicate module id '{mid}'")
        seen_ids.add(mid)
        if mod.get("accentToken") not in tokens["themes"]["dark"]:
            raise ValueError(f"Module '{mid}' references unknown accentToken '{mod.get('accentToken')}'")

    # Validate screens.json required screens & non-empty sections
    screens = loaded["screens"].get("screens", {})
    for req_screen in ("choose_features", "civic_report_form", "phone_node_controls", "account_safety"):
        sc = screens.get(req_screen)
        if not isinstance(sc, dict) or not isinstance(sc.get("sections"), list) or not sc["sections"]:
            raise ValueError(f"screens.json missing or empty required screen '{req_screen}'")

    return loaded


def render_horizon_spec_js(loaded: dict[str, dict]) -> str:
    return (
        "// GENERATED BY scripts/sync_ui_spec.py from shared/ui-spec/ — DO NOT EDIT MANUALLY.\n"
        f"export const HORIZON_TOKENS = {json.dumps(loaded['tokens'], ensure_ascii=False, indent=2)};\n\n"
        f"export const HORIZON_MODULES = {json.dumps(loaded['modules']['modules'], ensure_ascii=False, indent=2)};\n\n"
        f"export const HORIZON_SCREENS = {json.dumps(loaded['screens']['screens'], ensure_ascii=False, indent=2)};\n"
    )


def kt_argb(hex_rgb: str) -> str:
    return f"0xFF{hex_rgb[1:].upper()}L"


def render_horizon_tokens_kt(tokens: dict) -> str:
    light = tokens["themes"]["light"]
    dark = tokens["themes"]["dark"]
    typo_n = tokens["typography"]["normal"]
    typo_e = tokens["typography"]["easyView"]
    radii = tokens["radii"]
    sp = tokens["spacing"]
    lines = [
        "// GENERATED BY scripts/sync_ui_spec.py from shared/ui-spec/tokens.json — DO NOT EDIT MANUALLY.",
        "package org.nostrcivic.mobile.generated",
        "",
        "object HorizonPaletteLight {",
    ]
    for k, v in light.items():
        lines.append(f"    const val {k}: Long = {kt_argb(v)}")
    lines += ["}", "", "object HorizonPaletteDark {"]
    for k, v in dark.items():
        lines.append(f"    const val {k}: Long = {kt_argb(v)}")
    lines += [
        "}",
        "",
        "object HorizonTypographyTokens {",
        f"    const val normalBodySp: Int = {typo_n['bodySp']}",
        f"    const val normalTitleSp: Int = {typo_n['titleSp']}",
        f"    const val normalCaptionSp: Int = {typo_n['captionSp']}",
        f"    const val normalMinTapDp: Int = {typo_n['minTapDp']}",
        f"    const val easyBodySp: Int = {typo_e['bodySp']}",
        f"    const val easyTitleSp: Int = {typo_e['titleSp']}",
        f"    const val easyCaptionSp: Int = {typo_e['captionSp']}",
        f"    const val easyMinTapDp: Int = {typo_e['minTapDp']}",
        "}",
        "",
        "object HorizonShapeTokens {",
        f"    const val cardDp: Int = {radii['cardDp']}",
        f"    const val buttonDp: Int = {radii['buttonDp']}",
        f"    const val inputDp: Int = {radii['inputDp']}",
        f"    const val chipDp: Int = {radii['chipDp']}",
        f"    const val xsDp: Int = {sp['xsDp']}",
        f"    const val smDp: Int = {sp['smDp']}",
        f"    const val mdDp: Int = {sp['mdDp']}",
        f"    const val lgDp: Int = {sp['lgDp']}",
        f"    const val xlDp: Int = {sp['xlDp']}",
        "}",
        "",
    ]
    return "\n".join(lines)


def expected_outputs(repo_root: Path, loaded: dict[str, dict]) -> dict[Path, str]:
    out: dict[Path, str] = {}
    out[repo_root / "apps/web-pwa-nsite/public/horizon_spec.js"] = render_horizon_spec_js(loaded)
    assets_dir = repo_root / "apps/mobile-client/android/app/src/main/assets/ui-spec"
    for name in ("tokens", "modules", "screens", "i18n", "locations"):
        out[assets_dir / f"{name}.json"] = json.dumps(loaded[name], ensure_ascii=False, indent=2) + "\n"
    out[
        repo_root
        / "apps/mobile-client/android/app/src/main/java/org/nostrcivic/mobile/generated/HorizonTokens.kt"
    ] = render_horizon_tokens_kt(loaded["tokens"])
    return out


def write_outputs(outputs: dict[Path, str]) -> None:
    for path, content in outputs.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def check_outputs(repo_root: Path, spec_dir: Path, check_js_sources: bool = True) -> None:
    loaded = validate_spec(spec_dir)
    outputs = expected_outputs(repo_root, loaded)
    for path, expected in outputs.items():
        if not path.is_file():
            raise ValueError(f"Generated artifact missing: {path}")
        actual = path.read_text(encoding="utf-8")
        if actual != expected:
            raise ValueError(f"Drift detected in {path} — run: python3 scripts/sync_ui_spec.py")

    if check_js_sources:
        with tempfile.TemporaryDirectory() as td:
            tmp_spec = Path(td)
            extract_from_js(repo_root, tmp_spec)
            for name in ("i18n", "locations"):
                if (tmp_spec / f"{name}.json").read_text(encoding="utf-8") != (
                    spec_dir / f"{name}.json"
                ).read_text(encoding="utf-8"):
                    raise ValueError(
                        f"shared/ui-spec/{name}.json drifted from apps/web-pwa-nsite/public/{name}.js"
                    )


def run_self_test(repo_root: Path, spec_dir: Path) -> None:
    def assert_fails(label: str, fn) -> None:
        try:
            fn()
            raise SystemExit(f"SELF-TEST FAIL: {label} bypassed validation")
        except ValueError:
            pass

    with tempfile.TemporaryDirectory() as td:
        tmp_repo = Path(td)
        tmp_spec = tmp_repo / "shared/ui-spec"
        shutil.copytree(spec_dir, tmp_spec)
        loaded = validate_spec(tmp_spec)
        write_outputs(expected_outputs(tmp_repo, loaded))

        # 1. Planted token drift in generated HorizonTokens.kt
        kt = tmp_repo / "apps/mobile-client/android/app/src/main/java/org/nostrcivic/mobile/generated/HorizonTokens.kt"
        orig_kt = kt.read_text(encoding="utf-8")
        light_accent = kt_argb(loaded["tokens"]["themes"]["light"]["accent"])
        replacement = "0xFF000000L" if light_accent != "0xFF000000L" else "0xFFFFFFFFL"
        mutated_kt = orig_kt.replace(light_accent, replacement, 1)
        if mutated_kt == orig_kt:
            raise SystemExit("SELF-TEST FAIL: HorizonTokens.kt mutation was a no-op")
        kt.write_text(mutated_kt, encoding="utf-8")
        assert_fails("mutated HorizonTokens.kt", lambda: check_outputs(tmp_repo, tmp_spec, check_js_sources=False))
        kt.write_text(orig_kt, encoding="utf-8")

        # 2. Planted drift in horizon_spec.js
        hjs = tmp_repo / "apps/web-pwa-nsite/public/horizon_spec.js"
        orig_hjs = hjs.read_text(encoding="utf-8")
        first_mod_id = loaded["modules"]["modules"][0]["id"]
        mutated_hjs = orig_hjs.replace(first_mod_id, f"{first_mod_id}_mutated", 1)
        if mutated_hjs == orig_hjs:
            raise SystemExit("SELF-TEST FAIL: horizon_spec.js mutation was a no-op")
        hjs.write_text(mutated_hjs, encoding="utf-8")
        assert_fails("mutated horizon_spec.js", lambda: check_outputs(tmp_repo, tmp_spec, check_js_sources=False))
        hjs.write_text(orig_hjs, encoding="utf-8")

        # 3. Planted drift in Android assets/ui-spec/modules.json
        am = tmp_repo / "apps/mobile-client/android/app/src/main/assets/ui-spec/modules.json"
        orig_am = am.read_text(encoding="utf-8")
        second_mod_id = (
            loaded["modules"]["modules"][1]["id"]
            if len(loaded["modules"]["modules"]) > 1
            else first_mod_id
        )
        mutated_am = orig_am.replace(second_mod_id, f"{second_mod_id}_mutated", 1)
        if mutated_am == orig_am:
            raise SystemExit("SELF-TEST FAIL: assets/ui-spec/modules.json mutation was a no-op")
        am.write_text(mutated_am, encoding="utf-8")
        assert_fails("mutated assets/ui-spec/modules.json", lambda: check_outputs(tmp_repo, tmp_spec, check_js_sources=False))
        am.write_text(orig_am, encoding="utf-8")

        # 4. Planted missing translation key in hi-IN
        hi_path = tmp_spec / "i18n.json"
        orig_i18n = hi_path.read_text(encoding="utf-8")
        i18n_data = json.loads(orig_i18n)
        first_key = next(iter(i18n_data["translations"]["hi-IN"].keys()))
        del i18n_data["translations"]["hi-IN"][first_key]
        hi_path.write_text(json.dumps(i18n_data, ensure_ascii=False), encoding="utf-8")
        assert_fails("missing hi-IN key", lambda: validate_spec(tmp_spec))
        hi_path.write_text(orig_i18n, encoding="utf-8")

        # 5. Planted invalid geohash7
        loc_path = tmp_spec / "locations.json"
        orig_loc = loc_path.read_text(encoding="utf-8")
        loc_data = json.loads(orig_loc)
        loc_data["states"][0]["cities"][0]["defaultGeohash7"] = "INVALID"
        loc_path.write_text(json.dumps(loc_data), encoding="utf-8")
        assert_fails("invalid geohash7", lambda: validate_spec(tmp_spec))
        loc_path.write_text(orig_loc, encoding="utf-8")

        # 6. Planted duplicate module id
        mod_path = tmp_spec / "modules.json"
        orig_mod = mod_path.read_text(encoding="utf-8")
        mod_data = json.loads(orig_mod)
        mod_data["modules"].append(mod_data["modules"][0])
        mod_path.write_text(json.dumps(mod_data), encoding="utf-8")
        assert_fails("duplicate module id", lambda: validate_spec(tmp_spec))
        mod_path.write_text(orig_mod, encoding="utf-8")

        # 7. Planted empty screens.json section
        sc_path = tmp_spec / "screens.json"
        orig_sc = sc_path.read_text(encoding="utf-8")
        sc_data = json.loads(orig_sc)
        sc_data["screens"]["account_safety"]["sections"] = []
        sc_path.write_text(json.dumps(sc_data), encoding="utf-8")
        assert_fails("empty screens.json section", lambda: validate_spec(tmp_spec))
        sc_path.write_text(orig_sc, encoding="utf-8")

    print("sync_ui_spec self-test OK (all 7 planted drift/schema bypasses caught)")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--extract", action="store_true", help="Extract i18n.json and locations.json from PWA JS")
    parser.add_argument("--check", action="store_true", help="Fail closed on any drift")
    parser.add_argument("--self-test", action="store_true", help="Verify planted drift/missing-key failures")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    spec_dir = repo_root / "shared/ui-spec"

    if args.self_test:
        run_self_test(repo_root, spec_dir)
        return
    if args.extract:
        extract_from_js(repo_root, spec_dir)
        print("Extracted shared/ui-spec/i18n.json and shared/ui-spec/locations.json")
    if args.check:
        check_outputs(repo_root, spec_dir, check_js_sources=True)
        print("sync_ui_spec --check OK (zero drift across 23 languages, 36 states, tokens, modules, screens)")
        return

    loaded = validate_spec(spec_dir)
    outputs = expected_outputs(repo_root, loaded)
    write_outputs(outputs)
    print(f"sync_ui_spec generated {len(outputs)} artifacts cleanly")


if __name__ == "__main__":
    main()
