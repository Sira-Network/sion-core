#!/usr/bin/env bash
# verify-apk-flavour.sh — Structural CI policy gate preventing flavour bleed across Play, F-Droid FLOSS, Sideload & iOS (UC-54, UC-55B).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

run_checker() {
  local mode="$1" target="$2"
  python3 - "$mode" "$target" <<'PY'
import re, sys, xml.etree.ElementTree as ET

mode, path = sys.argv[1], sys.argv[2]
with open(path, "r", encoding="utf-8") as fh:
    raw = fh.read()

PLAY_FORBIDDEN = (
    "FOREGROUND_SERVICE",
    "FOREGROUND_SERVICE_DATA_SYNC",
    "FOREGROUND_SERVICE_MEDIA_PROCESSING",
    "FOREGROUND_SERVICE_CONNECTED_DEVICE",
    "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
    "CivicMicroRelayForegroundService",
    "blossom_s3_cdn",
)
FLOSS_FORBIDDEN = (
    "com.google.firebase",
    "com.google.android.gms",
    "com.crashlytics",
    "com.appsflyer",
    "com.facebook.appevents",
)
IOS_ALLOWED = {"processing", "bluetooth-central", "bluetooth-peripheral"}

def is_removed(elem):
    for k, v in elem.attrib.items():
        if k.endswith("}node") or k == "tools:node":
            if v == "remove":
                return True
    return False

if mode == "play":
    root = ET.fromstring(raw)
    removed = set()
    for elem in root.iter():
        name = ""
        for k, v in elem.attrib.items():
            if k.endswith("}name") or k == "android:name":
                name = v
        if is_removed(elem):
            removed.add(name)
            continue
        blob = " ".join([name] + list(elem.attrib.values()))
        for tok in PLAY_FORBIDDEN:
            if tok in blob:
                sys.stderr.write(f"FAIL: civicPlay declares forbidden active token '{tok}' on <{elem.tag}>\n")
                sys.exit(1)
    for req in (
        "android.permission.FOREGROUND_SERVICE",
        "android.permission.FOREGROUND_SERVICE_DATA_SYNC",
        "android.permission.FOREGROUND_SERVICE_CONNECTED_DEVICE",
        "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
        "android.permission.BLUETOOTH_SCAN",
        "android.permission.BLUETOOTH_ADVERTISE",
        "android.permission.BLUETOOTH_CONNECT",
        "android.permission.CHANGE_WIFI_STATE",
        "android.permission.NEARBY_WIFI_DEVICES",
        "android.permission.ACCESS_FINE_LOCATION",
        ".CivicMicroRelayForegroundService",
    ):
        if req not in removed:
            sys.stderr.write(f"FAIL: civicPlay manifest does not strip '{req}' via tools:node='remove'\n")
            sys.exit(1)
elif mode == "floss":
    low = raw.lower()
    for sdk in FLOSS_FORBIDDEN:
        if sdk in low:
            sys.stderr.write(f"FAIL: civicFloss contains proprietary SDK '{sdk}'\n")
            sys.exit(1)
elif mode == "ios":
    # Reject unclosed comments or malformed plist tags fail-closed via ET.
    root = ET.fromstring(raw)
    dict_el = root.find("dict") if root.tag == "plist" else root
    if dict_el is None:
        sys.stderr.write("FAIL: malformed iOS Info.plist\n")
        sys.exit(1)
    children = list(dict_el)
    i = 0
    while i < len(children):
        if children[i].tag == "key" and children[i].text == "UIBackgroundModes":
            if i + 1 >= len(children) or children[i + 1].tag != "array":
                sys.stderr.write("FAIL: malformed UIBackgroundModes array\n")
                sys.exit(1)
            for item in children[i + 1]:
                val = (item.text or "").strip()
                if item.tag != "string" or val not in IOS_ALLOWED:
                    sys.stderr.write(f"FAIL: disallowed iOS UIBackgroundModes entry '{val}'\n")
                    sys.exit(1)
            i += 2
            continue
        i += 1
else:
    sys.stderr.write(f"unknown mode: {mode}\n")
    sys.exit(2)
PY
}

run_self_test() {
  local tmp
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' RETURN

  # 1. Comment-spoofed remove on same line as active permission
  printf '<manifest xmlns:android="http://schemas.android.com/apk/res/android" xmlns:tools="http://schemas.android.com/tools"><uses-permission android:name="android.permission.FOREGROUND_SERVICE_DATA_SYNC" /><!-- tools:node="remove" --></manifest>' > "$tmp/bad_play_comment.xml"
  if run_checker play "$tmp/bad_play_comment.xml" 2>/dev/null; then
    echo "SELF-TEST FAIL: commented tools:node=remove bypassed civicPlay gate" >&2; exit 1
  fi

  # 2. Active permission on same line as benign removed tag
  printf '<manifest xmlns:android="http://schemas.android.com/apk/res/android" xmlns:tools="http://schemas.android.com/tools"><uses-permission android:name="android.permission.FOREGROUND_SERVICE_DATA_SYNC" /><uses-permission android:name="android.permission.VIBRATE" tools:node="remove" /></manifest>' > "$tmp/bad_play_sameline.xml"
  if run_checker play "$tmp/bad_play_sameline.xml" 2>/dev/null; then
    echo "SELF-TEST FAIL: same-line remove bypassed civicPlay gate" >&2; exit 1
  fi

  # 3. Proprietary SDK in civicFloss
  printf 'dependencies { implementation("com.google.firebase:firebase-messaging:24.0.0") }\n' > "$tmp/bad_floss.gradle.kts"
  if run_checker floss "$tmp/bad_floss.gradle.kts" 2>/dev/null; then
    echo "SELF-TEST FAIL: Firebase bypassed civicFloss gate" >&2; exit 1
  fi

  # 4. remote-notification & unclosed array in iOS Info.plist
  printf '<plist><dict><key>UIBackgroundModes</key><array><string>remote-notification</string></array></dict></plist>' > "$tmp/bad_ios_mode.plist"
  if run_checker ios "$tmp/bad_ios_mode.plist" 2>/dev/null; then
    echo "SELF-TEST FAIL: remote-notification bypassed iOS allowlist" >&2; exit 1
  fi
  # 5. unclosed array in iOS Info.plist
  printf '<plist><dict><key>UIBackgroundModes</key><array><string>processing</string></dict></plist>' > "$tmp/bad_ios_xml.plist"
  if run_checker ios "$tmp/bad_ios_xml.plist" 2>/dev/null; then
    echo "SELF-TEST FAIL: malformed Info.plist bypassed iOS gate" >&2; exit 1
  fi

  # 6. REQUEST_IGNORE_BATTERY_OPTIMIZATIONS active in civicPlay
  printf '<manifest xmlns:android="http://schemas.android.com/apk/res/android" xmlns:tools="http://schemas.android.com/tools"><uses-permission android:name="android.permission.FOREGROUND_SERVICE" tools:node="remove" /><uses-permission android:name="android.permission.FOREGROUND_SERVICE_DATA_SYNC" tools:node="remove" /><uses-permission android:name="android.permission.FOREGROUND_SERVICE_CONNECTED_DEVICE" tools:node="remove" /><uses-permission android:name="android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS" /><application><service android:name=".CivicMicroRelayForegroundService" tools:node="remove" /></application></manifest>' > "$tmp/bad_play_battery.xml"
  if run_checker play "$tmp/bad_play_battery.xml" 2>/dev/null; then
    echo "SELF-TEST FAIL: REQUEST_IGNORE_BATTERY_OPTIMIZATIONS bypassed civicPlay gate" >&2; exit 1
  fi

  echo "verify-apk-flavour self-test OK (all 6 planted bypasses caught)"
}

if [[ "${1:-}" == "--self-test" ]]; then
  run_self_test
  exit 0
fi

run_checker play "${REPO_ROOT}/apps/mobile-client/android/app/src/civicPlay/AndroidManifest.xml"
run_checker floss "${REPO_ROOT}/apps/mobile-client/android/app/build.gradle.kts"
run_checker ios "${REPO_ROOT}/apps/mobile-client/ios/CivicMobile/Info.plist"
if grep -rnE "ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS" \
  "${REPO_ROOT}/apps/mobile-client/android/app/src/main" \
  "${REPO_ROOT}/apps/mobile-client/android/app/src/civicPlay" >/dev/null 2>&1; then
  echo "FAIL: ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS leaked into main/civicPlay sources" >&2
  exit 1
fi
echo "verify-apk-flavour OK (civicPlay, civicFloss, ios-foreground compliant)"
