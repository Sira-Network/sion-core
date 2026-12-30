#!/usr/bin/env bash
# test-runners.sh — Standalone public repository hygiene & guard checks for SiON Core.
set -uo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd -- "${SCRIPT_DIR}/.." && pwd)
tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT

failures=0
pass_count=0
pass() { pass_count=$((pass_count + 1)); printf 'PASS: %s\n' "$1"; }
fail() { failures=$((failures + 1)); printf 'FAIL: %s\n' "$1" >&2; }

# 1. Syntax check all shell scripts
syntax_ok=1
while IFS= read -r -d '' shf; do
  if ! bash -n "$shf"; then
    syntax_ok=0
    fail "bash -n failed on $shf"
  fi
done < <(find "$SCRIPT_DIR" -type f -name '*.sh' -print0)
((syntax_ok == 1)) && pass "bash -n syntax check across scripts/"

# 2. Git bundle checkout unpacks Cargo.toml and Makefile cleanly
repo_fmt=$(git -C "$repo_root" rev-parse --show-object-format)
test_sha=$(git -C "$repo_root" rev-parse HEAD)
test_bref="refs/sion-test/bundle-$$"
bundle_file="${tmp_dir}/test.bundle"
unpack_dir="${tmp_dir}/unpack"
git -C "$repo_root" update-ref "$test_bref" "$test_sha"
git -C "$repo_root" bundle create "$bundle_file" "$test_bref" >/dev/null 2>&1
git -C "$repo_root" update-ref -d "$test_bref" >/dev/null 2>&1 || true
git -c init.defaultBranch=ci init --object-format="$repo_fmt" -q "$unpack_dir"
git -C "$unpack_dir" fetch -q "$bundle_file" "${test_bref}:${test_bref}"
git -C "$unpack_dir" checkout -q "$test_sha"
if [[ -f "${unpack_dir}/Cargo.toml" && -f "${unpack_dir}/Makefile" ]]; then
  pass "git bundle private ref unpacks Cargo.toml cleanly via fetch+checkout"
else
  fail "git bundle private ref unpack missing Cargo.toml/Makefile"
fi

# 3. Guard against .gitignore accidentally hiding source files
ignored_srcs=$(git -C "$repo_root" ls-files -o -i --exclude-standard -- crates services firmware deploy circuits apps 2>/dev/null | grep -vE '(^|/)node_modules/' | grep -E '\.(rs|nr|ts|tsx|js|mjs|kt|swift)$' || true)
if [[ -z "$ignored_srcs" ]]; then
  pass "no source files under crates/services/firmware/deploy/circuits/apps are gitignored"
else
  fail "gitignored source files detected: $ignored_srcs"
fi

# 4. Brand & flavour hygiene guard (with planted self-attack)
hygiene_re='b[l]uoryn|civicFull[S]ideload'
check_hygiene_dir() {
  local dir="$1"
  local hits="" rc=0
  hits=$(git -C "$dir" grep --untracked -ainE "$hygiene_re") || rc=$?
  if ((rc > 1)); then
    echo "GIT_GREP_ERROR:$rc"
    return 2
  fi
  local name_hits=""
  name_hits=$(git -C "$dir" ls-files --cached --others --exclude-standard | grep -inE "$hygiene_re" || true)
  if [[ -n "$hits" || -n "$name_hits" ]]; then
    printf '%s\n%s\n' "$hits" "$name_hits"
    return 1
  fi
  return 0
}
hygiene_out=$(check_hygiene_dir "$repo_root" 2>&1)
hygiene_rc=$?
planted_repo="${tmp_dir}/planted_hygiene_repo"
mkdir -p "$planted_repo"
git -C "$planted_repo" init -q
printf 'legacy %s%s and %s%s\n' 'Blu' 'Oryn' 'civicFull' 'Sideload' > "${planted_repo}/untracked_leak.txt"
check_hygiene_dir "$planted_repo" >/dev/null 2>&1
planted_rc=$?
if ((hygiene_rc == 0 && planted_rc == 1)); then
  pass "zero legacy org or retired flavour references in content/filenames/untracked (planted self-attack caught)"
else
  fail "brand/flavour hygiene guard failed (rc=$hygiene_rc planted_rc=$planted_rc out=${hygiene_out:-none})"
fi

printf 'SUMMARY: %d passed, %d failed\n' "$pass_count" "$failures"
((failures == 0))
