#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

remove_results_directory=false
if [[ -n "${FORMAL_RESULTS_DIRECTORY:-}" ]]; then
  results_directory="$FORMAL_RESULTS_DIRECTORY"
  mkdir -p "$results_directory"
else
  results_directory="$(mktemp -d)"
  remove_results_directory=true
fi

raw_results_directory="$(mktemp -d "${TMPDIR:-/tmp}/formal-raw.XXXXXXXX")"
cleanup() {
  rm -rf "$raw_results_directory"
  if [[ "$remove_results_directory" == true ]]; then
    rm -rf "$results_directory"
  fi
}
trap cleanup EXIT
mkdir "$raw_results_directory/summaries"
source_sha="$(git rev-parse --verify HEAD)"

lock_object="$(git hash-object Cargo.lock)"
cargo fetch --locked
CARGO_NET_OFFLINE=true cargo kani --package reallyme-jose --lib --no-default-features \
  --features native,wire --output-format terse -Z stubbing -Z unstable-options \
  --jobs 2 --export-json "$raw_results_directory/verification-jose.json"
CARGO_NET_OFFLINE=true cargo kani --package reallyme-jose-ffi --lib --no-default-features \
  --features native --output-format terse -Z stubbing -Z unstable-options \
  --jobs 2 --export-json "$raw_results_directory/verification-ffi.json"
test "$(git hash-object Cargo.lock)" = "$lock_object"

# Keep raw compiler reports local. Only complete, validated property counts
# enter the upload directory, within the unchanged artifact privacy budget.
readonly maximum_summary_bytes=1048576
for report in "$raw_results_directory"/verification-*.json; do
  printf 'Raw proof export bytes: %s\n' "$(wc -c < "$report")"
  summary="$raw_results_directory/summaries/$(basename "$report")"
  jq --exit-status --arg source_sha "$source_sha" \
    --from-file scripts/summarize_formal_results.jq "$report" > "$summary"
  test "$(wc -c < "$summary")" -le "$maximum_summary_bytes"
done
for summary in "$raw_results_directory"/summaries/verification-*.json; do
  mv "$summary" "$results_directory/$(basename "$summary")"
done
