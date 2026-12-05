#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

retry_directory="$(mktemp -d)"
trap 'rm -r -- "$retry_directory"' EXIT
readonly retry_log="$retry_directory/resolve.log"

for attempt in 1 2 3; do
  set +e
  swift package resolve --force-resolved-versions "$@" 2>&1 | tee "$retry_log"
  result_codes=("${PIPESTATUS[@]}")
  set -e
  if [[ "${result_codes[1]}" -ne 0 ]]; then
    exit "${result_codes[1]}"
  fi
  resolve_exit="${result_codes[0]}"
  if [[ "$resolve_exit" -eq 0 ]]; then
    exit 0
  fi

  # Resolve the committed versions before running tests so a Git transport
  # failure can be retried without repeating or masking a build or test failure.
  if [[ "$attempt" -eq 3 ]] \
    || ! grep -Eq '^error: .*Failed to clone repository https://github\.com/[[:alnum:]_.-]+/[[:alnum:]_.-]+:' "$retry_log" \
    || ! grep -Eq 'fatal: (expected flush after ref listing|the remote end hung up unexpectedly)|RPC failed; curl (6|7|18|28|35|52|55|56|92) ' "$retry_log"; then
    exit "$resolve_exit"
  fi

  delay_seconds=$((attempt * 15))
  printf 'Swift dependency clone interrupted; retrying in %s seconds.\n' "$delay_seconds" >&2
  sleep "$delay_seconds"
done
