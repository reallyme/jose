#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
runtime_marker="${repository_root}/.reallyme-jose-runtime-ffi"
native_library="${repository_root}/target/debug/libreallyme_jose_ffi.dylib"
export CARGO_TARGET_DIR="${repository_root}/target"
created_marker=0

# The published Swift facade targets Apple platforms, and its runtime loader is
# deliberately Darwin-only. Linux readiness jobs still enforce Swift source
# formatting; dedicated macOS CI performs strict compilation and runtime tests.
if [[ "$(uname -s)" != "Darwin" ]]; then
  exit 0
fi

cleanup() {
  if [[ "${created_marker}" -eq 1 ]]; then
    rm -f -- "${runtime_marker}"
  fi
}
trap cleanup EXIT HUP INT TERM

rm -f -- "${native_library}"
cargo build --locked --manifest-path "${repository_root}/Cargo.toml" -p reallyme-jose-ffi
if [[ ! -e "${runtime_marker}" ]]; then
  touch "${runtime_marker}"
  created_marker=1
fi

export REALLYME_JOSE_FFI_LIBRARY_PATH="${native_library}"
export REALLYME_JOSE_SWIFTPM_RUNTIME_FFI=1
bash "${repository_root}/scripts/resolve_swift_dependencies.sh" --package-path "${repository_root}"
swift test --force-resolved-versions \
  --package-path "${repository_root}" \
  -Xswiftc -strict-concurrency=complete \
  -Xswiftc -warnings-as-errors
