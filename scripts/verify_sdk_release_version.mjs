#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { lstatSync, readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const VERSION_PATTERN = /^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$/u;
const [, , requestedVersion, ...extraArgs] = process.argv;
const fail = (reason) => {
  console.error(`SDK release version verification failed: ${reason}`);
  process.exit(1);
};
const checkedPath = (path) => {
  let status;
  try {
    status = lstatSync(path);
  } catch {
    fail(`${path} is inaccessible`);
  }
  if (status.isSymbolicLink() || !status.isFile() || status.size < 1 || status.size > 1_048_576) {
    fail(`${path} is not a bounded regular file`);
  }
  return path;
};
const readRegular = (path) => readFileSync(checkedPath(path), "utf8");

const assignments = [
  ["crates/jose/Cargo.toml", /^version = "([^"]+)"$/gmu],
  ["crates/proto/Cargo.toml", /^version = "([^"]+)"$/gmu],
  ["crates/ffi/Cargo.toml", /^version = "([^"]+)"$/gmu],
  ["crates/wasm/Cargo.toml", /^version = "([^"]+)"$/gmu],
  ["crates/wasm/Cargo.toml", /^reallyme-jose = \{ version = "\^([^"]+)"/gmu],
  ["Cargo.toml", /^reallyme-jose-proto = \{ version = "\^([^"]+)"/gmu],
  ["crates/ffi/Cargo.toml", /^reallyme-jose = \{ version = "\^([^"]+)"/gmu],
  ["packages/kotlin/build.gradle.kts", /^version = "([^"]+)"$/gmu],
  ["packages/kotlin-android/build.gradle.kts", /^version = "([^"]+)"$/gmu],
  ["Package.swift", /^let ffiReleaseVersion = "([^"]+)"$/gmu],
  ["packages/ts/package.json", /^  "version": "([^"]+)",$/gmu],
];
if (extraArgs.length !== 0 || requestedVersion === undefined ||
    (requestedVersion !== "--print" && !VERSION_PATTERN.test(requestedVersion))) {
  fail("expected one semantic version without a leading v, or --print");
}
const versions = assignments.map(([path, pattern]) => [path, [...readRegular(path).matchAll(pattern)]]);
const expectedVersion = requestedVersion === "--print" ? versions[0][1][0]?.[1] : requestedVersion;
if (expectedVersion === undefined || !VERSION_PATTERN.test(expectedVersion)) {
  fail("the Rust package must declare a stable release version");
}
for (const [path, matches] of versions) {
  if (matches.length !== 1 || matches[0][1] !== expectedVersion) {
    fail(`${path} is not bound to ${expectedVersion}`);
  }
}
const npmLockPath = "packages/ts/package-lock.json";
const npmLockUrl = pathToFileURL(checkedPath(npmLockPath));
let npmLock;
try {
  npmLock = (await import(npmLockUrl.href, { with: { type: "json" } })).default;
} catch {
  fail(`${npmLockPath} is malformed`);
}
if (npmLock?.version !== expectedVersion || npmLock?.packages?.[""]?.version !== expectedVersion) {
  fail(`${npmLockPath} is not bound to ${expectedVersion}`);
}

console.log(requestedVersion === "--print"
  ? expectedVersion
  : `Rust, Swift, JVM, Android, and TypeScript package versions are bound to ${expectedVersion}`);
