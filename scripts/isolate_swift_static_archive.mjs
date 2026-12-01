#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { execFileSync } from "node:child_process";
import { linkSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const maximumArchiveBytes = 536_870_912;
const maximumSymbolBytes = 16_777_216;
const sourceRoot = fileURLToPath(new URL("../", import.meta.url));
const targets = new Map([
  ["aarch64-apple-darwin", ["arm64", "macos", "13.0"]],
  ["x86_64-apple-darwin", ["x86_64", "macos", "13.0"]],
  ["aarch64-apple-ios", ["arm64", "ios", "16.0"]],
  ["aarch64-apple-ios-sim", ["arm64", "ios-simulator", "16.0"]],
  ["x86_64-apple-ios", ["x86_64", "ios-simulator", "16.0"]],
]);

export class SwiftArchiveError extends Error {
  constructor(code) {
    super(code);
    this.name = "SwiftArchiveError";
    this.code = code;
  }
}

const fail = (code) => { throw new SwiftArchiveError(code); };
const boundedFile = (path, maximum) => {
  const value = lstatSync(path);
  if (!value.isFile() || value.isSymbolicLink() || value.size < 1 || value.size > maximum) fail("invalid-file");
};

// The C header owns the Swift-facing ABI; JNI and Rust implementation symbols
// remain private to this artifact. Newly declared functions must survive packing.
const header = fileURLToPath(new URL("../crates/ffi/include/reallyme_jose.h", import.meta.url));
const readAbiSymbols = () => {
  try {
    boundedFile(header, 32_768);
    const symbols = [...new Set([...readFileSync(header, "utf8")
      .matchAll(/\b(rm_jose_[A-Za-z0-9_]+)\s*\(/gu)].map((match) => match[1]))].sort();
    if (symbols.length === 0) fail("missing-abi");
    return Object.freeze(symbols);
  } catch { return fail("invalid-abi-header"); }
};
export const swiftAbiSymbols = readAbiSymbols();

export const definedGlobalSymbols = (text) => {
  if (typeof text !== "string" || Buffer.byteLength(text, "utf8") > maximumSymbolBytes) fail("invalid-symbol-inventory");
  const symbols = new Set();
  for (const line of text.split("\n")) {
    const value = line.trim();
    if (value === "" || value.endsWith(":")) continue;
    if (!/^[_A-Za-z$][A-Za-z0-9_.$]*$/u.test(value)) fail("invalid-symbol-inventory");
    symbols.add(value);
  }
  return symbols;
};

const run = (tool, args) => execFileSync(tool, args, {
  cwd: sourceRoot,
  encoding: "utf8", maxBuffer: maximumSymbolBytes, timeout: 120_000,
  stdio: ["ignore", "pipe", "pipe"],
});

export function isolateSwiftArchive(inputArgument, outputArgument, target) {
  if (typeof inputArgument !== "string" || typeof outputArgument !== "string" || !targets.has(target)) fail("invalid-input");
  const input = resolve(inputArgument);
  const output = resolve(outputArgument);
  if (input === output) fail("input-output-alias");
  let temporary;
  try {
    boundedFile(input, maximumArchiveBytes);
    if (lstatSync(output, { throwIfNoEntry: false }) !== undefined) fail("output-exists");
    const rustLibrary = run("rustc", ["--print", "target-libdir"]).trim();
    const llvm = resolve(rustLibrary, "..", "bin");
    const nm = join(llvm, "llvm-nm");
    const ar = join(llvm, "llvm-ar");
    const objcopy = join(llvm, "llvm-objcopy");
    boundedFile(nm, 134_217_728);
    boundedFile(ar, 134_217_728);
    boundedFile(objcopy, 134_217_728);
    const original = definedGlobalSymbols(run(nm, ["--defined-only", "--extern-only", "--format=just-symbols", input]));
    const expected = new Set(swiftAbiSymbols.map((symbol) => `_${symbol}`));
    if ([...expected].some((symbol) => !original.has(symbol))) fail("missing-abi");
    if ([...original].some((symbol) => symbol.startsWith("_rm_jose_") && !expected.has(symbol))) fail("unexpected-abi");
    mkdirSync(dirname(output), { recursive: true });
    temporary = mkdtempSync(join(dirname(output), "swift-isolation-"));
    const object = join(temporary, "implementation.o");
    const native = join(temporary, "native.a");
    const allowlist = join(temporary, "exports.txt");
    const archive = join(temporary, "isolated.a");
    writeFileSync(allowlist, `${[...expected].sort().join("\n")}\n`, { mode: 0o600 });
    const [architecture, platform, minimum] = targets.get(target);
    // Rust ships native code alongside embedded IR. Older Apple linkers retain
    // that IR during relocatable linking, beyond nmedit's symbol-table edits.
    // Retain the compiled code and unwind data, discarding only redundant IR
    // and compiler command-line metadata before resolving cross-member references.
    run(objcopy, ["--remove-section=__LLVM,__bitcode", "--remove-section=__LLVM,__cmdline", input, native]);
    run("xcrun", ["ld", "-r", "-S", "-arch", architecture, "-platform_version", platform,
      minimum, minimum, "-all_load", native, "-o", object]);
    boundedFile(object, maximumArchiveBytes);
    run("xcrun", ["nmedit", "-s", allowlist, object]);
    run(ar, ["rcsD", archive, object]);
    boundedFile(archive, maximumArchiveBytes);
    const isolated = definedGlobalSymbols(run(nm, ["--defined-only", "--extern-only", "--format=just-symbols", archive]));
    // Tentative C definitions cannot be localized by nmedit. Reject any such
    // unsupported input instead of exposing implementation data across SDKs.
    if (isolated.size !== expected.size || [...isolated].some((symbol) => !expected.has(symbol))) fail("unexpected-exports");
    // Publish without replacing an output created by another build after the
    // initial check. The temporary directory shares the destination filesystem.
    linkSync(archive, output);
  } catch (error) {
    if (error instanceof SwiftArchiveError) throw error;
    fail("archive-isolation-failed");
  } finally {
    if (temporary !== undefined) {
      try { rmSync(temporary, { recursive: true, force: true }); }
      catch { fail("archive-cleanup-failed"); }
    }
  }
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    if (process.argv.length !== 5) fail("invalid-input");
    isolateSwiftArchive(process.argv[2], process.argv[3], process.argv[4]);
    console.log("Swift static archive implementation symbols isolated.");
  } catch (error) {
    console.error(error instanceof SwiftArchiveError ? error.code : "archive-isolation-failed");
    process.exitCode = 1;
  }
}
