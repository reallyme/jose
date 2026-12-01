// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { definedGlobalSymbols, isolateSwiftArchive, swiftAbiSymbols } from "./isolate_swift_static_archive.mjs";

test("the complete C header owns exports, including resource-limit accessors", () => {
  for (const symbol of ["rm_jose_abi_version", "rm_jose_max_request_bytes",
    "rm_jose_max_json_request_bytes", "rm_jose_max_response_bytes"]) assert.ok(swiftAbiSymbols.includes(symbol));
  assert.ok(Object.isFrozen(swiftAbiSymbols));
  assert.equal(new Set(swiftAbiSymbols).size, swiftAbiSymbols.length);
});

test("symbol inventories reject malformed data and preserve real object boundaries", () => {
  assert.deepEqual([...definedGlobalSymbols("\nobject.o:\n_symbol\n_another\n")], ["_symbol", "_another"]);
  for (const value of [undefined, "_symbol unexpected", "private/path", "_name\0suffix"]) {
    assert.throws(() => definedGlobalSymbols(value), { code: "invalid-symbol-inventory" });
  }
});

test("invalid target and input/output aliases fail before running build tools", () => {
  assert.throws(() => isolateSwiftArchive("input", "output", "unsupported"), { code: "invalid-input" });
  assert.throws(() => isolateSwiftArchive("same", "same", "aarch64-apple-darwin"), { code: "input-output-alias" });
});

const run = (tool, args, options = {}) => execFileSync(tool, args, { stdio: "pipe", ...options });
const target = process.arch === "arm64" ? "aarch64-apple-darwin" : "x86_64-apple-darwin";

const fixture = (root) => {
  writeFileSync(join(root, "implementation.c"), "int rust_eh_personality(void) { return 7; }\n");
  writeFileSync(join(root, "api.c"), "extern int rust_eh_personality(void); extern int platform_value(void);\n"
    + swiftAbiSymbols.map((symbol) => `int ${symbol}(void) { return rust_eh_personality() + platform_value(); }`).join("\n"));
  for (const source of ["implementation", "api"]) {
    run("xcrun", ["clang", "-mmacosx-version-min=13.0", "-c", join(root, `${source}.c`), "-o", join(root, `${source}.o`)]);
  }
  const input = join(root, "input.a");
  run("xcrun", ["libtool", "-static", "-D", "-o", input, join(root, "implementation.o"), join(root, "api.o")]);
  return input;
};

test("isolated archives link with conflicting Rust runtime names without interposition", { skip: process.platform !== "darwin" }, (t) => {
  const root = mkdtempSync(join(tmpdir(), "swift-archive-test-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const input = fixture(root);
  const original = readFileSync(input);
  writeFileSync(join(root, "other.c"), "int rust_eh_personality(void) { return 11; }\n"
    + "int other(void) { return rust_eh_personality(); }\n");
  writeFileSync(join(root, "main.c"), "extern int rm_jose_abi_version(void); extern int other(void);\n"
    + "int platform_value(void) { return 3; }\n"
    + "int main(void) { return rm_jose_abi_version() == 10 && other() == 11 ? 0 : 1; }\n");
  run("xcrun", ["clang", "-mmacosx-version-min=13.0", "-c", join(root, "other.c"), "-o", join(root, "other.o")]);
  run("xcrun", ["libtool", "-static", "-D", "-o", join(root, "other.a"), join(root, "other.o")]);
  const link = (library, executable) => ["clang", "-mmacosx-version-min=13.0", join(root, "main.c"),
    library, join(root, "other.a"), "-o", executable];
  const unisolated = join(root, "unisolated");
  const baseline = spawnSync("xcrun", link(input, unisolated));
  if (baseline.status === 0) assert.notEqual(spawnSync(unisolated).status, 0);
  const output = join(root, "output.a");
  isolateSwiftArchive(input, output, target);
  const executable = join(root, "consumer");
  run("xcrun", link(output, executable));
  run(executable, []);
  assert.deepEqual(readFileSync(input), original);
  const repeated = join(root, "repeated.a");
  isolateSwiftArchive(input, repeated, target);
  assert.deepEqual(readFileSync(repeated), readFileSync(output));
  assert.equal(readdirSync(root).some((name) => name.startsWith("swift-isolation-")), false);
});

test("bad archives, missing ABI, aliases and existing output fail without replacing files", { skip: process.platform !== "darwin" }, (t) => {
  const root = mkdtempSync(join(tmpdir(), "swift-archive-invalid-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const input = fixture(root);
  const existing = join(root, "existing.a");
  writeFileSync(existing, "preserved output");
  assert.throws(() => isolateSwiftArchive(input, existing, target), { code: "output-exists" });
  assert.equal(readFileSync(existing, "utf8"), "preserved output");
  const link = join(root, "linked.a");
  symlinkSync(input, link);
  assert.throws(() => isolateSwiftArchive(link, join(root, "new.a"), target), { code: "invalid-file" });
  const missing = join(root, "missing-abi.a");
  run("xcrun", ["libtool", "-static", "-D", "-o", missing, join(root, "implementation.o")]);
  assert.throws(() => isolateSwiftArchive(missing, join(root, "new.a"), target), { code: "missing-abi" });
  writeFileSync(join(root, "extra.c"), "int rm_jose_undeclared(void) { return 0; }\n");
  run("xcrun", ["clang", "-mmacosx-version-min=13.0", "-c", join(root, "extra.c"), "-o", join(root, "extra.o")]);
  run("xcrun", ["libtool", "-static", "-D", "-o", join(root, "extra.a"), input, join(root, "extra.o")]);
  assert.throws(() => isolateSwiftArchive(join(root, "extra.a"), join(root, "new.a"), target), { code: "unexpected-abi" });
  writeFileSync(join(root, "bad.a"), "invalid archive");
  assert.throws(() => isolateSwiftArchive(join(root, "bad.a"), join(root, "new.a"), target), { code: "archive-isolation-failed" });
  assert.equal(readdirSync(root).some((name) => name.startsWith("swift-isolation-")), false);
});
