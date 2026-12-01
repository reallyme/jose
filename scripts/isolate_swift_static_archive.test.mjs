// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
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
const licenseHeader = readFileSync(fileURLToPath(import.meta.url), "utf8").split("\n").slice(0, 3).join("\n");

const fixture = (root) => {
  writeFileSync(join(root, "implementation.c"), "int private_common = 0;\n"
    + "int rust_eh_personality(void) { private_common = 7; return private_common; }\n");
  writeFileSync(join(root, "api.c"), "extern int rust_eh_personality(void); extern int platform_value(void);\n"
    + swiftAbiSymbols.map((symbol) => `int ${symbol}(void) { return rust_eh_personality() + platform_value(); }`).join("\n"));
  for (const source of ["implementation", "api"]) {
    run("xcrun", ["clang", "-fcommon", "-mmacosx-version-min=13.0", "-c", join(root, `${source}.c`), "-o", join(root, `${source}.o`)]);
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
  writeFileSync(join(root, "other.c"), "int private_common = 0;\n"
    + "int rust_eh_personality(void) { private_common = 11; return private_common; }\n"
    + "int other(void) { return rust_eh_personality(); }\n");
  writeFileSync(join(root, "main.c"), "extern int rm_jose_abi_version(void); extern int other(void);\n"
    + "int platform_value(void) { return 3; }\n"
    + "int main(void) { return rm_jose_abi_version() == 10 && other() == 11 ? 0 : 1; }\n");
  run("xcrun", ["clang", "-fcommon", "-mmacosx-version-min=13.0", "-c", join(root, "other.c"), "-o", join(root, "other.o")]);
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
  const foreign = join(root, "foreign");
  mkdirSync(foreign);
  writeFileSync(join(foreign, "rust-toolchain.toml"), '[toolchain]\nchannel = "invalid-foreign-toolchain"\n');
  run(process.execPath, [fileURLToPath(new URL("./isolate_swift_static_archive.mjs", import.meta.url)),
    input, repeated, target], { cwd: foreign });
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
  writeFileSync(join(root, "tentative.c"), "int tentative_data;\n");
  run("xcrun", ["clang", "-fcommon", "-mmacosx-version-min=13.0", "-c", join(root, "tentative.c"), "-o", join(root, "tentative.o")]);
  run("xcrun", ["libtool", "-static", "-D", "-o", join(root, "tentative.a"), input, join(root, "tentative.o")]);
  assert.throws(() => isolateSwiftArchive(join(root, "tentative.a"), join(root, "new.a"), target), { code: "unexpected-exports" });
  writeFileSync(join(root, "bad.a"), "invalid archive");
  assert.throws(() => isolateSwiftArchive(join(root, "bad.a"), join(root, "new.a"), target), { code: "archive-isolation-failed" });
  assert.equal(readdirSync(root).some((name) => name.startsWith("swift-isolation-")), false);
});

test("Rust panic cleanup survives isolation even with a conflicting executable personality", { skip: process.platform !== "darwin" }, (t) => {
  const root = mkdtempSync(join(tmpdir(), "swift-unwind-test-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const source = join(root, "fixture.rs");
  writeFileSync(source, `${licenseHeader}
use std::sync::atomic::{AtomicBool, Ordering};
static WIPED: AtomicBool = AtomicBool::new(false);
struct Owner([u8; 32]);
impl Drop for Owner {
    fn drop(&mut self) {
        for value in &mut self.0 {
            // SAFETY: Each pointer comes from an exclusive, live array element.
            unsafe { std::ptr::write_volatile(value, 0); }
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
        WIPED.store(self.0.iter().all(|value| *value == 0), Ordering::SeqCst);
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn rm_jose_abi_version() -> u32 {
    std::panic::set_hook(Box::new(|_| {}));
    let result = std::panic::catch_unwind(|| {
        let _owner = Owner([0xa5; 32]);
        panic!("fixture");
    });
    if result.is_err() && WIPED.load(Ordering::SeqCst) { 42 } else { 0 }
}
${swiftAbiSymbols.filter((name) => name !== "rm_jose_abi_version")
  .map((name) => `#[unsafe(no_mangle)] pub extern "C" fn ${name}() -> u32 { 0 }`).join("\n")}
`);
  const input = join(root, "rust.a");
  run("rustc", ["--edition=2024", "--crate-type=staticlib", "-Dwarnings", "-Cpanic=unwind", "-Clto=fat",
    "-Ccodegen-units=1", "-Copt-level=2", source, "-o", input],
  { cwd: fileURLToPath(new URL("../", import.meta.url)) });
  const isolated = join(root, "isolated.a");
  isolateSwiftArchive(input, isolated, target);
  const main = join(root, "main.c");
  writeFileSync(main, "#include <stdlib.h>\nextern unsigned int rm_jose_abi_version(void);\n"
    + "int rust_eh_personality(void) { _Exit(77); }\n"
    + "int main(void) { return rm_jose_abi_version() == 42 ? 0 : 1; }\n");
  const executable = join(root, "consumer");
  run("xcrun", ["clang", "-mmacosx-version-min=13.0", main, isolated, "-liconv",
    "-framework", "Security", "-framework", "CoreFoundation", "-o", executable]);
  run(executable, []);
});
