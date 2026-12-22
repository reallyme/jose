#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { lstatSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { assertPublicationPaths, npmPublicationFiles } from "../../../scripts/check-publication-privacy.mjs";

const packageDirectory = resolve(dirname(fileURLToPath(import.meta.url)), "..");
assertPublicationPaths(["dist/"], { prefix: "packages/ts", releasePayload: "npm" });
const readUtf8 = (path) => readFileSync(path, "utf8");
const requiredFiles = [
  "package/dist/index.js",
  "package/dist/index.d.ts",
  "package/dist/proto.js",
  "package/dist/proto.d.ts",
  "package/dist/proto/contract-values.js",
  "package/dist/proto/contract-values.d.ts",
  "package/dist/wasm/reallyme_jose_wasm.js",
  "package/dist/wasm/reallyme_jose_wasm_bg.wasm",
  "package/dist/wasmModuleTypes.d.ts",
  "package/LICENSE",
  "package/NOTICE",
  "package/README.md",
  "package/package.json",
];
const allowedFiles = new Set(npmPublicationFiles().map((file) => `package/${file}`));

const fail = (message) => {
  process.stderr.write(`${message}\n`);
  process.exit(1);
};

const snapshotDist = () => {
  const files = [];
  const visit = (directory, relative) => {
    for (const name of readdirSync(directory).sort()) {
      const nextRelative = relative ? `${relative}/${name}` : name;
      const path = join(directory, name);
      const metadata = lstatSync(path);
      if (metadata.isSymbolicLink()) fail("dist must not contain symbolic links.");
      if (metadata.isDirectory()) {
        visit(path, nextRelative);
      } else if (metadata.isFile()) {
        files.push([nextRelative, createHash("sha256").update(readFileSync(path)).digest("hex")]);
      } else {
        fail("dist contains an unsupported filesystem entry.");
      }
    }
  };
  visit(resolve(packageDirectory, "dist"), "");
  return files;
};

const beforeBuild = snapshotDist();
const build = spawnSync("npm", ["run", "build"], {
  cwd: packageDirectory,
  encoding: "utf8",
});
if (build.status !== 0) {
  process.stdout.write(build.stdout);
  process.stderr.write(build.stderr);
  fail("package rebuild failed.");
}
if (!isDeepStrictEqual(beforeBuild, snapshotDist())) {
  fail("dist differs from a clean rebuild of the source tree.");
}

const { default: packageJson } = await import("../package.json", { with: { type: "json" } });
const packageExports = packageJson.exports;
if (
  typeof packageExports !== "object" ||
  packageExports === null ||
  packageExports["./wasm/reallyme_jose_wasm.js"]?.default !==
    "./dist/wasm/reallyme_jose_wasm.js" ||
  packageExports["./wasm/reallyme_jose_wasm.js"]?.types !==
    "./dist/wasmModuleTypes.d.ts" ||
  packageExports["./wasm/reallyme_jose_wasm_bg.wasm"]?.default !==
    "./dist/wasm/reallyme_jose_wasm_bg.wasm"
) {
  fail("package.json does not expose the reviewed raw WASM artifact contract.");
}

const npmCacheDirectory = mkdtempSync(join(tmpdir(), "reallyme-jose-npm-pack-"));
class PackageMetadataError extends Error {}
const names = new Set();
let packFailure;
try {
  const result = spawnSync("npm", ["pack", "--ignore-scripts", "--pack-destination", npmCacheDirectory], {
    cwd: packageDirectory,
    encoding: "utf8",
    env: { ...process.env, npm_config_cache: npmCacheDirectory },
  });
  if (result.status !== 0) {
    process.stdout.write(result.stdout ?? "");
    process.stderr.write(result.stderr ?? "");
    throw new PackageMetadataError("npm pack failed.");
  }
  if (typeof packageJson.version !== "string" || !/^\d+\.\d+\.\d+$/u.test(packageJson.version)) {
    throw new PackageMetadataError("Invalid package version.");
  }
  const filename = `reallyme-jose-${packageJson.version}.tgz`;
  const archives = readdirSync(npmCacheDirectory).filter((file) => file.endsWith(".tgz"));
  const archive = join(npmCacheDirectory, filename);
  if (archives.length !== 1 || archives[0] !== filename || !lstatSync(archive).isFile()) {
    throw new PackageMetadataError("npm pack produced an unexpected archive.");
  }
  // Check what consumers receive, including the complete dependency manifest.
  // Never extract archive paths into the workspace.
  const inventory = spawnSync("tar", ["-tzf", archive], { encoding: "utf8" });
  if (inventory.status !== 0) throw new PackageMetadataError("Could not list the npm archive.");
  for (const member of inventory.stdout.replace(/\n$/u, "").split("\n")) {
    if (!allowedFiles.has(member) || names.has(member)) {
      throw new PackageMetadataError("npm package contains an unreviewed or duplicate file.");
    }
    names.add(member);
    const source = join(packageDirectory, member.slice("package/".length));
    const info = lstatSync(source);
    if (!info.isFile() || info.size > 64 * 1024 * 1024) throw new PackageMetadataError("Invalid package input.");
    const packed = spawnSync("tar", ["-xOzf", archive, member], { maxBuffer: info.size + 1 });
    if (packed.status !== 0 || !packed.stdout.equals(readFileSync(source))) {
      throw new PackageMetadataError(`npm pack changed ${member}.`);
    }
  }
} catch (error) {
  packFailure = error instanceof PackageMetadataError ? error.message : "Invalid npm package metadata.";
} finally {
  rmSync(npmCacheDirectory, { force: true, recursive: true });
}
if (packFailure !== undefined) fail(packFailure);
const missingFiles = requiredFiles.filter((file) => !names.has(file));
if (missingFiles.length !== 0) {
  fail(`npm package is missing required release artifacts:\n- ${missingFiles.join("\n- ")}`);
}
if (names.size !== allowedFiles.size) fail("npm package is missing reviewed files.");

assertPublicationPaths([...names].map((file) => file.slice("package/".length)), {
  prefix: "packages/ts", releasePayload: "npm",
});

const declarations = readUtf8(resolve(packageDirectory, "dist", "wasmModuleTypes.d.ts"));
const expectedFunctions = new Set(["executeOperation", "executeOperationJson"]);
for (const expected of expectedFunctions) {
  if (!declarations.includes(`export declare function ${expected}(`)) {
    fail(`raw WASM declaration is missing ${expected}.`);
  }
}
if (/processProto|Derand|deterministic/i.test(declarations)) {
  fail("raw WASM declarations expose a removed alias or conformance-only operation.");
}

const wasmGlue = readUtf8(resolve(packageDirectory, "dist", "wasm", "reallyme_jose_wasm.js"));
const wasmBinary = readFileSync(
  resolve(packageDirectory, "dist", "wasm", "reallyme_jose_wasm_bg.wasm"),
);
let wasmModule;
try {
  wasmModule = new WebAssembly.Module(wasmBinary);
} catch {
  fail("published WASM artifact is not a valid WebAssembly module.");
}

const semanticExports = new Set(
  WebAssembly.Module.exports(wasmModule)
    .filter((item) => item.kind === "function" && !item.name.startsWith("__"))
    .map((item) => item.name),
);
if (
  semanticExports.size !== expectedFunctions.size ||
  [...expectedFunctions].some((name) => !semanticExports.has(name))
) {
  fail(`published WASM has an unreviewed semantic export: ${[...semanticExports].sort().join(", ")}`);
}
for (const name of expectedFunctions) {
  if (!wasmGlue.includes(`export function ${name}`)) {
    fail(`generated WASM glue is missing ${name}.`);
  }
}

// Any new import must be reviewed because imports can silently delegate crypto
// operations to mutable ambient JavaScript state.
const allowedImportNames = [
  /^__wbg_new_[0-9a-f]+$/,
  /^__wbg_new_with_length_[0-9a-f]+$/,
  /^__wbg_length_[0-9a-f]+$/,
  /^__wbg_prototypesetcall_[0-9a-f]+$/,
  /^__wbg_new_from_slice_[0-9a-f]+$/,
  /^__wbg_fill_[0-9a-f]+$/,
  /^__wbg_set_[0-9a-f]+$/,
  /^__wbg_call_[0-9a-f]+$/,
  /^__wbg_get_[0-9a-f]+$/,
  /^__wbg_getOwnPropertyDescriptor_[0-9a-f]+$/,
  /^__wbg_getPrototypeOf_[0-9a-f]+$/,
  /^__wbg_is_[0-9a-f]+$/,
  /^__wbg_toStringTag_[0-9a-f]+$/,
  /^__wbg_getRandomValues_[0-9a-f]+$/,
  /^__wbg___wbindgen_is_function_[0-9a-f]+$/,
  /^__wbg___wbindgen_number_get_[0-9a-f]+$/,
  /^__wbg___wbindgen_throw_[0-9a-f]+$/,
  /^__wbindgen_init_externref_table$/,
  /^__wbindgen_cast_[0-9a-f]+$/,
  /^__wbindgen_generic_[0-9a-f]+$/,
];
for (const item of WebAssembly.Module.imports(wasmModule)) {
  const allowed =
    item.module === "./reallyme_jose_wasm_bg.js" &&
    item.kind === "function" &&
    allowedImportNames.some((pattern) => pattern.test(item.name));
  if (!allowed) fail(`published WASM has an unreviewed import ${item.module}:${item.name}.`);
}

process.stdout.write(`npm pack contains ${names.size} reviewed files.\n`);
