// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { decodeCargoMetadata } from "./publication_contract/records.mjs";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { isCompatibleVersion } from "./dependency-policy.mjs";
import { assertPackagedDependencies } from "./release_crate_archives.mjs";

const MODE_INSPECT = "inspect";
const MODE_ORDER = "order";
const REQUIRED_PUBLISH_ORDER_EDGES = [["reallyme-jose-proto", "reallyme-jose"]];
const args = process.argv.slice(2);
const mode = args[0] ?? MODE_INSPECT;
const allowDirty = args.includes("--allow-dirty");
const unknownArgs = args.slice(1).filter((arg) => arg !== "--allow-dirty");

if (![MODE_INSPECT, MODE_ORDER].includes(mode) || unknownArgs.length !== 0) {
  console.error(
    `usage: node scripts/publish_crates_in_order.mjs ${MODE_INSPECT}|${MODE_ORDER} [--allow-dirty]`,
  );
  process.exit(2);
}

if (allowDirty && mode !== MODE_INSPECT) {
  console.error("--allow-dirty is only supported for local package inspection");
  process.exit(2);
}

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    encoding: "utf8",
    env: options.env,
    stdio: options.capture ? "pipe" : "inherit",
  });
  if (result.error) {
    throw result.error;
  }
  return result;
}

const metadataResult = run("cargo", ["metadata", "--locked", "--format-version", "1", "--no-deps"], {
  capture: true,
});

if (metadataResult.status !== 0) {
  process.stderr.write(metadataResult.stderr);
  process.exit(metadataResult.status ?? 1);
}

const metadata = decodeCargoMetadata(metadataResult.stdout);
const packageDirectory = path.join(metadata.target_directory, "package");

function isPublishablePackage(pkg) {
  return !(Array.isArray(pkg.publish) && pkg.publish.length === 0);
}

const publishable = new Map();
for (const pkg of metadata.packages) {
  if (isPublishablePackage(pkg)) {
    publishable.set(pkg.name, pkg);
  }
}

function isWorkspacePathDependency(dep) {
  return dep.source === null && typeof dep.path === "string" && publishable.has(dep.name);
}

function isCaretReqSatisfied(req, version) {
  if (!req.startsWith("^")) {
    return req === `=${version}` || req === version;
  }
  return isCompatibleVersion(version, req.slice(1));
}

function checkPathDependencyVersions() {
  const failures = [];
  for (const pkg of publishable.values()) {
    for (const dep of pkg.dependencies) {
      if (!isWorkspacePathDependency(dep)) {
        continue;
      }

      const target = publishable.get(dep.name);
      if (!isCaretReqSatisfied(dep.req, target.version)) {
        failures.push(
          `${pkg.name} depends on ${dep.name} with ${dep.req}; local version is ${target.version}`,
        );
      }
    }
  }

  if (failures.length !== 0) {
    console.error("publishable workspace path dependency versions are stale:");
    for (const failure of failures) {
      console.error(`- ${failure}`);
    }
    process.exit(1);
  }
}

const visiting = new Set();
const visited = new Set();
const ordered = [];

function visit(pkg) {
  if (visited.has(pkg.name)) {
    return;
  }
  if (visiting.has(pkg.name)) {
    console.error(`workspace publish dependency cycle at ${pkg.name}`);
    process.exit(1);
  }

  visiting.add(pkg.name);
  for (const dep of pkg.dependencies) {
    const depName = dep.package ?? dep.name;
    if (dep.source === null && publishable.has(depName)) {
      visit(publishable.get(depName));
    }
  }
  visiting.delete(pkg.name);
  visited.add(pkg.name);
  ordered.push(pkg);
}

for (const pkg of publishable.values()) {
  visit(pkg);
}

console.log(`Publish order (${ordered.length} crates):`);
for (const pkg of ordered) {
  console.log(`- ${pkg.name} ${pkg.version}`);
}

function checkRequiredPublishOrderEdges() {
  const failures = [];
  const orderedPackageNames = new Set(orderedIndexByName.keys());

  for (const [dependencyName, packageName] of REQUIRED_PUBLISH_ORDER_EDGES) {
    const dependencyIndex = orderedIndexByName.get(dependencyName);
    const packageIndex = orderedIndexByName.get(packageName);
    if (dependencyIndex === undefined || packageIndex === undefined) {
      failures.push(`${dependencyName} before ${packageName} cannot be checked; package is missing`);
      continue;
    }

    if (dependencyIndex >= packageIndex) {
      failures.push(`${dependencyName} must publish before ${packageName}`);
    }
  }

  if (failures.length !== 0) {
    console.error(
      `publishable packages discovered: ${[...orderedPackageNames].sort().join(", ")}`,
    );
    console.error("required publish dependency order is not satisfied:");
    for (const failure of failures) {
      console.error(`- ${failure}`);
    }
    process.exit(1);
  }
}

checkPathDependencyVersions();

const orderedIndexByName = new Map();
ordered.forEach((pkg, index) => {
  orderedIndexByName.set(pkg.name, index);
});

checkRequiredPublishOrderEdges();

// The order-only release gate deliberately stops before packaging or network
// access. It proves workspace dependency ordering without duplicating the
// more expensive archive inspection performed by the following workflow step.
if (mode === MODE_ORDER) {
  process.exit(0);
}

const verifiedArchiveDirectory = path.join(packageDirectory, "release-inspected");
const unpackDirectory = path.join(packageDirectory, "release-preflight");
const inspectionTargetDirectory = path.join(packageDirectory, "release-preflight-target");
const inspectionEnvironment = {
  ...process.env,
  CARGO_TARGET_DIR: inspectionTargetDirectory,
};

if (mode === MODE_INSPECT) {
  // Extracted archives reuse the same paths and version numbers between runs.
  // Clear their compiled artifacts so Cargo cannot reuse a prior archive's
  // generated-code dependency when checking the current source tree.
  fs.rmSync(inspectionTargetDirectory, { force: true, recursive: true });

  // Package only public release artifacts. Workspace-wide packaging also
  // normalizes the private FFI and WASM crates even though Cargo will never
  // upload them.
  const packageArgs = [
    "package",
    ...ordered.flatMap((pkg) => ["-p", pkg.name]),
    "--no-verify",
    "--locked",
  ];
  if (allowDirty) {
    packageArgs.push("--allow-dirty");
  }
  const packageResult = run("cargo", packageArgs);
  if (packageResult.status !== 0) {
    process.exit(packageResult.status ?? 1);
  }

  // A later cargo publish --dry-run can rewrite target/package. Keep the
  // exact archives inspected below in a separate directory for promotion.
  fs.rmSync(verifiedArchiveDirectory, { force: true, recursive: true });
  fs.mkdirSync(verifiedArchiveDirectory, { recursive: true });
  fs.rmSync(unpackDirectory, { force: true, recursive: true });
  fs.mkdirSync(unpackDirectory, { recursive: true });
  for (const pkg of ordered) {
    const filename = `${pkg.name}-${pkg.version}.crate`;
    const archive = path.join(verifiedArchiveDirectory, filename);
    fs.copyFileSync(path.join(packageDirectory, filename), archive, fs.constants.COPYFILE_EXCL);
    const extractResult = run("tar", ["-xzf", archive, "-C", unpackDirectory]);
    if (extractResult.status !== 0) {
      process.exit(extractResult.status ?? 1);
    }
  }
}

function unresolvedRegistryPackages(output) {
  const missing = [];
  const noMatchPattern = /no matching package named `([^`]+)` found/g;
  for (let match = noMatchPattern.exec(output); match !== null; match = noMatchPattern.exec(output)) {
    missing.push(match[1]);
  }

  const versionSelectPattern = /failed to select a version for the requirement `([^`\s]+) =/g;
  for (
    let match = versionSelectPattern.exec(output);
    match !== null;
    match = versionSelectPattern.exec(output)
  ) {
    missing.push(match[1]);
  }

  return [...new Set(missing)];
}

function isEarlierWorkspaceDependency(pkg, depName) {
  const pkgIndex = orderedIndexByName.get(pkg.name);
  const depIndex = orderedIndexByName.get(depName);
  return depIndex !== undefined && pkgIndex !== undefined && depIndex < pkgIndex;
}

function inspectPackage(pkg) {
  const archive = path.join(verifiedArchiveDirectory, `${pkg.name}-${pkg.version}.crate`);
  // Inspect the archive Cargo already produced instead of asking `cargo
  // package --list` to resolve the package again. The latter consults the
  // registry and fails legitimately when an earlier workspace dependency in
  // the release order has not been published yet.
  const listResult = run("tar", ["-tzf", archive]);
  if (listResult.status !== 0) {
    process.exit(listResult.status ?? 1);
  }

  const manifestPath = path.join(
    unpackDirectory,
    `${pkg.name}-${pkg.version}`,
    "Cargo.toml",
  );
  // The archive's normalized manifest is what Cargo consumers resolve. Check
  // it before a local path patch can mask changes to its registry requirements.
  const archiveMetadata = run("cargo", ["metadata", "--manifest-path", manifestPath,
    "--format-version", "1", "--no-deps", "--locked", "--offline"], { capture: true });
  if (archiveMetadata.status !== 0) {
    process.stderr.write(archiveMetadata.stderr);
    process.exit(archiveMetadata.status ?? 1);
  }
  const packages = decodeCargoMetadata(archiveMetadata.stdout).packages;
  if (packages.length !== 1) {
    console.error("expected one package in the extracted crate");
    process.exit(1);
  }
  const [packaged] = packages;
  assertPackagedDependencies(pkg, packaged);
  const patchArgs = [];
  for (const dep of pkg.dependencies) {
    const depName = dep.package ?? dep.name;
    if (!isEarlierWorkspaceDependency(pkg, depName)) {
      continue;
    }
    const dependency = publishable.get(depName);
    const dependencyPath = path.join(
      unpackDirectory,
      `${dependency.name}-${dependency.version}`,
    );
    patchArgs.push(
      "--config",
      `patch.crates-io.'${dependency.name}'.path=${JSON.stringify(dependencyPath)}`,
    );
  }

  // Fetch the normalized archive's locked dependency graph explicitly before
  // enforcing an offline build. This keeps the extracted-crate verification
  // independent of the developer or runner's pre-existing Cargo cache while
  // still proving that the build itself performs no registry resolution.
  const fetchArgs = ["fetch", "--manifest-path", manifestPath, ...patchArgs];
  if (patchArgs.length === 0) {
    fetchArgs.push("--locked");
  }
  // A packaged crate's normalized lockfile names workspace dependencies as
  // registry dependencies. Before the earlier crate is published, replacing
  // that source with its extracted archive necessarily updates the temporary
  // lockfile. The subsequent locked, offline check proves that this is the only
  // resolution phase required by the patched archive graph.
  const fetchResult = run("cargo", fetchArgs, { env: inspectionEnvironment });
  if (fetchResult.status !== 0) {
    process.exit(fetchResult.status ?? 1);
  }

  const checkArgs = [
    "check",
    "--manifest-path",
    manifestPath,
    "--all-features",
    "--locked",
    "--offline",
    ...patchArgs,
  ];
  // Every extracted package uses the same target directory. Cargo can then
  // reuse dependency artifacts while each normalized archive is still checked
  // through its own manifest and patched release-order dependency graph.
  const checkResult = run("cargo", checkArgs, { env: inspectionEnvironment });
  if (checkResult.status !== 0) {
    process.exit(checkResult.status ?? 1);
  }

  // The extracted normalized archive was checked immediately above. Preserve
  // Cargo's registry-facing dry-run validation without compiling the same
  // package for a second time.
  const dryRunArgs = [
    "publish",
    "-p",
    pkg.name,
    "--dry-run",
    "--no-verify",
    "--locked",
  ];
  if (allowDirty) {
    dryRunArgs.push("--allow-dirty");
  }
  const dryRunResult = run("cargo", dryRunArgs, { capture: true });
  process.stdout.write(dryRunResult.stdout);
  process.stderr.write(dryRunResult.stderr);
  if (dryRunResult.status === 0) {
    return;
  }

  const combined = `${dryRunResult.stdout}\n${dryRunResult.stderr}`;
  const missing = unresolvedRegistryPackages(combined);
  if (
    missing.length !== 0 &&
    missing.every((depName) => isEarlierWorkspaceDependency(pkg, depName))
  ) {
    console.log(
      `${pkg.name} dry-run reached unpublished ordered workspace dependencies: ${missing.join(", ")}`,
    );
    return;
  }

  process.exit(dryRunResult.status ?? 1);
}

for (const pkg of ordered) {
  inspectPackage(pkg);
}
