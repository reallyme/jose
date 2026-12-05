// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { compatibleCaretFloor, compatibleMavenFloor, compatibleRangeFloor, isCompatibleVersion } from "./dependency-policy.mjs";

test("compatible resolution accepts a refreshed lock without moving its manifest floor", () => {
  assert.equal(compatibleCaretFloor("^0.5.3", "0.5.2"), "0.5.3");
  assert.equal(compatibleRangeFloor("0.5.3", "0.6.0", "0.5.2"), "0.5.3");
  assert.equal(compatibleMavenFloor("[0.5.3,0.6.0)", "0.5.2"), "0.5.3");
  assert.ok(isCompatibleVersion("0.5.4", "0.5.2"));
  assert.ok(isCompatibleVersion("4.39.0", "4.36.2"));
  assert.ok(isCompatibleVersion("0.0.3", "0.0.3"));
  assert.equal(compatibleMavenFloor("[0.0.3,0.0.4)", "0.0.3"), "0.0.3");
});

test("unsupported, unbounded and exact requirements fail the compatibility policy", () => {
  for (const version of ["0.5.1", "0.6.0", "0.5.3-rc.1", "0.05.3", "0.5", "0.5.3 ", null]) {
    assert.equal(isCompatibleVersion(version, "0.5.2"), false);
  }
  for (const requirement of ["0.5.3", "=0.5.3", "*", "^0.6.0", "^0.5.3 || ^1.0.0"]) {
    assert.equal(compatibleCaretFloor(requirement, "0.5.2"), null);
  }
  for (const requirement of ["0.5.3", "[0.5.3,)", "[0.5.3,0.6.0]", "[0.5.3,0.5.4)", "[0.5.3,1.0.0)", "[0.0.3,0.1.0)"]) {
    assert.equal(compatibleMavenFloor(requirement, requirement.includes("0.0.3") ? "0.0.3" : "0.5.2"), null);
  }
  assert.equal(isCompatibleVersion("0.0.4", "0.0.3"), false);
  assert.equal(isCompatibleVersion("5.0.0", "4.36.2"), false);
});

test("Cargo refreshes a transitive crypto patch without updating its intermediate packages", (t) => {
  const root = mkdtempSync(join(tmpdir(), "jose-dependency-resolution-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));

  function writePackage(path, name, version, dependencies) {
    mkdirSync(join(path, "src"), { recursive: true });
    writeFileSync(join(path, "src/lib.rs"), "");
    writeFileSync(join(path, "Cargo.toml"), [
      "[package]", `name = "${name}"`, `version = "${version}"`, 'edition = "2021"',
      "[dependencies]", ...dependencies, "",
    ].join("\n"));
  }

  function addRegistryPackage(name, version, dependencies = []) {
    const path = join(root, "registry", `${name}-${version}`);
    writePackage(path, name, version, dependencies);
    writeFileSync(join(path, ".cargo-checksum.json"), JSON.stringify({ files: {}, package: null }));
  }

  const cargo = (...args) => execFileSync("cargo", [...args, "--offline",
    "--config", 'source.crates-io.replace-with="fixture"',
    "--config", `source.fixture.directory=${JSON.stringify(join(root, "registry"))}`,
  ], { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  const selected = () => Object.fromEntries(JSON.parse(cargo("metadata", "--format-version", "1", "--locked")).packages
    .map(({ name, version }) => [name, version]));

  addRegistryPackage("crypto-fixture", "0.5.3");
  addRegistryPackage("jose-fixture", "0.8.1", ['crypto-fixture = "^0.5.3"']);
  addRegistryPackage("intermediate-fixture", "0.1.0", ['jose-fixture = "^0.8.1"']);
  writePackage(root, "consumer-fixture", "1.0.0", ['intermediate-fixture = "^0.1.0"']);
  cargo("generate-lockfile");
  const initial = selected();
  const lock = readFileSync(join(root, "Cargo.lock"), "utf8");
  assert.equal(initial["crypto-fixture"], "0.5.3");

  addRegistryPackage("crypto-fixture", "0.5.4");
  addRegistryPackage("crypto-fixture", "0.6.0");
  assert.deepEqual(selected(), initial);
  assert.equal(readFileSync(join(root, "Cargo.lock"), "utf8"), lock);
  cargo("update", "-p", "crypto-fixture");
  assert.deepEqual(selected(), { ...initial, "crypto-fixture": "0.5.4" });
  cargo("generate-lockfile");
  assert.deepEqual(selected(), { ...initial, "crypto-fixture": "0.5.4" });
});
