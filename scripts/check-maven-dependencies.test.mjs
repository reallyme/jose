// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { checkMavenDependencies } from "./check-maven-dependencies.mjs";

function fixture(crypto, range = "[0.6.0,0.7.0)") {
  const declarations = [
    ["me.really", crypto, range, "runtime"],
    ["com.google.protobuf", "protobuf-javalite", "[4.37.0,5.0.0)", "compile"],
    ["com.google.protobuf", "protobuf-kotlin-lite", "[4.37.0,5.0.0)", "compile"],
  ];
  const pom = `<project xmlns="http://maven.apache.org/POM/4.0.0"><dependencies>${declarations
    .map(([group, name, version, scope]) => `<dependency><groupId>${group}</groupId><artifactId>${name}</artifactId><version>${version}</version><scope>${scope}</scope></dependency>`)
    .join("")}</dependencies></project>`;
  const variants = ["java-api", "java-runtime"].map((usage) => ({
    attributes: { "org.gradle.usage": usage, "org.gradle.category": "library" },
    dependencies: declarations.filter((entry) => usage === "java-runtime" || entry[3] === "compile")
      .map(([group, module, version]) => ({ group, module, version: { requires: version, strictly: version } })),
  }));
  const build = declarations.map(([group, module, version, scope]) =>
    `${scope === "runtime" ? "implementation" : "api"}("${group}:${module}") { version { strictly("${version}") } }`).join("\n");
  return { pom, metadata: { variants }, build };
}

test("published Maven and Gradle runtime metadata both preserve compatible ranges", () => {
  for (const suffix of ["", "-android"]) {
    const { pom, metadata, build } = fixture(`crypto${suffix}`);
    assert.equal(checkMavenDependencies(pom, metadata, `jose${suffix}`, build), null);
  }
});

test("published metadata rejects lost ranges, scope changes, and relaxed Gradle bounds", () => {
  for (const range of ["0.6.0", "[0.6.0,)", "[0.6.0,0.7.0]", "[0.5.6,0.6.0)"]) {
    const { pom, metadata, build } = fixture("crypto", range);
    assert.match(checkMavenDependencies(pom, metadata, "jose", build), /invalid Maven dependency range/u);
  }
  const { pom, metadata, build } = fixture("crypto-android");
  assert.match(checkMavenDependencies(pom.replace("<scope>runtime", "<scope>compile"), metadata, "jose-android", build), /scope/u);
  assert.match(checkMavenDependencies(pom, metadata, "jose-android", build.replace("0.6.0", "0.6.1")), /differs from the build/u);
  delete metadata.variants[1].dependencies[0].version.strictly;
  assert.match(checkMavenDependencies(pom, metadata, "jose-android", build), /Gradle dependency range differs/u);
});

test("Maven checks reject ambiguous XML, malformed input, and optional dependencies", () => {
  const { pom, metadata, build } = fixture("crypto");
  for (const invalid of [
    "<project>",
    pom.replace("</version>", "</version><version>1</version>"),
    pom.replace("</scope>", "</scope><optional>true</optional>"),
    pom.replace("</scope>", "</scope><optional/>"),
    pom.replace("<version>", "<version><value/>"),
    pom.replace(/<dependency>.*?<\/dependency>/u, "$&$&"),
  ]) {
    assert.match(checkMavenDependencies(invalid, metadata, "jose", build), /invalid Maven dependency/u);
  }
});
