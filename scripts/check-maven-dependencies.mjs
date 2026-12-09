// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { execFileSync } from "node:child_process";
import { compatibleMavenFloor, declaredGradleRange } from "./dependency-policy.mjs";

const readPomDependencies = `
import json
import sys
from xml.etree import ElementTree

ns = {"": "http://maven.apache.org/POM/4.0.0"}
project = ElementTree.parse(sys.stdin).getroot()
fields = ("groupId", "artifactId", "version", "scope", "optional")
dependencies = project.findall("dependencies/dependency", ns)
print(json.dumps([{key: dep.findtext(key, namespaces=ns) for key in fields} for dep in dependencies]))
`;

export function checkMavenDependencies(pom, metadata, artifact, gradleBuild) {
  const crypto = artifact === "jose-android" ? "crypto-android" : "crypto";
  let dependencies;
  try {
    dependencies = JSON.parse(execFileSync("python3", ["-c", readPomDependencies], { input: pom, encoding: "utf8", stdio: ["pipe", "pipe", "ignore"] }));
  } catch {
    return "invalid Maven dependency metadata";
  }
  const variants = Array.isArray(metadata.variants) ? metadata.variants.filter((variant) => variant?.attributes?.["org.gradle.category"] === "library") : [];
  if (!variants.some((variant) => variant.attributes["org.gradle.usage"] === "java-api") ||
      !variants.some((variant) => variant.attributes["org.gradle.usage"] === "java-runtime")) {
    return "missing Gradle API or runtime variant";
  }
  for (const [group, name, scope, baseline] of [
    ["me.really", crypto, "runtime", "0.5.4"],
    ["com.google.protobuf", "protobuf-javalite", "compile", "4.36.2"],
    ["com.google.protobuf", "protobuf-kotlin-lite", "compile", "4.36.2"],
  ]) {
    const declarations = dependencies.filter((entry) => entry.groupId === group && entry.artifactId === name);
    const [declared] = declarations;
    if (declarations.length !== 1 || declared.scope !== scope || ![null, "false"].includes(declared.optional) ||
        compatibleMavenFloor(declared.version, baseline) === null) {
      return `invalid Maven dependency range or scope for ${group}:${name}`;
    }
    const configuration = scope === "runtime" ? "implementation" : "api";
    if (declared.version !== declaredGradleRange(gradleBuild, configuration, `${group}:${name}`)) {
      return `published Maven dependency range differs from the build for ${group}:${name}`;
    }
    for (const variant of variants) {
      const resolvedDependencies = Array.isArray(variant.dependencies) ? variant.dependencies : [];
      const matches = resolvedDependencies.filter((entry) => entry?.group === group && entry.module === name);
      if (scope === "runtime" && variant.attributes["org.gradle.usage"] !== "java-runtime") {
        if (matches.length === 0) continue;
        return `unexpected Gradle API dependency on ${group}:${name}`;
      }
      if (matches.length !== 1 || matches[0].version?.strictly !== declared.version || matches[0].version?.requires !== declared.version ||
          matches[0].version?.prefers !== undefined || matches[0].version?.rejects !== undefined) {
        return `Gradle dependency range differs from Maven for ${group}:${name}`;
      }
    }
  }
  return null;
}
