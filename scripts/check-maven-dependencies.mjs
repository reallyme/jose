// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { execFileSync } from "node:child_process";
import { compatibleMavenFloor, declaredGradleRange } from "./dependency-policy.mjs";

// Query the POM with an XML parser. Only a single, unambiguous version
// range can cross the process boundary for a requested coordinate.
const readPomRange = `
import sys
from xml.etree import ElementTree

ns = {"": "http://maven.apache.org/POM/4.0.0"}
group, artifact, scope = sys.argv[1:]
project = ElementTree.parse(sys.stdin).getroot()

def field(node, name):
    values = node.findall(name, ns)
    if len(values) > 1 or (values and len(values[0])):
        sys.exit(1)
    return (values[0].text or "") if values else None

dependencies = project.findall("dependencies/dependency", ns)
matches = [dep for dep in dependencies
           if field(dep, "groupId") == group and field(dep, "artifactId") == artifact]
if len(matches) != 1 or field(matches[0], "scope") != scope or field(matches[0], "optional") not in (None, "false"):
    sys.exit(1)
sys.stdout.write(field(matches[0], "version") or "")
`;

export function checkMavenDependencies(pom, metadata, artifact, gradleBuild) {
  const crypto = artifact === "jose-android" ? "crypto-android" : "crypto";
  const variants = Array.isArray(metadata.variants) ? metadata.variants.filter((variant) => variant?.attributes?.["org.gradle.category"] === "library") : [];
  if (!variants.some((variant) => variant.attributes["org.gradle.usage"] === "java-api") ||
      !variants.some((variant) => variant.attributes["org.gradle.usage"] === "java-runtime")) {
    return "missing Gradle API or runtime variant";
  }
  for (const [group, name, scope, baseline] of [
    ["me.really", crypto, "runtime", "0.6.1"],
    ["com.google.protobuf", "protobuf-javalite", "compile", "4.37.0"],
    ["com.google.protobuf", "protobuf-kotlin-lite", "compile", "4.37.0"],
  ]) {
    let range;
    try {
      range = execFileSync("python3", ["-I", "-c", readPomRange, group, name, scope], {
        input: pom, encoding: "utf8", stdio: ["pipe", "pipe", "ignore"], timeout: 10_000, maxBuffer: 1024,
      });
    } catch {
      return `invalid Maven dependency range or scope for ${group}:${name}`;
    }
    if (compatibleMavenFloor(range, baseline) === null) {
      return `invalid Maven dependency range or scope for ${group}:${name}`;
    }
    const configuration = scope === "runtime" ? "implementation" : "api";
    if (range !== declaredGradleRange(gradleBuild, configuration, `${group}:${name}`)) {
      return `published Maven dependency range differs from the build for ${group}:${name}`;
    }
    for (const variant of variants) {
      const resolvedDependencies = Array.isArray(variant.dependencies) ? variant.dependencies : [];
      const matches = resolvedDependencies.filter((entry) => entry?.group === group && entry.module === name);
      if (scope === "runtime" && variant.attributes["org.gradle.usage"] !== "java-runtime") {
        if (matches.length === 0) continue;
        return `unexpected Gradle API dependency on ${group}:${name}`;
      }
      if (matches.length !== 1 || matches[0].version?.strictly !== range || matches[0].version?.requires !== range ||
          matches[0].version?.prefers !== undefined || matches[0].version?.rejects !== undefined) {
        return `Gradle dependency range differs from Maven for ${group}:${name}`;
      }
    }
  }
  return null;
}
