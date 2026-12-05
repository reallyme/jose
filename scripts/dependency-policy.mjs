// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

const component = "(0|[1-9][0-9]*)";
const stableVersion = new RegExp(`^${component}\\.${component}\\.${component}$`, "u");

function parseVersion(version) {
  const match = typeof version === "string" ? stableVersion.exec(version) : null;
  return match === null ? null : match.slice(1).map(BigInt);
}

function compatibilityBoundary(minimum) {
  const [major, minor, patch] = minimum;
  if (major > 0n) return [major + 1n, 0n, 0n];
  if (minor > 0n) return [0n, minor + 1n, 0n];
  return [0n, 0n, patch + 1n];
}

function compareVersions(left, right) {
  for (let index = 0; index < left.length; index += 1) {
    if (left[index] < right[index]) return -1;
    if (left[index] > right[index]) return 1;
  }
  return 0;
}

export function isCompatibleVersion(version, floor) {
  const actual = parseVersion(version);
  const minimum = parseVersion(floor);
  return actual !== null && minimum !== null && compareVersions(actual, minimum) >= 0 &&
    compareVersions(actual, compatibilityBoundary(minimum)) < 0;
}

export function compatibleCaretFloor(requirement, baseline) {
  if (typeof requirement !== "string" || !requirement.startsWith("^")) return null;
  const floor = requirement.slice(1);
  return isCompatibleVersion(floor, baseline) ? floor : null;
}

export function compatibleRangeFloor(floor, upper, baseline) {
  if (!isCompatibleVersion(floor, baseline)) return null;
  return upper === compatibilityBoundary(parseVersion(floor)).join(".") ? floor : null;
}

export function compatibleMavenFloor(requirement, baseline) {
  const match = typeof requirement === "string" ? /^\[([^,]+),([^,]+)\)$/u.exec(requirement) : null;
  return match === null ? null : compatibleRangeFloor(match[1], match[2], baseline);
}

export function declaredGradleRange(build, configuration, coordinate) {
  const prefix = `${configuration}("${coordinate}") { version { strictly("`;
  const suffix = '") } }';
  const declarations = build.split("\n").map((line) => line.trim()).filter((line) => line.startsWith(prefix));
  return declarations.length === 1 && declarations[0].endsWith(suffix) ? declarations[0].slice(prefix.length, -suffix.length) : null;
}
