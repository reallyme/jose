#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const maximumMetadataBytes = 1_048_576;
const registryBackoffMs = [1_000, 3_000];
const stableVersion = /^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$/u;
const agpMetadata = "https://dl.google.com/dl/android/maven2/com/android/tools/build/gradle/maven-metadata.xml";
const gradleMetadata = "https://services.gradle.org/versions/current";
const registries = new Map([
  ["com.android.library", agpMetadata],
  ["com.android.application", agpMetadata],
  ["org.jlleitschuh.gradle.ktlint", "https://plugins.gradle.org/m2/org/jlleitschuh/gradle/ktlint/org.jlleitschuh.gradle.ktlint.gradle.plugin/maven-metadata.xml"],
  ["org.jetbrains.kotlin.jvm", "https://repo.maven.apache.org/maven2/org/jetbrains/kotlin/kotlin-gradle-plugin/maven-metadata.xml"],
]);

export const GradleUpdateReason = Object.freeze({
  INVALID_INVENTORY: "invalid-plugin-inventory",
  UNSUPPORTED_DECLARATION: "unsupported-plugin-declaration",
  INVALID_METADATA: "invalid-version-metadata",
  REGISTRY_UNAVAILABLE: "version-registry-unavailable",
  REGISTRY_BEHIND: "version-registry-behind-declaration",
  OUTDATED: "gradle-plugin-update-required",
  INVALID_WRAPPER: "invalid-gradle-wrapper-declaration",
});

export class GradleUpdateError extends Error {
  constructor(reason) {
    super(reason);
    this.name = "GradleUpdateError";
    this.reason = reason;
  }
}

const fail = (reason) => { throw new GradleUpdateError(reason); };
const compare = (left, right) => {
  const first = left.split(".").map(BigInt);
  const second = right.split(".").map(BigInt);
  for (let index = 0; index < first.length; index += 1) {
    if (first[index] !== second[index]) return first[index] > second[index] ? 1 : -1;
  }
  return 0;
};

export function pluginInventory(files) {
  if (!Array.isArray(files)) fail(GradleUpdateReason.INVALID_INVENTORY);
  const inventory = [];
  for (const file of files) {
    if (file === null || typeof file !== "object" || typeof file.path !== "string" ||
        typeof file.source !== "string" || !/^(?:[A-Za-z0-9_.-]+\/)*build\.gradle\.kts$/u.test(file.path) ||
        file.path.split("/").some((part) => part === "." || part === "..")) {
      fail(GradleUpdateReason.INVALID_INVENTORY);
    }
    for (const line of file.source.split(/\r?\n/u)) {
      if (/^\s*(?:alias\s*\(|version\s+["'])/u.test(line)) fail(GradleUpdateReason.UNSUPPORTED_DECLARATION);
      if (!/^\s*(?:id|kotlin)\s*\(/u.test(line) || !/\bversion\b/u.test(line)) continue;
      const match = /^\s*(id|kotlin)\s*\("([A-Za-z0-9_.-]+)"\)\s+version\s+"([^"]+)"(?:\s+apply\s+(?:false|true))?\s*(?:\/\/.*)?$/u.exec(line);
      if (match === null || match[3].length > 256 || !stableVersion.test(match[3])) {
        fail(GradleUpdateReason.UNSUPPORTED_DECLARATION);
      }
      const plugin = match[1] === "kotlin" ? `org.jetbrains.kotlin.${match[2]}` : match[2];
      const url = registries.get(plugin);
      if (url === undefined) fail(GradleUpdateReason.UNSUPPORTED_DECLARATION);
      inventory.push({ path: file.path, plugin, current: match[3], url });
    }
  }
  if (inventory.length === 0) fail(GradleUpdateReason.INVALID_INVENTORY);
  return inventory;
}

export function latestStableVersion(text) {
  if (typeof text !== "string" || Buffer.byteLength(text, "utf8") > maximumMetadataBytes ||
      /<!DOCTYPE|<!ENTITY/iu.test(text) ||
      !/^(?:<\?xml [^?]*\?>\s*)?<metadata(?:\s+modelVersion="[^"]+")?>[\s\S]*<\/metadata>\s*$/u.test(text)) {
    fail(GradleUpdateReason.INVALID_METADATA);
  }
  const opening = "<versions>";
  const closing = "</versions>";
  const start = text.indexOf(opening);
  const end = text.indexOf(closing);
  if (start < 0 || end < start || text.indexOf(opening, start + opening.length) !== -1 ||
      text.indexOf(closing, end + closing.length) !== -1) fail(GradleUpdateReason.INVALID_METADATA);
  const list = text.slice(start + opening.length, end);
  const entries = [...list.matchAll(/<version>([^<>]*)<\/version>/gu)].map((entry) => entry[1]);
  if (entries.length === 0 || list.replace(/<version>[^<>]*<\/version>/gu, "").trim() !== "" ||
      entries.some((entry) => entry.length > 256 || !/^[0-9][A-Za-z0-9.+_-]*$/u.test(entry))) {
    fail(GradleUpdateReason.INVALID_METADATA);
  }
  // Maven's latest/release fields may point at an alpha. Only stable versions
  // from the complete published inventory can advance a release dependency.
  const stable = entries.filter((entry) => stableVersion.test(entry));
  if (stable.length === 0) fail(GradleUpdateReason.INVALID_METADATA);
  return stable.reduce((best, version) => compare(version, best) > 0 ? version : best);
}

async function registryTextAttempt(url, fetchImpl) {
  try {
    const response = await fetchImpl(url, { redirect: "error", signal: AbortSignal.timeout(30_000) });
    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      if (response.status === 408 || response.status === 429 || response.status >= 500) return null;
      fail(GradleUpdateReason.REGISTRY_UNAVAILABLE);
    }
    if (response.body === null) fail(GradleUpdateReason.REGISTRY_UNAVAILABLE);
    const chunks = [];
    let total = 0;
    for await (const chunk of response.body) {
      if (!(chunk instanceof Uint8Array) || chunk.byteLength > maximumMetadataBytes - total) {
        fail(GradleUpdateReason.INVALID_METADATA);
      }
      total += chunk.byteLength;
      chunks.push(chunk);
    }
    let text;
    try { text = new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks)); }
    catch { fail(GradleUpdateReason.INVALID_METADATA); }
    return text;
  } catch (error) {
    if (error instanceof GradleUpdateError) throw error;
    return null;
  }
}

async function registryText(url, fetchImpl, pause) {
  // Reuse the same registry endpoint and validation after a transport failure.
  // Invalid metadata and permanent HTTP errors do not warrant another request.
  for (const backoff of registryBackoffMs) {
    const text = await registryTextAttempt(url, fetchImpl);
    if (text !== null) return text;
    await pause(backoff);
  }
  const text = await registryTextAttempt(url, fetchImpl);
  if (text === null) fail(GradleUpdateReason.REGISTRY_UNAVAILABLE);
  return text;
}

export function wrapperVersion(source) {
  if (typeof source !== "string" || Buffer.byteLength(source, "utf8") > maximumMetadataBytes) {
    fail(GradleUpdateReason.INVALID_WRAPPER);
  }
  const allowed = new Set(["distributionBase", "distributionPath", "distributionSha256Sum",
    "distributionUrl", "networkTimeout", "validateDistributionUrl", "zipStoreBase", "zipStorePath",
    "retries", "retryBackOffMs"]);
  const properties = new Map();
  for (const line of source.split(/\r?\n/u)) {
    if (line.trim() === "" || /^\s*[#!]/u.test(line)) continue;
    const entry = /^([A-Za-z][A-Za-z0-9]*)=(.*)$/u.exec(line);
    if (entry === null || !allowed.has(entry[1]) || properties.has(entry[1])) {
      fail(GradleUpdateReason.INVALID_WRAPPER);
    }
    properties.set(entry[1], entry[2]);
  }
  const declaredUrl = properties.get("distributionUrl");
  const declaredHash = properties.get("distributionSha256Sum");
  if (typeof declaredUrl !== "string" || typeof declaredHash !== "string" || !/^[0-9a-f]{64}$/u.test(declaredHash)) {
    fail(GradleUpdateReason.INVALID_WRAPPER);
  }
  const url = declaredUrl.replace(/^https\\:/u, "https:");
  const match = /^https:\/\/services\.gradle\.org\/distributions\/gradle-([0-9]+\.[0-9]+\.[0-9]+)-bin\.zip$/u.exec(url);
  if (match === null || match[1].length > 256 || !stableVersion.test(match[1])) fail(GradleUpdateReason.INVALID_WRAPPER);
  return match[1];
}

export async function checkGradleWrapperUpdates(source, { fetchImpl = fetch, pause = delay } = {}) {
  const current = wrapperVersion(source);
  const text = await registryText(gradleMetadata, fetchImpl, pause);
  let metadata;
  try { metadata = JSON.parse(text); } catch { fail(GradleUpdateReason.INVALID_METADATA); }
  if (metadata === null || typeof metadata !== "object" || Array.isArray(metadata) ||
      typeof metadata.version !== "string" || metadata.version.length > 256 || !stableVersion.test(metadata.version) ||
      metadata.current !== true || metadata.snapshot !== false) fail(GradleUpdateReason.INVALID_METADATA);
  const latest = metadata.version;
  if (compare(current, latest) > 0) fail(GradleUpdateReason.REGISTRY_BEHIND);
  return current === latest ? [] : [{
    path: "packages/kotlin/gradle/wrapper/gradle-wrapper.properties", plugin: "Gradle", current, latest,
  }];
}

export async function checkGradlePluginUpdates(files, { fetchImpl = fetch, pause = delay } = {}) {
  const inventory = pluginInventory(files);
  const published = new Map();
  for (const { url } of inventory) {
    if (!published.has(url)) published.set(url, latestStableVersion(await registryText(url, fetchImpl, pause)));
  }
  return inventory.flatMap(({ path, plugin, current, url }) => {
    const latest = published.get(url);
    if (compare(current, latest) > 0) fail(GradleUpdateReason.REGISTRY_BEHIND);
    return current === latest ? [] : [{ path, plugin, current, latest }];
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const paths = execFileSync("git", ["ls-files", "-z"], { cwd: root, encoding: "utf8", maxBuffer: 16_777_216 })
      .split("\0").filter((path) => path.endsWith("build.gradle.kts"));
    const files = paths.map((path) => ({ path, source: readFileSync(resolve(root, path), "utf8") }));
    const updates = [
      ...await checkGradlePluginUpdates(files),
      ...await checkGradleWrapperUpdates(readFileSync(resolve(root, "packages/kotlin/gradle/wrapper/gradle-wrapper.properties"), "utf8")),
    ];
    if (updates.length !== 0) {
      for (const update of updates) console.error(JSON.stringify(update));
      fail(GradleUpdateReason.OUTDATED);
    }
    console.log("Gradle distribution and plugin versions match their latest stable releases");
  } catch (error) {
    const reason = error instanceof GradleUpdateError ? error.reason : GradleUpdateReason.INVALID_INVENTORY;
    console.error(`Gradle plugin update check failed: ${reason}`);
    process.exitCode = 1;
  }
}
