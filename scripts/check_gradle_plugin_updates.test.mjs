// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { checkGradlePluginUpdates, GradleUpdateReason, latestStableVersion, pluginInventory } from "./check_gradle_plugin_updates.mjs";

const metadata = (versions) => `<metadata><versioning><latest>9.6.0-alpha07</latest><release>9.6.0-alpha07</release><versions>${versions.map((version) => `<version>${version}</version>`).join("")}</versions></versioning></metadata>`;
const files = (version) => [{ path: "packages/kotlin-android/build.gradle.kts", source: `plugins {\n id("com.android.library") version "${version}"\n id("com.android.application") version "${version}" apply false\n}` }];

test("selects the highest stable publication despite alpha latest/release fields", () => {
  assert.equal(latestStableVersion(metadata(["9.5.2", "9.6.0-alpha07", "9.5.3", "9.4.10"])), "9.5.3");
  assert.equal(latestStableVersion(metadata(["9.9.9", "9.10.0", "10.0.0"])), "10.0.0");
});

test("inventories both Android plugin markers and the Kotlin shorthand", () => {
  const inventory = pluginInventory([...files("9.5.3"), { path: "packages/kotlin/build.gradle.kts", source: 'kotlin("jvm") version "2.4.21"' }]);
  assert.deepEqual(inventory.map(({ plugin, current }) => [plugin, current]), [
    ["com.android.library", "9.5.3"], ["com.android.application", "9.5.3"], ["org.jetbrains.kotlin.jvm", "2.4.21"],
  ]);
});

test("checks both markers against one registry lookup and reports each stale selector", async () => {
  let calls = 0;
  const updates = await checkGradlePluginUpdates(files("9.5.2"), { fetchImpl: async () => {
    calls += 1;
    return new Response(metadata(["9.5.2", "9.5.3", "9.6.0-alpha07"]));
  } });
  assert.equal(calls, 1);
  assert.deepEqual(updates.map(({ plugin, current, latest }) => [plugin, current, latest]), [
    ["com.android.library", "9.5.2", "9.5.3"], ["com.android.application", "9.5.2", "9.5.3"],
  ]);
});

test("accepts current stable plugins and never proposes a downgrade", async () => {
  const fetchImpl = async () => new Response(metadata(["9.5.3", "9.6.0-alpha07"]));
  assert.deepEqual(await checkGradlePluginUpdates(files("9.5.3"), { fetchImpl }), []);
  await assert.rejects(checkGradlePluginUpdates(files("9.5.4"), { fetchImpl }), { reason: GradleUpdateReason.REGISTRY_BEHIND });
});

for (const text of ["", "<versions></versions>", metadata(["9.6.0-alpha07"]), metadata(["bad"]),
  "<!DOCTYPE metadata>" + metadata(["9.5.3"]), "<!ENTITY unsafe>" + metadata(["9.5.3"]),
  metadata(["9.5.3"]) + metadata(["9.5.3"]), "<versions><nested><version>9.5.3</version></nested></versions>",
  "<html>" + metadata(["9.5.3"]) + "</html>",
  "<metadata>" + "<versions>".repeat(10_000) + "</metadata>",
  "x".repeat(1_048_577)]) {
  test("rejects malformed or oversized registry metadata, length=" + text.length, () => {
    assert.throws(() => latestStableVersion(text), { reason: GradleUpdateReason.INVALID_METADATA });
  });
}

for (const source of ['id("unknown.plugin") version "1.2.3"', 'id("com.android.library") version versionVariable',
  'id("com.android.library") version "9.6.0-alpha07"', 'kotlin("jvm") version "dynamic"',
  'id("com.android.library")\n version "9.5.2"', 'alias(libs.plugins.android.library)']) {
  test("fails closed on an unsupported plugin declaration: " + source, () => {
    assert.throws(() => pluginInventory([{ path: "build.gradle.kts", source }]), { reason: GradleUpdateReason.UNSUPPORTED_DECLARATION });
  });
}

test("rejects an absent or malformed declaration inventory", () => {
  for (const input of [null, [], [null], [{ path: "../build.gradle.kts", source: "" }]]) {
    assert.throws(() => pluginInventory(input), { reason: GradleUpdateReason.INVALID_INVENTORY });
  }
});

test("fails closed on unavailable, truncated and oversized registry responses", async () => {
  for (const fetchImpl of [async () => new Response("", { status: 503 }), async () => { throw new TypeError(); }]) {
    await assert.rejects(checkGradlePluginUpdates(files("9.5.3"), { fetchImpl }), { reason: GradleUpdateReason.REGISTRY_UNAVAILABLE });
  }
  for (const body of ["<versions><version>9.5.3", "x".repeat(1_048_577)]) {
    await assert.rejects(checkGradlePluginUpdates(files("9.5.3"), { fetchImpl: async () => new Response(body) }), { reason: GradleUpdateReason.INVALID_METADATA });
  }
  await assert.rejects(checkGradlePluginUpdates(files("9.5.3"), {
    fetchImpl: async () => new Response(new Uint8Array([0xff])),
  }), { reason: GradleUpdateReason.INVALID_METADATA });
});
