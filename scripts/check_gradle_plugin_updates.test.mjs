// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { checkGradlePluginUpdates, checkGradleWrapperUpdates, GradleUpdateReason, latestStableVersion, pluginInventory, wrapperVersion } from "./check_gradle_plugin_updates.mjs";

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

test("leaves the house style plugin pin to Release Readiness", async () => {
  const lint = {
    path: "packages/kotlin/build.gradle.kts",
    source: 'id("org.jlleitschuh.gradle.ktlint") version "15.0.0"',
  };
  const android = {
    path: "packages/kotlin-android/build.gradle.kts",
    source: 'id("com.android.library") version "9.5.2"',
  };
  const urls = [];
  const updates = await checkGradlePluginUpdates([lint, android], { fetchImpl: async (url) => {
    urls.push(url);
    return new Response(metadata(["9.5.2", "9.5.3"]));
  } });
  assert.deepEqual(urls, ["https://dl.google.com/dl/android/maven2/com/android/tools/build/gradle/maven-metadata.xml"]);
  assert.deepEqual(updates, [{ path: android.path, plugin: "com.android.library", current: "9.5.2", latest: "9.5.3" }]);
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
  'id("org.jlleitschuh.gradle.ktlint") version "15.+"',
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
    const backoffs = [];
    await assert.rejects(checkGradlePluginUpdates(files("9.5.3"), { fetchImpl, pause: async (ms) => backoffs.push(ms) }), {
      reason: GradleUpdateReason.REGISTRY_UNAVAILABLE,
    });
    assert.deepEqual(backoffs, [1_000, 3_000]);
  }
  for (const body of ["<versions><version>9.5.3", "x".repeat(1_048_577)]) {
    await assert.rejects(checkGradlePluginUpdates(files("9.5.3"), { fetchImpl: async () => new Response(body) }), { reason: GradleUpdateReason.INVALID_METADATA });
  }
  await assert.rejects(checkGradlePluginUpdates(files("9.5.3"), {
    fetchImpl: async () => new Response(new Uint8Array([0xff])),
  }), { reason: GradleUpdateReason.INVALID_METADATA });
});

test("retries rate limits and interrupted metadata requests on the original registry", async () => {
  const urls = [];
  const backoffs = [];
  const fetchImpl = async (url) => {
    urls.push(url);
    if (urls.length === 1) return new Response("", { status: 429 });
    if (urls.length === 2) throw new TypeError();
    return new Response(metadata(["9.5.3"]));
  };
  assert.deepEqual(await checkGradlePluginUpdates(files("9.5.3"), {
    fetchImpl, pause: async (ms) => backoffs.push(ms),
  }), []);
  assert.equal(urls.length, 3);
  assert.equal(new Set(urls).size, 1);
  assert.deepEqual(backoffs, [1_000, 3_000]);
});

test("does not retry permanent HTTP errors or invalid successful responses", async () => {
  const pause = async () => assert.fail("permanent failures do not back off");
  await assert.rejects(checkGradlePluginUpdates(files("9.5.3"), {
    fetchImpl: async () => new Response("", { status: 404 }), pause,
  }), { reason: GradleUpdateReason.REGISTRY_UNAVAILABLE });
  await assert.rejects(checkGradlePluginUpdates(files("9.5.3"), {
    fetchImpl: async () => new Response("truncated"), pause,
  }), { reason: GradleUpdateReason.INVALID_METADATA });
});

const wrapper = (version) => `distributionUrl=https\\://services.gradle.org/distributions/gradle-${version}-bin.zip\ndistributionSha256Sum=${"a".repeat(64)}\n`;
const currentGradle = (version) => JSON.stringify({ version, current: true, snapshot: false });

test("checks the Gradle distribution independently of plugin versions", async () => {
  assert.equal(wrapperVersion(wrapper("9.9.3")), "9.9.3");
  assert.equal(wrapperVersion(wrapper("9.9.3").replaceAll("\n", "\r\n")), "9.9.3");
  const fetchImpl = async (url) => {
    assert.equal(url, "https://services.gradle.org/versions/current");
    return new Response(currentGradle("9.9.3"));
  };
  assert.deepEqual(await checkGradleWrapperUpdates(wrapper("9.9.3"), { fetchImpl }), []);
  assert.deepEqual(await checkGradleWrapperUpdates(wrapper("9.9.2"), { fetchImpl }), [{
    path: "packages/kotlin/gradle/wrapper/gradle-wrapper.properties", plugin: "Gradle", current: "9.9.2", latest: "9.9.3",
  }]);
  await assert.rejects(checkGradleWrapperUpdates(wrapper("9.9.4"), { fetchImpl }), { reason: GradleUpdateReason.REGISTRY_BEHIND });
});

test("requires a stable checksum-bound wrapper with unambiguous properties", () => {
  for (const source of ["", wrapper("9.9.3-rc-1"), wrapper("9.9.3").replace("-bin.zip", "-all.zip"),
    wrapper("9.9.3").replace("services.gradle.org", "untrusted.invalid"),
    wrapper("9.9.3").replace("a".repeat(64), "bad"),
    wrapper("9.9.3") + "distributionSha256Sum=bad\n",
    wrapper("9.9.3") + "distributionUrl=\n",
    wrapper("9.9.3") + " distributionUrl=another\n",
    wrapper("9.9.3").replace("distributionUrl", "distribution\\u0055rl"),
    "x".repeat(1_048_577)]) {
    assert.throws(() => wrapperVersion(source), { reason: GradleUpdateReason.INVALID_WRAPPER });
  }
});

test("rejects malformed, prerelease, stale-channel or unavailable Gradle metadata", async () => {
  for (const body of ["", "[]", "null", currentGradle("10.0.0-rc-1"),
    JSON.stringify({ version: "9.9.3", current: false, snapshot: false }),
    JSON.stringify({ version: "9.9.3", current: true, snapshot: true })]) {
    await assert.rejects(checkGradleWrapperUpdates(wrapper("9.9.3"), { fetchImpl: async () => new Response(body) }), {
      reason: GradleUpdateReason.INVALID_METADATA,
    });
  }
  await assert.rejects(checkGradleWrapperUpdates(wrapper("9.9.3"), {
    fetchImpl: async () => new Response("", { status: 503 }), pause: async () => {},
  }), {
    reason: GradleUpdateReason.REGISTRY_UNAVAILABLE,
  });
});
