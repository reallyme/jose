// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const scripts = fileURLToPath(new URL("..", import.meta.url));
const executable = (path, source) => writeFileSync(path, source, { mode: 0o700 });

const swiftCloneError = "error: 'crypto': Failed to clone repository https://github.com/reallyme/crypto.git:\n"
  + "fatal: expected flush after ref listing\n";

function resolveSwiftFixture(t, { failures, diagnostic }) {
  const root = mkdtempSync(join(tmpdir(), "jose-swift-resolve-test-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const calls = join(root, "calls");
  const delays = join(root, "delays");
  const header = readFileSync(fileURLToPath(import.meta.url), "utf8").split("\n").slice(0, 3).join("\n");
  executable(join(root, "swift"), `#!/usr/bin/env node
${header}
const fs = require("node:fs");
const calls = process.env.SWIFT_FIXTURE_CALLS;
const attempts = fs.existsSync(calls) ? fs.readFileSync(calls, "utf8").trimEnd().split("\\n").length : 0;
fs.appendFileSync(calls, JSON.stringify(process.argv.slice(2)) + "\\n");
if (attempts < ${failures}) {
  process.stderr.write(${JSON.stringify(diagnostic)});
  process.exit(17);
}
`);
  executable(join(root, "sleep"), `#!/bin/sh\nprintf '%s\\n' "$1" >> "$SWIFT_FIXTURE_DELAYS"\n`);
  const args = ["--package-path", join(root, "package with spaces")];
  const result = spawnSync("bash", [join(scripts, "resolve_swift_dependencies.sh"), ...args], {
    encoding: "utf8", timeout: 15_000,
    env: { ...process.env, PATH: `${root}${delimiter}${process.env.PATH ?? ""}`,
      SWIFT_FIXTURE_CALLS: calls, SWIFT_FIXTURE_DELAYS: delays },
  });
  const invocations = readFileSync(calls, "utf8").trim().split("\n").map((line) => JSON.parse(line));
  for (const invocation of invocations) {
    assert.deepEqual(invocation, ["package", "resolve", "--force-resolved-versions", ...args]);
  }
  return { result, attempts: invocations.length, delays: existsSync(delays) ? readFileSync(delays, "utf8") : "" };
}

test("locked Swift dependency resolution retries interrupted public clones", (t) => {
  const outcome = resolveSwiftFixture(t, { failures: 2, diagnostic: swiftCloneError });
  assert.equal(outcome.result.status, 0, outcome.result.stderr);
  assert.equal(outcome.attempts, 3);
  assert.equal(outcome.delays, "15\n30\n");
});

test("Swift dependency resolution preserves the failure after exhausting retries", (t) => {
  const outcome = resolveSwiftFixture(t, { failures: 4, diagnostic: swiftCloneError });
  assert.equal(outcome.result.status, 17);
  assert.equal(outcome.attempts, 3);
  assert.equal(outcome.delays, "15\n30\n");
});

test("Swift dependency resolution leaves lockfile, authentication and other-host failures visible", (t) => {
  for (const diagnostic of ["error: Package.resolved is out of date\n",
    swiftCloneError.replace("expected flush after ref listing", "Authentication failed"),
    swiftCloneError.replace("github.com", "example.invalid")]) {
    const outcome = resolveSwiftFixture(t, { failures: 4, diagnostic });
    assert.equal(outcome.result.status, 17);
    assert.equal(outcome.attempts, 1);
    assert.equal(outcome.delays, "");
  }
});

test("Swift runtime tests remain on their supported Darwin lane", () => {
  const root = mkdtempSync(join(tmpdir(), "jose-swift-platform-test-"));
  try {
    const bin = join(root, "bin");
    const unexpectedCall = join(root, "unexpected-call");
    mkdirSync(bin);
    executable(join(bin, "uname"), "#!/bin/sh\necho Linux\n");
    for (const command of ["cargo", "swift"]) {
      executable(
        join(bin, command),
        `#!/bin/sh\ntouch "${unexpectedCall}"\nexit 77\n`,
      );
    }
    const result = spawnSync("bash", [join(scripts, "test_swift_source_tree.sh")], {
      encoding: "utf8",
      env: { ...process.env, PATH: `${bin}${delimiter}${process.env.PATH ?? ""}` },
    });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(existsSync(unexpectedCall), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("sanitizer runs cannot inherit flags that override their instrumentation", () => {
  const root = mkdtempSync(join(tmpdir(), "jose-sanitizer-test-"));
  try {
    const log = join(root, "calls.jsonl");
    executable(join(root, "cargo"), `#!/usr/bin/env node
const fs = require("node:fs");
fs.appendFileSync(process.env.TEST_CALL_LOG, JSON.stringify({
  flags: process.env.RUSTFLAGS,
  encoded: process.env.CARGO_ENCODED_RUSTFLAGS,
  args: process.argv.slice(2),
}) + "\\n");
`);
    const result = spawnSync("bash", [join(scripts, "test_native_sanitizers.sh")], {
      encoding: "utf8",
      env: {
        ...process.env,
        PATH: `${root}${delimiter}${process.env.PATH ?? ""}`,
        TEST_CALL_LOG: log,
        REALLYME_JOSE_SANITIZER_TARGET: "aarch64-apple-darwin",
        CARGO_ENCODED_RUSTFLAGS: "-Copt-level=0",
      },
    });
    assert.equal(result.status, 0, result.stderr);
    const calls = readFileSync(log, "utf8").trim().split("\n").map(JSON.parse);
    assert.equal(calls.length, 2);
    assert.equal(calls[0].flags, "-Zsanitizer=address");
    assert.equal(calls[1].flags, "-Zub-checks=yes -Zextra-const-ub-checks=yes");
    for (const call of calls) {
      assert.equal(call.encoded, undefined);
      assert.ok(call.args.includes("--locked"));
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

for (const script of ["build_kotlin_native_resource.sh", "build_android_native_resources.sh", "build_swift_xcframework.sh"]) {
  test(`${script} builds its own repository when invoked from another directory`, () => {
    const root = mkdtempSync(join(tmpdir(), "jose-build-test-"));
    try {
      const checkout = join(root, "checkout");
      const scriptDirectory = join(checkout, "scripts");
      const bin = join(root, "bin");
      const ndk = join(root, "ndk");
      const log = join(root, "cargo-cwd");
      mkdirSync(scriptDirectory, { recursive: true });
      mkdirSync(bin);
      mkdirSync(join(ndk, "toolchains/llvm/prebuilt/darwin-x86_64/bin"), { recursive: true });
      mkdirSync(join(checkout, "crates/ffi/include"), { recursive: true });
      writeFileSync(join(checkout, "crates/ffi/include/reallyme_jose.h"), "/* fixture */\n");
      copyFileSync(join(scripts, script), join(scriptDirectory, script));
      executable(join(bin, "uname"), '#!/bin/sh\nif [ "$1" = -s ]; then echo Darwin; else echo arm64; fi\n');
      for (const command of ["rustup", "xcodebuild", "lipo", "swift", "zip"]) {
        executable(join(bin, command), "#!/bin/sh\nexit 0\n");
      }
      // Stop at the build boundary: no real compilation, download, or packaging.
      executable(join(bin, "cargo"), '#!/bin/sh\npwd -P > "$TEST_CALL_LOG"\nexit 77\n');
      const result = spawnSync("bash", [join(scriptDirectory, script)], {
        cwd: root,
        encoding: "utf8",
        env: { ...process.env, PATH: `${bin}${delimiter}${process.env.PATH ?? ""}`, ANDROID_NDK_HOME: ndk, TEST_CALL_LOG: log },
      });
      assert.equal(result.status, 77, result.stderr);
      assert.equal(readFileSync(log, "utf8").trim(), realpathSync(checkout));
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
}

test("Android AVD failure uses private logs and removes its temporary directory", () => {
  const root = mkdtempSync(join(tmpdir(), "jose-android-test-"));
  try {
    const checkout = join(root, "checkout");
    const scriptDirectory = join(checkout, "scripts");
    const kotlinDirectory = join(checkout, "packages/kotlin");
    const scratch = join(root, "scratch");
    const observed = join(root, "observed.json");
    mkdirSync(scriptDirectory, { recursive: true });
    mkdirSync(kotlinDirectory, { recursive: true });
    mkdirSync(scratch);
    copyFileSync(
      join(scripts, "test_android_consumer_r8_runtime.sh"),
      join(scriptDirectory, "test_android_consumer_r8_runtime.sh"),
    );
    for (const path of [
      join(scriptDirectory, "build_android_native_resources.sh"),
      join(kotlinDirectory, "gradlew"),
    ]) {
      executable(path, "#!/bin/sh\nexit 0\n");
    }
    executable(
      join(scriptDirectory, "write_native_manifest.mjs"),
      "#!/usr/bin/env node\nprocess.exit(0);\n",
    );
    const stub = join(root, "stub");
    executable(stub, "#!/bin/sh\nexit 0\n");
    const avdmanager = join(root, "avdmanager");
    executable(avdmanager, `#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const entries = fs.readdirSync(process.env.TMPDIR).map(name => {
  const directory = path.join(process.env.TMPDIR, name);
  return { mode: fs.statSync(directory).mode & 0o777, files: fs.readdirSync(directory) };
});
fs.writeFileSync(process.env.TEST_OBSERVED, JSON.stringify(entries));
process.stdout.write("AVD fixture failure\\n");
process.exit(77);
`);
    const result = spawnSync("bash", [join(scriptDirectory, "test_android_consumer_r8_runtime.sh")], {
      encoding: "utf8",
      env: {
        ...process.env,
        TMPDIR: scratch,
        TEST_OBSERVED: observed,
        ADB: stub,
        EMULATOR: stub,
        SDKMANAGER: stub,
        AVDMANAGER: avdmanager,
        ANDROID_NDK_HOME: root,
        ANDROID_AVD_HOME: join(root, "avd"),
        REALLYME_JOSE_ANDROID_AVD: "test-fixture",
      },
      timeout: 10_000,
    });
    assert.equal(result.status, 77, result.stderr);
    assert.deepEqual(JSON.parse(readFileSync(observed, "utf8")), [{ mode: 0o700, files: ["avdmanager.log"] }]);
    assert.deepEqual(readdirSync(scratch), []);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("Android runtime gate builds before emulator startup and waits for package services", () => {
  const source = readFileSync(join(scripts, "test_android_consumer_r8_runtime.sh"), "utf8");
  const buildOffset = source.indexOf(":consumer-r8-runtime:assembleRelease");
  const emulatorOffset = source.indexOf('        -avd "$AVD_NAME"');
  const packageServiceOffset = source.indexOf("shell service check package");
  const installOffset = source.indexOf('"$ADB" install -r "$APK_PATH"');

  assert.ok(buildOffset >= 0);
  assert.ok(emulatorOffset > buildOffset);
  assert.ok(packageServiceOffset > emulatorOffset);
  assert.ok(installOffset > packageServiceOffset);
});


test("CI installs only after framework stability", () => {
  const source = readFileSync(join(scripts, "run-android-emulator.sh"), "utf8");
  const stability = source.indexOf('node scripts/wait-android-services.mjs "$ANDROID_SERIAL"');
  const install = source.indexOf('node "$helper" install');
  assert.ok(stability >= 0 && install > stability);
  assert.ok(source.includes('page_size" != 16384'));
});


for (const target of ["android-37.0", "android-0", "android-37"]) {
  test(`Android preparation validates the generated AVD target: ${target}`, () => {
    const root = mkdtempSync(join(tmpdir(), "jose-avd-target-test-"));
    try {
      const checkout = join(root, "checkout");
      const sdk = join(root, "sdk");
      const avdHome = join(root, "avd");
      const bin = join(root, "bin");
      for (const directory of ["scripts", "packages/kotlin-android/consumer-r8-runtime/build/outputs/apk/release"]) {
        mkdirSync(join(checkout, directory), { recursive: true });
      }
      mkdirSync(join(sdk, "cmdline-tools/23.0/bin"), { recursive: true });
      mkdirSync(bin);
      mkdirSync(join(root, "repository"));
      for (const script of ["prepare-android-runtime.sh", "with_maven_download_retries.sh"]) {
        copyFileSync(join(scripts, script), join(checkout, "scripts", script));
      }
      writeFileSync(join(checkout, "packages/kotlin-android/build.gradle.kts"), 'version = "0.6.0"\n');
      writeFileSync(join(checkout, "packages/kotlin-android/consumer-r8-runtime/build/outputs/apk/release/consumer-r8-runtime-release.apk"), "fixture");
      executable(join(checkout, "packages/kotlin-android/gradlew"), "#!/bin/sh\nexit 0\n");
      executable(join(bin, "node"), "#!/bin/sh\nexit 0\n");
      executable(join(sdk, "cmdline-tools/23.0/bin/android"), `#!/bin/sh
printf '%s\\n' "$*" >> "$TEST_SDK_CALLS"
`);
      executable(join(sdk, "cmdline-tools/23.0/bin/avdmanager"), `#!/bin/sh
cat >/dev/null
printf 'target=%s\\n' "$TEST_TARGET" > "$ANDROID_AVD_HOME/runtime.ini"
`);
      const result = spawnSync("/bin/bash", [join(checkout, "scripts/prepare-android-runtime.sh"), join(root, "runtime.apk"), "runtime", join(root, "repository")], {
        encoding: "utf8", timeout: 10_000,
        env: { ...process.env, PATH: `${bin}${delimiter}${process.env.PATH ?? ""}`, ANDROID_HOME: sdk, ANDROID_AVD_HOME: avdHome, TEST_TARGET: target, TEST_SDK_CALLS: join(root, "sdk-calls") },
      });
      assert.equal(result.status, target === "android-37.0" ? 0 : 1, result.stderr);
      const calls = readFileSync(join(root, "sdk-calls"), "utf8").trim().split("\n");
      assert.equal(calls.length, 3);
      assert.ok(calls.every((call) => call.startsWith(`--sdk=${sdk} --no-metrics sdk install `)));
      assert.ok(calls[2].endsWith("system-images/android-37.0/google_apis_ps16k/x86_64"));
      if (target !== "android-37.0") assert.match(result.stderr, /AVD target does not match/u);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
}
