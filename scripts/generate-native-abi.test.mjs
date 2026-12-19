// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { nativeAbi } from "./generate-native-abi.mjs";

const read = path => readFileSync(new URL("../" + path, import.meta.url), "utf8");
const schema = read("crates/proto/proto/reallyme/jose/v1/jose.proto");
const header = read("crates/ffi/include/reallyme_jose.h");
const kotlin = read("packages/kotlin/src/main/kotlin/me/really/jose/ReallyMeJoseNative.kt");

test("each native declaration produces a compiler-checked assignment", () => {
  const outputs = nativeAbi(schema, "", header, kotlin);
  assert.equal(outputs.size, 2);
  const assignments = [...outputs.values()].join("\n").match(/^const _: /gmu);
  assert.equal(assignments?.length, schema.match(/^\/\/ ABI /gmu)?.length);
});

test("reject displaced, ambiguous and unsupported ABI declarations", () => {
  for (const change of [
    schema.replace("// ABI operation:", "// ABI unknown:"),
    schema.replace("rm_jose_max_request_bytes", "rm_jose_abi_version"),
    schema.replace("js_name = executeOperationJson", "js_name = executeOperation"),
    schema.replace("JOSE_NATIVE_ABI_VERSION_V1 = 1;", "JOSE_NATIVE_ABI_VERSION_V1 = 2;"),
    schema + "\n// ABI operation: pub fn extra() -> u32\n",
  ]) assert.throws(() => nativeAbi(change, "", header, kotlin), TypeError);
});

test("reject C mutability, version, status width and export drift", () => {
  for (const change of [
    header.replace("const uint8_t *request_ptr", "uint8_t *request_ptr"),
    header.replace("UINT32_C(1)", "UINT32_C(2)"),
    header.replace("typedef int32_t", "typedef int64_t"),
    header.replace("rm_jose_abi_version", "rm_jose_unexpected"),
    header + "\n  int rm_jose_extra(void);\n",
  ]) assert.throws(() => nativeAbi(schema, "", change, kotlin), TypeError);
});

test("reject mismatched JNI owner, parameter, method and return type", () => {
  for (const change of [
    kotlin.replace("internal object ReallyMeJoseNative", "internal object Wrong"),
    kotlin.replace("request: ByteArray", "request: IntArray"),
    kotlin.replace("probeNative()", "otherNative()"),
    kotlin.replace("probeNative(): Int", "probeNative(): Long"),
  ]) assert.throws(() => nativeAbi(schema, "", header, change), TypeError);
});
