// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";
import { protocolReaders } from "./generate-protocol-readers.mjs";
import { sdkModels } from "./generate-sdk-models.mjs";

const root = new URL("../", import.meta.url);
const schema = readFileSync(new URL("crates/proto/proto/reallyme/jose/v1/jose.proto", root), "utf8");
function descriptors(...paths) {
  return JSON.parse(execFileSync("buf", ["build", ...paths, "--exclude-source-info",
    "--as-file-descriptor-set", "-o", "-#format=json"], {cwd:root, encoding:"utf8"}));
}
const transport = descriptors();
const protocol = descriptors("contracts");
function fields(document, name) {
  return document.file.flatMap(file => file.messageType ?? []).find(item => item.name === name).field;
}

test("every protected profile classifies embedded key sources", () => {
  for (const policy of ["UnsupportedJwsMembers", "UnsupportedJweMembers", "UnsupportedUnsignedJwtMembers"]) {
    const altered = structuredClone(protocol);
    const members = fields(altered, policy);
    members.splice(members.findIndex(field => field.name === "jwk"), 1);
    assert.throws(() => protocolReaders(altered, transport, ""), TypeError);
  }
});

test("protected member readers reject duplicate spellings and unknown field shapes", () => {
  for (const mutation of [{ jsonName:"crit" }, { type:"TYPE_BYTES" }, { label:"LABEL_REPEATED" }]) {
    const altered = structuredClone(protocol);
    Object.assign(fields(altered, "UnsupportedJwsMembers")[0], mutation);
    assert.throws(() => protocolReaders(altered, transport, ""), TypeError);
  }
});

test("SDK option declarations and runtime validation share the same descriptor", () => {
  const altered = structuredClone(transport);
  const payload = fields(altered, "JoseJwsSignRequest").find(field => field.name === "payload");
  payload.name = "message_bytes";
  const models = sdkModels(altered, "", schema);
  assert.match(models.get("packages/ts/src/sdk-models.ts"), /messageBytes: Uint8Array;/u);
  assert.match(models.get("packages/ts/src/facade-shapes.ts"), /messageBytes: true,/u);
  payload.type = "TYPE_GROUP";
  assert.throws(() => sdkModels(altered, "", schema), TypeError);
});

test("SDK signer and WASM adapters fail closed on incompatible schema changes", () => {
  const altered = structuredClone(transport);
  fields(altered, "JoseExternalSignatureCompleteRequest").find(field => field.name === "signature").type = "TYPE_STRING";
  assert.throws(() => sdkModels(altered, "", schema), TypeError);
  assert.throws(() => sdkModels(transport, "", schema.replace("executeOperationJson = protojson", "executeOperation = protobuf")), TypeError);
});
