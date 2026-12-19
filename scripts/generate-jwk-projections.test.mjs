// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import test from "node:test";
import { jwkProjections } from "./generate-jwk-projections.mjs";

function descriptors(...paths) {
  return JSON.parse(execFileSync("buf", [
    "build", ...paths, "--exclude-source-info", "--as-file-descriptor-set", "-o", "-#format=json",
  ], { cwd: new URL("../", import.meta.url), encoding: "utf8" }));
}

const transport = descriptors();
const protocol = descriptors("contracts");
const fields = (document, name) => document.file.flatMap(file => file.messageType)
  .find(message => message.name === name).field;

test("AKP projections require exact JOSE names and private key redaction", () => {
  for (const [message, name, patch] of [
    ["JwkMembers", "public_key", { jsonName: "publicKey" }],
    ["JwkKeyTypes", "akp", { jsonName: "akp" }],
    ["PrivateJwkMembers", "priv", { options: {} }],
    ["CompactJwsHeader", "alg", { jsonName: "algorithm" }],
  ]) {
    const changed = structuredClone(protocol);
    Object.assign(fields(changed, message).find(field => field.name === name), patch);
    assert.throws(() => jwkProjections(transport, changed, ""), TypeError);
  }
});

test("thumbprint generation rejects unknown fields and missing key families", () => {
  const changed = structuredClone(transport);
  fields(changed, "JoseJwkThumbprintAkpMembers")[0].name = "unknown";
  assert.throws(() => jwkProjections(changed, protocol, ""), TypeError);
  const missing = structuredClone(transport);
  fields(missing, "JoseJwkThumbprintSha256Request").pop();
  assert.throws(() => jwkProjections(missing, protocol, ""), TypeError);
});
