// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { swiftCleanup, swiftInPlaceCleanup } from "./generate-swift-cleanup.mjs";
import { schemaMessages } from "./read-proto-schema.mjs";

const schema = readFileSync(new URL("../crates/proto/proto/reallyme/jose/v1/jose.proto", import.meta.url), "utf8");
const header = "// Schema-derived cleanup.\n\n";
const source = (files, name) => files.get(`packages/swift/Sources/ReallyMeJOSE/${name}`);

test("every schema owner has exactly one cleanup overload within the source limit", () => {
  const files = swiftCleanup(schema, header);
  const inPlace = swiftInPlaceCleanup(schema);
  const owners = [];
  for (const content of files.values()) {
    assert.ok(content.split("\n").length <= 500);
    assert.ok(content.startsWith(header + "import ReallyMeJOSEProto\n\n"));
    for (const [, name] of content.matchAll(/^func clearSensitiveFields\(_ message: inout ReallyMeProto(\w+)\)/gmu)) owners.push(name);
  }
  assert.equal(new Set(owners).size, owners.length);
  const expected = schemaMessages(schema).map(({ name }) => name).sort();
  assert.deepEqual(owners.sort(), expected);
  assert.deepEqual([...inPlace.keys()].sort(), expected.map((name) => `ReallyMeProto${name}`).sort());
});

test("nested, repeated, optional, and multi-oneof owners are cleared in place before reset", () => {
  const synthetic = `
message JoseJwsResult {
  bytes payload = 1;
}
message JoseJwtRequest {
  optional JoseJwsResult input = 1;
  repeated JoseJwsResult receipts = 2;
  bytes private_key = 3;
  optional bytes apu = 4;
  repeated bytes certificates = 5;
}
message JoseOperationRequest {
  oneof operation {
    JoseJwtRequest jwt = 1;
    bytes raw_secret = 2;
    uint32 selector = 3;
  }
  oneof secondary {
    JoseJwsResult extra = 4;
  }
}
`;
  const files = swiftCleanup(synthetic, header);
  const methods = swiftInPlaceCleanup(synthetic);
  assert.match(source(files, "ClearJwsMemory.swift"), /message\.reallyMeClearSensitiveFields/u);
  const jws = methods.get("ReallyMeProtoJoseJwsResult");
  assert.match(jws, /clearData\(&self\.payload\)/u);
  const jwt = methods.get("ReallyMeProtoJoseJwtRequest");
  for (const cleanup of [
    "if var value = self._input {\n      self._input = nil\n      value.reallyMeClearSensitiveFields(clearData: clearData)\n    }",
    "for index in self.receipts.indices {\n      self.receipts[index].reallyMeClearSensitiveFields(clearData: clearData)\n    }",
    "clearData(&self.privateKey)",
    "if var value = self._apu {\n      self._apu = nil\n      clearData(&value)\n    }",
    "for index in self.certificates.indices {\n      clearData(&self.certificates[index])\n    }",
  ]) {
    assert.ok(jwt.includes(cleanup));
    assert.ok(jwt.indexOf(cleanup) < jwt.indexOf("self = Self()"));
  }
  const operation = methods.get("ReallyMeProtoJoseOperationRequest");
  assert.match(operation, /case \.jwt\(var value\)\?:\n      taken_operation = nil\n      value\.reallyMeClearSensitiveFields\(clearData: clearData\)/u);
  assert.match(operation, /case \.rawSecret\(var value\)\?:\n      taken_operation = nil\n      clearData\(&value\)/u);
  assert.match(operation, /case \.selector\?: break/u);
  assert.match(operation, /switch taken_secondary \{/u);
  assert.ok(operation.indexOf("switch taken_operation") < operation.indexOf("self = Self()"));
});

test("new shared message names retain cleanup instead of falling outside a family", () => {
  const files = swiftCleanup("message FutureOwner {\n  bytes secret = 1;\n}\n", header);
  const methods = swiftInPlaceCleanup("message FutureOwner {\n  bytes secret = 1;\n}\n");
  const shared = source(files, "ContractMemory.swift");
  assert.match(shared, /func clearSensitiveFields\(_ message: inout ReallyMeProtoFutureOwner\)/u);
  assert.match(shared, /message\.reallyMeClearSensitiveFields/u);
  assert.match(methods.get("ReallyMeProtoFutureOwner"), /clearData\(&self\.secret\)/u);
  assert.match(methods.get("ReallyMeProtoFutureOwner"), /self = Self\(\)/u);
  assert.throws(() => swiftCleanup("message Broken {", header), TypeError);
});

test("cleanup generation is deterministic and does not retain prior schema owners", () => {
  const first = swiftCleanup(schema, header);
  assert.deepEqual(swiftCleanup(schema, header), first);
  const next = swiftCleanup("message Replacement {\n  bytes secret = 1;\n}\n", header);
  assert.ok([...next.values()].every((content) => !content.includes("ReallyMeProtoJoseOperationRequest")));
  assert.deepEqual(swiftCleanup(schema, header), first);
});
