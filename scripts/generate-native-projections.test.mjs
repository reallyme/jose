// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";

import { nativeSelectors } from "./generate-native-selectors.mjs";
import { nativeProjections, protectedHeaders } from "./generate-native-projections.mjs";

test("JWT projection requires explicit redaction and stable protocol spelling", () => {
  const input = {
    file: [{
      package: "reallyme.jose.json.v1",
      messageType: ["SignedJwtHeader", "UnsignedJwtHeader"].map(name => ({
        name,
        field: [
          {name: "alg", jsonName: "alg", type: "TYPE_STRING", label: "LABEL_OPTIONAL"},
          {name: "typ", jsonName: "typ", type: "TYPE_STRING", label: "LABEL_OPTIONAL", options: {debugRedact: true}, proto3Optional: true},
        ],
      })),
    }],
  };
  const files = protectedHeaders(input, "");
  assert.equal(files.size, 2);
  for (const body of files.values()) {
    assert.match(body, /typ: Option<String>/u);
    assert.match(body, /const MEMBER_ALG/u);
    assert.match(body, /ZeroizeOnDrop/u);
  }
  for (const patch of [{options: {}}, {jsonName: "type"}, {label: "LABEL_REPEATED"}]) {
    const copy = structuredClone(input);
    Object.assign(copy.file[0].messageType[0].field[1], patch);
    assert.throws(() => protectedHeaders(copy, ""), TypeError);
  }
});

test("native projection rejects removed or conflicting schema contracts", () => {
  const schema = readFileSync(new URL("../crates/proto/proto/reallyme/jose/v1/jose.proto", import.meta.url), "utf8");
  assert.throws(() => nativeProjections(schema.replace("message JoseJwsTransportFrameRequest", "message Retired"), ""), TypeError);
  assert.throws(() => nativeProjections(schema.replace("message JoseJwsTransportFrameRequest {", "message JoseJwsTransportFrameRequest { reserved 99;"), ""), TypeError);
});

test("JWS selector generation binds protected bytes to the compact header schema", () => {
  const schema = readFileSync(new URL("../crates/proto/proto/reallyme/jose/v1/jose.proto", import.meta.url), "utf8");
  const field = { name: "alg", jsonName: "alg" };
  const document = { file: [{ messageType: [{ name: "CompactJwsHeader", field: [field] }] }] };
  const output = nativeSelectors(schema, "", document);
  const generated = output.get("crates/jose/src/generated_contract/jws_algorithm.rs");
  assert.ok(generated.includes('br#"{"alg":"ES256"}"#'));
  const injected = schema.replace("JwsAlgorithm.Es256; label=ES256", 'JwsAlgorithm.Es256; label=ES256"');
  assert.notEqual(injected, schema);
  assert.throws(() => nativeSelectors(injected, "", document), /invalid compact JWS algorithm label/u);
  field.jsonName = "renamed";
  assert.throws(() => nativeSelectors(schema, "", document), /missing compact JWS algorithm member/u);
});
