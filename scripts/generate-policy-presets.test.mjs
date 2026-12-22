// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { postQuantumSignatures } from "./generate-contract-values.mjs";
import { policyPresets } from "./generate-policy-presets.mjs";

const schema = readFileSync(new URL("../crates/proto/proto/reallyme/jose/v1/jose.proto", import.meta.url), "utf8");

test("native policy presets reject ambiguous bindings and unimplemented restrictions", () => {
  for (const [before, after] of [
    ['"headerPolicy":{}', '"headerPolicy":null'],
    ['"headerPolicy":{}', '"headerPolicy":[]'],
    ['"acceptedTypValues":["JWT"]', '"acceptedTypValues":"JWT"'],
    ['"acceptedTypValues":["JWT"]', '"acceptedTypValues":["JWT","JWT"]'],
    ['"typ":"JWT"', '"typ":"jwt"'],
    ["JOSE_JWE_HEADER_ALGORITHM_ECDH_ES\"", "UNKNOWN_ALGORITHM\""],
    ['"headerPolicy":{}', '"headerPolicy":{"requireKid":true}'],
    ['"headerPolicy":{}', '"headerPolicy":{},"allowedCompressionAlgorithms":[]'],
    ['"requireExp":true', '"requireExp":false,"requireExp":true'],
    ['"requireExp":true', '"requireExp":false'],
    ['"requireIat":false', '"requireIat":"false"'],
    ['"clockSkewSeconds":"60"', '"clockSkewSeconds":"060"'],
    ['"clockSkewSeconds":"60"', '"clockSkewSeconds":"18446744073709551616"'],
    ['"clockSkewSeconds":"60"', '"clockSkewSeconds":60'],
    ['"allowEmbeddedKeyHeader":false', '"allowEmbeddedKeyHeader":true'],
    ['"allowMissingTyp":false', '"allowMissingTyp":true'],
    ["JoseJwtHeaderEncodeOptions standard_jwt_encode", "JoseJwtHeaderValidationPolicy standard_jwt_encode"],
    ["strict_temporal =", "standard_jwt_header ="],
  ]) {
    const changed = schema.replace(before, after);
    assert.notEqual(changed, schema);
    assert.throws(() => policyPresets(changed, ""), TypeError);
  }
});

test("native and TypeScript defaults use the same validated temporal preset", () => {
  const changed = schema.replace('"requireIat":false', '"requireIat":true');
  assert.notEqual(changed, schema);
  const { temporalDefaults, files } = policyPresets(changed, "");
  assert.equal(temporalDefaults.requireIat, true);
  const rust = files.get("crates/jose/src/generated_contract/policy_defaults.rs");
  assert.match(rust, /Self::new\(\s*true,\s*false,\s*true,/u);
});

test("SDK labels must be single literal tokens bound to the corresponding selector", () => {
  const cases = postQuantumSignatures(schema);
  assert.ok(cases.some(item => item.label === "ML-DSA-44"));
  for (const label of ['ML-DSA-4"4', "ML-DSA-$value", "ML-DSA-44\\t", "ML-DSA-65"]) {
    const changed = schema.replace("label=ML-DSA-44;", "label=" + label + ";");
    assert.notEqual(changed, schema);
    assert.throws(() => postQuantumSignatures(changed), /invalid signature label binding/u);
  }
  for (const width of ["0", "33", "9007199254740992"]) {
    const changed = schema.replace(/(label=SLH-DSA-SHA2-128s;[^\n]*?public_key_bytes=)\d+/u, (_, prefix) => prefix + width);
    assert.notEqual(changed, schema);
    assert.throws(() => postQuantumSignatures(changed), /invalid signature width binding/u);
  }
});
