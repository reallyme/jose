// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { policyPresets } from "./generate-policy-presets.mjs";

const schema = readFileSync(new URL("../crates/proto/proto/reallyme/jose/v1/jose.proto", import.meta.url), "utf8");

test("native policy presets reject ambiguous bindings and unimplemented restrictions", () => {
  for (const [before, after] of [
    ['"headerPolicy":{}', '"headerPolicy":{"requireKid":true}'],
    ['"headerPolicy":{}', '"headerPolicy":{},"allowedCompressionAlgorithms":[]'],
    ['"requireExp":true', '"requireExp":false,"requireExp":true'],
    ['"requireExp":true', '"requireExp":false'],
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
