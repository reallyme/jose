// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

const text = value => typeof value === "string";
const boolean = value => typeof value === "boolean";
const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
const entry = [
  { key: "id", check: text, required: true },
  { key: "format", check: text, required: true },
  { key: "alg", check: text, required: true },
  { key: "enc", check: text, required: false },
  { key: "compact", check: text, required: true },
  { key: "public_key_hex", check: text, required: false },
  { key: "payload_utf8", check: text, required: false },
  { key: "verification_jwk", check: object, required: false },
  { key: "expected_claims_json", check: object, required: false },
  { key: "protected_header", check: object, required: false },
  { key: "expected_plaintext_json", check: object, required: false },
  { key: "derived_cek_hex", check: text, required: false },
  { key: "source", check: text, required: true },
  { key: "expected_valid", check: boolean, required: false },
  { key: "plaintext_json_utf8", check: text, required: false },
  { key: "recipient_private_key_hex", check: text, required: false },
  { key: "recipient_public_key_sec1_hex", check: text, required: false },
];
const cases = values => Array.isArray(values) && values.length > 0 && values.every(value => valid(value, entry));
const suite = [
  { key: "schema", check: text, required: true },
  { key: "suite", check: text, required: true },
  { key: "cases", check: cases, required: true },
  { key: "source", check: text, required: true },
  { key: "note", check: text, required: true },
];

function valid(value, fields) {
  return object(value) && Object.keys(value).every(key => fields.some(field => field.key === key)) &&
    fields.every(({ key, check, required }) => Object.hasOwn(value, key) ? check(value[key]) : !required);
}

export function encodeDocument(value) {
  if (!object(value)) throw new TypeError("invalid fixture document");
  return JSON.stringify(value);
}

export function encodePanva(value) {
  if (!valid(value, suite)) throw new TypeError("invalid interoperability fixture");
  const encoded = JSON.stringify(value, null, 2);
  if (!valid(JSON.parse(encoded), suite)) throw new TypeError("invalid encoded fixture");
  return encoded + "\n";
}
