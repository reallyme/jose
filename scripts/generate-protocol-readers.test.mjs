// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  decodeGradleModule, decodeGradleRelease, decodeNativeManifest, encodeGradleUpdate, encodeNativeManifest, encodeProjectionInventory,
} from "./publication_contract/records.mjs";
import { publicationBindings, publicationSchema } from "./generate-publication-contract.mjs";
import { encodeDocument, encodePanva } from "../tools/panva-goldens/bindings/vector_contract.mjs";
import { vectorReader, vectorWriter } from "./generate-vector-reader.mjs";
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

test("the independent vector reader follows only its declared schema and rejects unsupported fields", () => {
  const expected = readFileSync(new URL("tools/vector-audit/src/vector_contract.rs", root), "utf8");
  assert.ok(expected.endsWith(vectorReader(protocol)));
  const document = structuredClone(protocol);
  const fixture = document.file.find(file => file.package === "reallyme.jose.vectors.v1");
  const rootField = fixture.messageType.find(message => message.name === "EmbeddedDocument").field[0];
  const invalid = structuredClone(document);
  const rootFields = invalid.file.find(file => file.package === fixture.package).messageType
    .find(message => message.name === "EmbeddedDocument").field;
  rootFields.push({ ...rootField, name: "extra" });
  assert.throws(() => vectorReader(invalid), /invalid transparent document/u);
  const field = fixture.messageType.find(message => message.name === "JwsCase").field[0];
  field.name = "fixture_id";
  assert.match(vectorReader(document), /fixture_id: String/u);
  field.type = "TYPE_BYTES";
  assert.throws(() => vectorReader(document), /unsupported vector field type/u);
  assert.throws(() => vectorReader({ file: [fixture, fixture] }), /expected one vector schema/u);
  assert.throws(() => vectorReader({ file: [] }), /expected one vector schema/u);
});

test("publication choices and the exact npm inventory must agree across both readers", () => {
  const source = readFileSync(new URL(publicationSchema, root));
  const bindings = publicationBindings(protocol, source, "");
  assert.equal(bindings.size, 4);
  for (const [path, body] of bindings) {
    assert.ok(readFileSync(new URL(path, root), "utf8").endsWith(body));
  }
  const modified = structuredClone(protocol);
  const policy = modified.file.find(file => "contracts/" + file.name === publicationSchema);
  const [, npm, swift] = policy.enumType[0].value;
  const key = "[reallyme.jose.publication.v1.npm_file]";
  const files = npm.options[key];
  for (const invalid of [[], [...files, files[0]], [".."], ["dist/../secret"], ["dist/*"],
    ["/absolute"], ["dist\\file"], ["dist//file"], ["dist/"], ['dist/inject"'], ["dist/a\nb"]]) {
    npm.options[key] = invalid;
    assert.throws(() => publicationBindings(modified, source, ""), /invalid npm publication inventory/u);
  }
  npm.options[key] = files;
  swift.options = npm.options;
  assert.throws(() => publicationBindings(modified, source, ""), /unexpected npm inventory/u);
  assert.throws(() => publicationBindings(protocol, Buffer.alloc(16_385), ""), /invalid publication schema/u);
});

test("privacy reports reject ambiguous reasons, incompatible fields and missing history projections", () => {
  const source = readFileSync(new URL(publicationSchema, root));
  const code = "[reallyme.jose.publication.v1.diagnostic_code]";
  for (const mutate of [
    file => { file.enumType[1].value[1].options[code] = file.enumType[1].value[2].options[code]; },
    file => { file.enumType[1].value[1].options[code] = 'privacy-"invalid'; },
    file => { file.messageType[0].field[1].type = "TYPE_INT32"; },
    file => { file.messageType[2].field[1].jsonName = "other"; },
    file => { delete file.messageType[2].field[1].options; },
  ]) {
    const modified = structuredClone(protocol);
    mutate(modified.file.find(file => "contracts/" + file.name === publicationSchema));
    assert.throws(() => publicationBindings(modified, source, ""), /diagnostic code|privacy report/u);
  }
});

test("advisory projections reject unknown types and invalid diagnostic codes", () => {
  const source = readFileSync(new URL(publicationSchema, root));
  for (const mutate of [
    file => { file.messageType.find(item => item.name === "AdvisoryRequest").field[0].typeName = ".other.Query"; },
    file => { file.messageType.find(item => item.name === "AdvisoryPackage").field[0].jsonName = "bad-name"; },
    file => { delete file.enumType.find(item => item.name === "AdvisoryReason").value[1].options; },
  ]) {
    const modified = structuredClone(protocol);
    mutate(modified.file.find(file => "contracts/" + file.name === publicationSchema));
    assert.throws(() => publicationBindings(modified, source, ""), /invalid advisory|invalid diagnostic code/u);
  }
});

test("duplicate reporting belongs only to opted-in transparent documents", () => {
  const document = structuredClone(protocol);
  const file = document.file.find(item => item.package === "reallyme.jose.vectors.v1");
  const option = `[${file.package}.report_duplicate_members]`;
  assert.match(vectorReader(document), /fn has_duplicate_members/u);
  delete file.messageType.find(item => item.name === "EmbeddedDocument").options[option];
  assert.doesNotMatch(vectorReader(document), /fn has_duplicate_members/u);
  file.messageType.find(item => item.name === "Manifest").options[option] = true;
  assert.throws(() => vectorReader(document), /duplicate reports require a transparent file/u);
});

test("the fixture writer reproduces the reviewed envelope and rejects missing or unexpected fields", () => {
  const source = readFileSync(new URL("vectors/panva-jose.json", root), "utf8");
  const suite = JSON.parse(source);
  const generated = readFileSync(new URL("tools/panva-goldens/bindings/vector_contract.mjs", root), "utf8");
  assert.ok(generated.endsWith(vectorWriter(protocol)));
  assert.equal(encodePanva(suite), source);
  const encrypted = suite.cases.find(item => item.format === "jwe-compact");
  assert.equal(encodeDocument(encrypted.expected_plaintext_json), encrypted.plaintext_json_utf8);
  for (const invalid of [
    { ...suite, cases: [] }, { ...suite, note: null }, { ...suite, extra: true },
    { ...suite, cases: [{ ...encrypted, expected_valid: "yes" }] },
    { ...suite, cases: [{ ...encrypted, compact: undefined }] },
    { ...suite, cases: Array(1) },
  ]) assert.throws(() => encodePanva(invalid), TypeError);
  assert.throws(() => encodeDocument(null), TypeError);
});

test("the native archive manifest is closed, canonical and byte compatible", () => {
  const library = { path: "linux/lib.so", sha256: "a".repeat(64), size: 4 };
  const value = { schemaVersion: 1, package: "reallyme-jose-native", commitSha: "c".repeat(40), entries: [library] };
  const source = encodeNativeManifest(value);
  assert.equal(source, JSON.stringify(value, null, 2) + "\n");
  assert.deepEqual(decodeNativeManifest(Buffer.from(source)), value);
  for (const invalid of [
    { ...value, extra: true }, { ...value, commitSha: undefined },
    { ...value, entries: [null] }, { ...value, entries: Array(1) },
    { ...value, entries: [{ ...library, extra: true }] },
    ...[-1, 1.5, 2 ** 32, "4"].map(size => ({ ...value, entries: [{ ...library, size }] })),
  ]) assert.throws(() => encodeNativeManifest(invalid), TypeError);
  const duplicate = source.replace("{", '{"schemaVersion":1,');
  assert.throws(() => decodeNativeManifest(Buffer.from(duplicate)), TypeError);
  assert.throws(() => decodeNativeManifest(Buffer.from([0xff])), TypeError);
});

test("Gradle metadata retains external fields and validates the consumed projection", () => {
  const release = { version: "9.9.3", current: true, snapshot: false, other: "detail" };
  assert.deepEqual(decodeGradleRelease(JSON.stringify(release)), release);
  assert.throws(() => decodeGradleRelease(JSON.stringify({ ...release, current: 1 })), TypeError);
  const component = { group: "me.really", module: "jose", version: "0.10.1" };
  const version = { strictly: "[1,2)", requires: "[1,2)" };
  const variant = { attributes: { "org.gradle.usage": "java-api" }, dependencies: [{ ...component, version }] };
  const bytes = value => Buffer.from(JSON.stringify(value));
  const metadata = { component, variants: [variant], formatVersion: "1.1" };
  assert.deepEqual(decodeGradleModule(bytes(metadata)), metadata);
  for (const invalid of [
    { dependencies: [null] }, { attributes: { "org.gradle.usage": 2 } },
    { dependencies: [{ ...component, version: { ...version, strictly: true } }] },
  ]) assert.throws(() => decodeGradleModule(bytes({ component, variants: [invalid] })), TypeError);
  const update = { path: "build.gradle.kts", plugin: "kotlin", current: "1", latest: "2" };
  assert.equal(encodeGradleUpdate(update), JSON.stringify(update));
  assert.throws(() => encodeGradleUpdate({ ...update, extra: true }), TypeError);
});

test("JVM bindings reject unknown records, unsafe keys and cyclic layouts", () => {
  const source = readFileSync(new URL(publicationSchema, root));
  for (const mutate of [
    file => file.messageType.push({ name: "Unbound" }),
    file => { file.messageType.find(item => item.name === "GradleUpdate").field[0].jsonName = "bad-key"; },
    file => {
      file.messageType.find(item => item.name === "NativeManifest").field[3].typeName =
        ".reallyme.jose.publication.v1.NativeManifest";
    },
  ]) {
    const document = structuredClone(protocol);
    mutate(document.file.find(file => "contracts/" + file.name === publicationSchema));
    assert.throws(() => publicationBindings(document, source, ""), /unreachable publication|invalid publication/u);
  }
});

test("Cargo projections reject unbound accessors and incompatible JSON representations", () => {
  const source = readFileSync(new URL(publicationSchema, root));
  for (const [name, key, option, value] of [
    ["RegistryMetadata", "vers", "cargo_member", "version.extra"],
    ["RegistryMetadata", "deps", "cargo_member", "dependencies"],
    ["RegistryMetadata", "name", "string_lists", true],
    ["RegistryDependency", "optional", "nullable_json", true],
  ]) {
    const document = structuredClone(protocol);
    const file = document.file.find(item => "contracts/" + item.name === publicationSchema);
    const field = file.messageType.find(item => item.name === name).field.find(item => item.name === key);
    field.options = { ...field.options, [`[${file.package}.${option}]`]: value };
    assert.throws(() => publicationBindings(document, source, ""), /invalid Cargo|invalid nullable|invalid string list/u);
  }
});

test("projection inventories preserve ordered path and digest pairs", () => {
  const sha256 = "a".repeat(64);
  const item = { path: "src/a.proto", sha256 };
  const record = { version: 1, inputs: [item], outputs: [{ ...item, path: "gen/a.rs" }] };
  assert.equal(encodeProjectionInventory(record), JSON.stringify({
    version: 1, inputs: [[item.path, sha256]], outputs: [["gen/a.rs", sha256]],
  }, null, 2) + "\n");
  for (const inputs of [[], [item, item], [item, { ...item, path: "a" }], [{ ...item, path: "../a" }],
    [{ ...item, sha256: "0" }], [{ ...item, extra: 1 }], [null], Array(1)]) {
    assert.throws(() => encodeProjectionInventory({ ...record, inputs }), TypeError);
  }
  assert.throws(() => encodeProjectionInventory({ ...record, version: 2 }), TypeError);
});
