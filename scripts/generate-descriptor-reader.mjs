// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { createRequire } from "node:module";
import { constants, lstatSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const load = createRequire(import.meta.url);
const output = new URL("./generate-descriptor-input.mjs", import.meta.url);

// Native generation uses the checked-in reader. The TypeScript lane
// reproduces it from the locked standard descriptor before accepting drift.
export function readDescriptor(source) {
  return load("./generate-descriptor-input.mjs").decodeDescriptor(source);
}

export function readPreset(message, source) {
  return load("./generate-descriptor-input.mjs").decodePreset(message, source);
}

export function descriptorReader() {
  const sdk = createRequire(new URL("../packages/ts/package.json", import.meta.url));
  const { FileDescriptorSetSchema } = sdk("@bufbuild/protobuf/wkt");
  const { ScalarType } = sdk("@bufbuild/protobuf");
  const scalars = new Map([
    [ScalarType.STRING, "text"], [ScalarType.BYTES, "text"], [ScalarType.BOOL, "boolean"],
    [ScalarType.INT32, "int32"], [ScalarType.DOUBLE, "decimal"],
    [ScalarType.UINT64, "unsigned"], [ScalarType.INT64, "signed"],
  ]);
  const messages = new Map();
  function visit(message) {
    if (messages.has(message)) return messages.get(message);
    const id = messages.size;
    messages.set(message, id);
    for (const field of message.fields) if (field.message) visit(field.message);
    return id;
  }
  visit(FileDescriptorSetSchema);
  function member(field) {
    const list = field.fieldKind === "list";
    const kind = list ? field.listKind : field.fieldKind;
    let check;
    if (kind === "message") check = `nested(${messages.get(field.message)})`;
    if (kind === "enum") check = "text";
    if (kind === "scalar") check = scalars.get(field.scalar);
    if (!check || !/^[a-z][A-Za-z0-9]*$/u.test(field.jsonName)) throw new TypeError("unsupported descriptor field");
    return `    ${field.jsonName}: ${list ? "list(" + check + ")" : check},`;
  }
  const records = Array.from(messages, ([message, id]) => {
    const body = message.fields.map(member).join("\n");
    const extensions = message.proto.extensionRange.length > 0;
    return `  // ${id} ${message.typeName}\n  record(${extensions}, {\n${body}\n  }),`;
  }).join("\n");
  const header = readFileSync(new URL(import.meta.url), "utf8").split(/\r?\n/u).slice(0, 3).join("\n");
  return `${header}

// Generated from google.protobuf.FileDescriptorSet and jose.proto by generate-descriptor-reader.mjs.
// Buf resolves extensions. The consuming generators check each custom option.
const text = value => typeof value === "string";
const boolean = value => typeof value === "boolean";
const int32 = value => Number.isInteger(value) && value >= -2147483648 && value <= 2147483647;
const decimal = value => Number.isFinite(value) || ["NaN", "Infinity", "-Infinity"].includes(value);
const unsigned = value => text(value) && /^[0-9]{1,20}$/u.test(value) && BigInt(value) <= 18446744073709551615n;
const signed = value => text(value) && /^-?[0-9]{1,19}$/u.test(value) &&
  BigInt(value) >= -9223372036854775808n && BigInt(value) <= 9223372036854775807n;
const list = check => (items, depth) => Array.isArray(items) && items.every(item => check(item, depth));
const nested = id => (item, depth) => records[id](item, depth + 1);

function record(extensions, fields) {
  return (value, depth) => {
    if (depth > 128 || value === null || typeof value !== "object" || Array.isArray(value)) return false;
    for (const [key, item] of Object.entries(value)) {
      if (extensions && /^\\[(?:[A-Za-z_][A-Za-z_0-9]*\\.)*[A-Za-z_][A-Za-z_0-9]*\\]$/u.test(key)) continue;
      if (!Object.hasOwn(fields, key) || !fields[key](item, depth)) return false;
    }
    return true;
  };
}

const records = [
${records}
];

export function decodeDescriptor(source) {
  const input = typeof source === "string" ? source : new TextDecoder("utf-8", { fatal: true }).decode(source);
  const value = JSON.parse(input);
  if (!records[0](value, 0) || !value.file?.length) throw new TypeError("invalid Buf descriptor set");
  return value;
}

${presetReaders(sdk, ScalarType)}
`;
}

export function writeDescriptorReader() {
  const directory = new URL(".", output);
  if (!lstatSync(directory).isDirectory()) throw new TypeError("invalid descriptor directory");
  const info = lstatSync(output, { throwIfNoEntry: false });
  if (info && (!info.isFile() || info.nlink !== 1)) throw new TypeError("invalid descriptor output");
  writeFileSync(output, descriptorReader(), {
    flag: constants.O_WRONLY | constants.O_TRUNC | constants.O_CREAT | constants.O_NOFOLLOW,
  });
}

// Read the descriptor embedded by the pinned TypeScript plugin as data.
// Executing an SDK module would run repository code during generation.
function presetReaders(sdk, scalar) {
  const { fileDesc } = sdk("@bufbuild/protobuf/codegenv2");
  const source = readFileSync(new URL("../packages/ts/src/proto/generated/reallyme/jose/v1/jose_pb.ts", import.meta.url), "utf8");
  const descriptors = [...source.matchAll(/^  fileDesc\("([A-Za-z0-9+/=]+)"\);$/gmu)];
  if (descriptors.length !== 1) throw new TypeError("ambiguous JOSE descriptor");
  const file = fileDesc(descriptors[0][1]);
  if (file.proto.package !== "reallyme.jose.v1") throw new TypeError("invalid JOSE descriptor");
  const contract = readFileSync(new URL("../crates/proto/proto/reallyme/jose/v1/jose.proto", import.meta.url), "utf8");
  const names = new Set([...contract.matchAll(/^\/\/ Contract preset: (\w+) /gmu)].map(match => match[1]));
  function fieldCheck(field) {
    const kind = field.listKind ?? field.fieldKind;
    if (kind === "scalar") {
      if (field.scalar === scalar.STRING) return "text";
      if (field.scalar === scalar.BOOL) return "boolean";
      if (field.scalar === scalar.UINT64) return "canonicalUnsigned";
    }
    if (kind === "enum") {
      const members = field.enum.values.map(value => value.name);
      if (!members.length || members.some(name => !/^[A-Z][A-Z_0-9]*$/u.test(name))) {
        throw new TypeError("invalid policy enumeration");
      }
      return `value => ["${members.join('", "')}"].includes(value)`;
    }
    // Nested policy restrictions cannot be ignored by the native defaults.
    if (kind === "message") return "emptyPolicy";
    throw new TypeError("unsupported policy field");
  }
  const bindings = [...names].map(name => {
    const message = file.messages.find(item => item.name === name);
    if (!/^[A-Z][a-zA-Z0-9]*$/u.test(name) || !message?.fields.length) throw new TypeError("unknown policy message");
    const fields = message.fields.map(field => {
      if (!/^[a-z][a-zA-Z0-9]*$/u.test(field.jsonName)) throw new TypeError("invalid policy field");
      const check = fieldCheck(field);
      return `  ${field.jsonName}: ${field.fieldKind === "list" ? "list(" + check + ")" : check},`;
    });
    return `policies.set("${name}", required({\n${fields.join("\n")}\n}));`;
  });
  return `const canonicalUnsigned = value => unsigned(value) && String(BigInt(value)) === value;
const required = fields => {
  const valid = record(false, fields);
  return value => valid(value, 0) && Object.keys(value).length === Object.keys(fields).length;
};
const emptyPolicy = required({});
const policies = new Map();
${bindings.join("\n")}

export function decodePreset(message, source) {
  const validate = policies.get(message);
  const value = JSON.parse(source);
  if (!validate?.(value) || JSON.stringify(value) !== source) throw new TypeError("invalid policy preset");
  return value;
}`;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) writeDescriptorReader();
