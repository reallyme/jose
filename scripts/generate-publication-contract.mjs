// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { createHash } from "node:crypto";

const namespace = "reallyme.jose.publication.v1";
export const publicationSchema = "contracts/reallyme/jose/publication/v1/publication.proto";

// Validate before emitting either language. Only portable, literal package
// entries are supported, so a directory or pattern can never grant access.
function inventory(paths) {
  if (!Array.isArray(paths) || paths.length === 0 || new Set(paths).size !== paths.length ||
      paths.some(path => typeof path !== "string" || path.length > 4096 ||
        path.split("/").some(part => !/^[A-Za-z0-9_][A-Za-z0-9_.-]*$/u.test(part)))) {
    throw new TypeError("invalid npm publication inventory");
  }
  return paths.map(path => `    "${path}",`).join("\n");
}

export function publicationBindings(document, source, header) {
  const files = document.file.filter(file => file.package === namespace);
  const [file] = files;
  const payload = file?.enumType?.find(type => type.name === "ReleasePayload");
  if (files.length !== 1 || "contracts/" + file.name !== publicationSchema ||
      file.enumType?.length !== 3 || !payload ||
      source.length === 0 || source.length > 16_384) throw new TypeError("invalid publication schema");
  const [sentinel, ...values] = payload.value;
  const option = `[${namespace}.npm_file]`;
  if (sentinel.name !== "RELEASE_PAYLOAD_UNSPECIFIED" || sentinel.number !== 0 || sentinel.options?.[option]) {
    throw new TypeError("invalid publication sentinel");
  }
  const members = [];
  let paths;
  for (const item of values) {
    const name = /^RELEASE_PAYLOAD_([A-Z][A-Z0-9_]*)$/u.exec(item.name)?.[1];
    if (!name || item.number <= 0 || members.includes(name)) throw new TypeError("invalid publication target");
    members.push(name);
    if (name === "NPM") paths = item.options?.[option];
    else if (item.options?.[option]) throw new TypeError("unexpected npm inventory");
  }
  const entries = inventory(paths);
  const digest = createHash("sha256").update(source).digest("hex");
  const python = header.replace(/^\/\//gmu, "#") + `from __future__ import annotations

from enum import Enum
import json
from typing import TypedDict


class ReleasePayload(str, Enum):
${members.map(name => `    ${name} = "${name.toLowerCase()}"`).join("\n")}


${diagnosticWriter(file)}

SCHEMA_PATH = "${publicationSchema}"
SCHEMA_DIGEST = "${digest}"
NPM_FILES = (
${entries}
)
`;
  const javascript = header + `export const payloads = Object.freeze([
${members.map(name => `    "${name.toLowerCase()}",`).join("\n")}
]);
export const schemaPath = "${publicationSchema}";
export const schemaDigest = "${digest}";
export const npmFiles = Object.freeze([
${entries}
]);
`;
  return new Map([
    ["scripts/publication_contract/__init__.py", python],
    ["scripts/publication_contract/targets.mjs", javascript],
    ["scripts/publication_contract/records.mjs", publicationRecords(file, header)],
    ["scripts/publication_contract/advisories.py", advisoryBindings(file, header)],
  ]);
}

function diagnosticReasons(reason, kind, prefix, wirePrefix, required) {
  if (reason?.name !== kind || reason.value[0]?.name !== prefix + "UNSPECIFIED" ||
      reason.value[0].number !== 0) throw new TypeError("invalid diagnostic reason");
  const codes = new Set();
  const names = new Set();
  const members = reason.value.slice(1).map(item => {
    const name = item.name.startsWith(prefix) ? item.name.slice(prefix.length) : "";
    const code = item.options?.[`[${namespace}.diagnostic_code]`];
    if (!/^[A-Z][A-Z0-9_]*$/u.test(name) || names.has(name) || item.number <= 0 || typeof code !== "string" ||
        !code.startsWith(wirePrefix) || !/^[a-z]+(?:-[a-z]+)+$/u.test(code) || codes.has(code)) throw new TypeError("invalid diagnostic code");
    codes.add(code);
    names.add(name);
    return `    ${name} = "${code}"`;
  });
  if (!required.every(name => names.has(name))) throw new TypeError("missing diagnostic reason");
  return members.join("\n");
}

function diagnosticWriter(file) {
  const messages = new Map(file.messageType.filter(message => message.name.startsWith("Privacy"))
    .map(message => [message.name, message]));
  const report = messages.get("PrivacyReport");
  const history = messages.get("PrivacyHistoryReport");
  const paths = messages.get("PrivacyPaths");
  const entry = history?.nestedType?.[0];
  const reason = `.${namespace}.PrivacyReason`;
  const matches = (field, number, type, label, target) => field?.number === number && field.type === type &&
    field.label === label && field.typeName === target && typeof field.jsonName === "string" && /^[a-z][A-Za-z0-9]*$/u.test(field.jsonName);
  if (messages.size !== 3 || ![report, history].every(message => message?.field.length === 2 &&
        matches(message.field[0], 1, "TYPE_ENUM", "LABEL_OPTIONAL", reason)) ||
      !matches(report.field[1], 2, "TYPE_STRING", "LABEL_REPEATED") ||
      !matches(history.field[1], 2, "TYPE_MESSAGE", "LABEL_REPEATED", `.${namespace}.${history.name}.${entry?.name}`) ||
      !history.field[1].options?.[`[${namespace}.flatten_paths]`] || !entry?.options?.mapEntry ||
      !matches(entry.field[0], 1, "TYPE_STRING", "LABEL_OPTIONAL") ||
      !matches(entry.field[1], 2, "TYPE_MESSAGE", "LABEL_OPTIONAL", `.${namespace}.PrivacyPaths`) ||
      paths?.field.length !== 1 || !matches(paths.field[0], 1, "TYPE_STRING", "LABEL_REPEATED")) {
    throw new TypeError("invalid privacy report layout");
  }
  const [reasonKey, findingsKey] = report.field.map(field => field.jsonName);
  if (reasonKey !== "reason" || findingsKey !== "findings" ||
      history.field[0].jsonName !== reasonKey || history.field[1].jsonName !== findingsKey) {
    throw new TypeError("inconsistent privacy report keys");
  }
  const reasons = diagnosticReasons(file.enumType.find(type => type.name === "PrivacyReason"),
    "PrivacyReason", "PRIVACY_REASON_", "privacy-", ["INPUT", "GIT", "RULES", "CONFLICT", "IO", "VIOLATION", "REF"]);
  return `class PrivacyReason(str, Enum):
${reasons}


class ${report.name}(TypedDict):
    ${reasonKey}: PrivacyReason
    ${findingsKey}: list[str]


class ${history.name}(TypedDict):
    ${reasonKey}: PrivacyReason
    ${findingsKey}: dict[str, list[str]]


def _paths(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(path, str) for path in value)


def privacy_report(findings: list[str] | dict[str, list[str]]) -> str:
    record: ${report.name} | ${history.name}
    if isinstance(findings, dict):
        if not all(isinstance(key, str) and _paths(items) for key, items in findings.items()):
            raise ValueError(PrivacyReason.INPUT.value)
        record = ${history.name}(${reasonKey}=PrivacyReason.VIOLATION, ${findingsKey}=findings)
    elif _paths(findings):
        record = ${report.name}(${reasonKey}=PrivacyReason.VIOLATION, ${findingsKey}=findings)
    else:
        raise ValueError(PrivacyReason.INPUT.value)
    return json.dumps(record, ensure_ascii=True)
`;
}

function advisoryType(field, messages) {
  if (field.type === "TYPE_STRING" && !field.typeName) return "str";
  if (field.type === "TYPE_ENUM" && field.typeName === `.${namespace}.AdvisoryReason`) return "AdvisoryReason";
  const target = messages.find(item => field.typeName === `.${namespace}.${item.name}`);
  if (field.type !== "TYPE_MESSAGE" || !target) throw new TypeError("invalid advisory field type");
  return target.name;
}

// The batch endpoint can omit empty vulnerability lists. A missing results
// list, an error envelope, or another page must never certify a clean graph.
function advisoryBindings(file, header) {
  const reasons = diagnosticReasons(file.enumType.find(type => type.name === "AdvisoryReason"),
    "AdvisoryReason", "ADVISORY_REASON_", "jvm-advisory-", ["INPUT", "IO", "NETWORK", "RESPONSE", "VULNERABLE"]);
  const messages = file.messageType.filter(message => message.name.startsWith("Advisory"));
  if (messages.length !== 8) throw new TypeError("invalid publication message set");
  const declarations = messages.map(message => {
    if (!/^Advisory[A-Z][A-Za-z]*$/u.test(message.name) || !Array.isArray(message.field) || !message.field.length) {
      throw new TypeError("invalid advisory message");
    }
    const fields = message.field.map(field => {
      const key = field.jsonName;
      if (typeof key !== "string" || !/^[a-z][A-Za-z0-9]*$/u.test(key) || field.oneofIndex !== undefined ||
          !["LABEL_OPTIONAL", "LABEL_REPEATED"].includes(field.label)) throw new TypeError("invalid advisory field");
      const type = advisoryType(field, messages);
      const annotation = field.label === "LABEL_REPEATED" ? `list[${type}]` : type;
      const optional = message.name === "AdvisoryResult" || message.name === "AdvisoryReference" && key === "modified";
      return `    ${key}: ${optional ? `NotRequired[${annotation}]` : annotation}`;
    });
    return `class ${message.name}(TypedDict):\n${fields.join("\n")}`;
  });
  return header.replace(/^\/\//gmu, "#") + `from enum import Enum
import json
from typing import NotRequired, TypedDict


class AdvisoryReason(str, Enum):
${reasons}


${declarations.join("\n\n\n")}


def encode_queries(queries: list[AdvisoryQuery]) -> bytes:
    return json.dumps(AdvisoryRequest(queries=queries)).encode("utf-8")


def advisory_report(dependencies: list[AdvisoryFinding]) -> str:
    return json.dumps(AdvisoryReport(reason=AdvisoryReason.VULNERABLE, dependencies=dependencies))


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    record: dict[str, object] = {}
    for key, value in pairs:
        if key in record:
            raise ValueError(AdvisoryReason.RESPONSE.value)
        record[key] = value
    return record


def decode_batch(raw: bytes) -> object:
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
`;
}

// Cargo metadata and registry requests use different field names. Project
// only schema-declared members. Prepared values come from release checks.
function cargoProjection(message) {
  const rows = message.field.map(field => {
    const member = field.options?.[`[${namespace}.cargo_member]`];
    const prepared = field.options?.[`[${namespace}.prepared]`];
    const source = member ?? field.name;
    if (typeof source !== "string" || !/^[a-z][a-z0-9_]*$/u.test(source) ||
        !/^[a-z][a-z0-9_]*$/u.test(field.jsonName) || (prepared && member !== undefined)) {
      throw new TypeError("invalid Cargo projection");
    }
    let value = (prepared ? "prepared." : "cargo.") + source;
    if (field.typeName === ".google.protobuf.NullValue") value = "null";
    if (field.typeName === ".google.protobuf.Empty") value = "{}";
    return `    ${field.jsonName}: ${value},`;
  });
  return `export function project${message.name}(cargo, prepared) {
  return {
${rows.join("\n")}
  };
}`;
}

// Emit validators only for the records reachable from publication roots.
// External records may include other fields. Locally produced records are closed.
function publicationRecords(file, header) {
  const messages = new Map(file.messageType.map(item => [item.name, item]));
  const validators = new Map();
  const scalar = new Map([["TYPE_STRING", "text"], ["TYPE_BOOL", "boolean"], ["TYPE_UINT32", "uint32"], ["TYPE_UINT64", "safeId"]]);
  function record(name, closed, stack = []) {
    const message = messages.get(name);
    if (!message?.field?.length || !/^[A-Z][A-Za-z0-9]*$/u.test(name) || stack.includes(name) ||
        message.nestedType || message.enumType || message.extensionRange) throw new TypeError("invalid publication record");
    const fields = new Set();
    const checks = message.field.map(field => {
      const key = field.jsonName;
      if (typeof key !== "string" || !/^[a-z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9]+)*$/u.test(key) || fields.has(key) ||
          !["LABEL_OPTIONAL", "LABEL_REPEATED"].includes(field.label) ||
          (field.oneofIndex !== undefined && !field.proto3Optional)) throw new TypeError("invalid publication field");
      fields.add(key);
      let check = scalar.get(field.type);
      if (field.type === "TYPE_MESSAGE" && field.typeName?.startsWith("." + namespace + ".")) {
        check = record(field.typeName.slice(namespace.length + 2), closed, [...stack, name]);
      }
      if (field.type === "TYPE_ENUM" && field.typeName === ".google.protobuf.NullValue") check = "isNull";
      if (field.type === "TYPE_MESSAGE" && field.typeName === ".google.protobuf.Empty") check = "emptyObject";
      if (field.options?.[`[${namespace}.string_lists]`]) {
        if (field.type !== "TYPE_MESSAGE" || field.typeName !== ".google.protobuf.Struct") {
          throw new TypeError("invalid string list table");
        }
        check = "stringLists";
      }
      if (!check) throw new TypeError("unsupported publication field");
      const repeated = field.label === "LABEL_REPEATED";
      if (closed && field.proto3Optional) throw new TypeError("optional field in closed publication record");
      const nullable = field.options?.[`[${namespace}.nullable_json]`];
      if (nullable && field.type !== "TYPE_STRING") throw new TypeError("invalid nullable field");
      const optional = field.proto3Optional || (repeated && !closed && !nullable);
      const value = `value["${key}"]`;
      let condition = repeated ? `(Array.isArray(${value}) && ${value}.every(${check}))` : `${check}(${value})`;
      if (nullable) condition = `(${value} === null || ${condition})`;
      return optional ? `(!Object.hasOwn(value, "${key}") || ${condition})`
        : `Object.hasOwn(value, "${key}") && ${condition}`;
    });
    if (closed) checks.unshift(`Object.keys(value).length === ${fields.size}`);
    const fn = "is" + name;
    const definition = `const ${fn} = value => object(value) &&\n  ${checks.join(" &&\n  ")};`;
    if (validators.has(fn) && validators.get(fn) !== definition) throw new TypeError("inconsistent publication record");
    validators.set(fn, definition);
    return fn;
  }
  for (const name of ["NativeManifest", "GradleUpdate", "CrateInventory", "ProjectionInventory"]) record(name, true);
  for (const name of ["GradleRelease", "GradleModule", "CiEvent", "CiJobsPage", "CiRunsPage"]) record(name, false);
  for (const name of ["CargoMetadata", "CrateSource", "RegistryIndexEntry", "RegistryReply"]) record(name, false);
  for (const name of messages.keys()) {
    if (!name.startsWith("Privacy") && !name.startsWith("Advisory") && !validators.has("is" + name)) {
      throw new TypeError("unreachable publication record");
    }
  }
  return header + `const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
const isNull = value => value === null;
const emptyObject = value => object(value) && Object.keys(value).length === 0;
const text = value => typeof value === "string";
const stringLists = value => object(value) && Object.values(value).every(list => Array.isArray(list) && list.every(text));
const boolean = value => typeof value === "boolean";
const safeId = value => Number.isSafeInteger(value) && value >= 0;
const uint32 = value => Number.isInteger(value) && value >= 0 && value <= 0xffffffff;

${[...validators.values()].join("\n\n")}

function checked(value, validate) {
  if (!validate(value)) throw new TypeError("invalid publication record");
  return value;
}

// Sparse arrays and custom serializers can change shape during encoding.
// Check the document that actually crosses the publication boundary.
function encode(value, validate, indentation) {
  const encoded = JSON.stringify(checked(value, validate), null, indentation);
  checked(JSON.parse(encoded), validate);
  return encoded;
}

function digestPairs(entries) {
  if (entries.length === 0) throw new TypeError("empty projection inventory");
  return Array.from(entries, ({ path, sha256 }, i) => {
    if (!/^[a-zA-Z0-9_.+@/-]+$/u.test(path) || path.split("/").some(part => !part || part === "." || part === "..") ||
        (i > 0 && path <= entries[i - 1].path) || !/^[a-f0-9]{64}$/u.test(sha256)) {
      throw new TypeError("invalid projection digest");
    }
    return [path, sha256];
  });
}

export function encodeProjectionInventory(value) {
  if (!isProjectionInventory(value) || value.version !== 1) throw new TypeError("invalid projection inventory");
  const { version, inputs, outputs } = value;
  return JSON.stringify({ version, inputs: digestPairs(inputs), outputs: digestPairs(outputs) }, null, 2) + "\\n";
}

export function encodeNativeManifest(value) {
  return encode(value, isNativeManifest, 2) + "\\n";
}

export function decodeNativeManifest(bytes) {
  const source = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  const value = JSON.parse(source);
  // The archive must contain the exact writer format, including unique keys.
  if (encodeNativeManifest(value) !== source) throw new TypeError("noncanonical native manifest");
  return value;
}

export function encodeGradleUpdate(value) {
  return encode(value, isGradleUpdate);
}

export function decodeGradleRelease(source) {
  return checked(JSON.parse(source), isGradleRelease);
}

export function decodeCiEvent(bytes) {
  const source = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  return checked(JSON.parse(source), isCiEvent);
}

export function decodeCiJobs(source) {
  return checked(JSON.parse(source), isCiJobsPage);
}

export function decodeCiRunPages(source) {
  const pages = JSON.parse(source);
  if (!Array.isArray(pages) || !pages.length) throw new TypeError("missing CI pages");
  for (const page of pages) checked(page, isCiRunsPage);
  return pages;
}

${cargoProjection(messages.get("RegistryMetadata"))}

${cargoProjection(messages.get("RegistryDependency"))}

export function encodeRegistryMetadata(value) {
  return encode(value, isRegistryMetadata);
}

export function encodeCrateInventory(value) {
  return encode(value, isCrateInventory) + "\\n";
}

export function decodeCrateInventory(bytes) {
  const source = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  const value = JSON.parse(source);
  const encoded = encodeCrateInventory(value);
  if (source !== encoded && source !== encoded.slice(0, -1)) throw new TypeError("noncanonical crate inventory");
  return value;
}

export function decodeCargoMetadata(source) {
  const metadata = checked(JSON.parse(source), isCargoMetadata);
  if (!metadata.packages?.length || metadata.packages.some(pkg => !Array.isArray(pkg.dependencies))) {
    throw new TypeError("incomplete Cargo metadata");
  }
  return metadata;
}

export function decodeCrateSource(source) {
  return checked(JSON.parse(source), isCrateSource);
}

export function decodeRegistryIndexEntry(line) {
  return checked(JSON.parse(line), isRegistryIndexEntry);
}

export function decodeRegistryReply(source) {
  return checked(JSON.parse(source), isRegistryReply);
}

export function decodeGradleModule(bytes) {
  const source = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  return checked(JSON.parse(source), isGradleModule);
}
`;
}
