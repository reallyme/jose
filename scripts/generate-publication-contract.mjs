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
      file.enumType?.length !== 2 || !payload ||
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
  ]);
}

function diagnosticReasons(reason) {
  if (reason?.name !== "PrivacyReason" || reason.value[0]?.name !== "PRIVACY_REASON_UNSPECIFIED" ||
      reason.value[0].number !== 0) throw new TypeError("invalid diagnostic reason");
  const codes = new Set();
  const names = new Set();
  const members = reason.value.slice(1).map(item => {
    const name = /^PRIVACY_REASON_([A-Z][A-Z0-9_]*)$/u.exec(item.name)?.[1];
    const code = item.options?.[`[${namespace}.diagnostic_code]`];
    if (!name || names.has(name) || item.number <= 0 || typeof code !== "string" ||
        !/^privacy-[a-z]+(?:-[a-z]+)*$/u.test(code) || codes.has(code)) throw new TypeError("invalid diagnostic code");
    codes.add(code);
    names.add(name);
    return `    ${name} = "${code}"`;
  });
  if (!names.has("VIOLATION")) throw new TypeError("missing privacy violation reason");
  return members.join("\n");
}

function diagnosticWriter(file) {
  const messages = new Map(file.messageType.map(message => [message.name, message]));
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
  const reasons = diagnosticReasons(file.enumType.find(type => type.name === "PrivacyReason"));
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
