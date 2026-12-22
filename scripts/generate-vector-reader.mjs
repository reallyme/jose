// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";

const namespace = "reallyme.jose.vectors.v1";
const scalar = new Map([
  ["TYPE_STRING", "String"], ["TYPE_BOOL", "bool"], ["TYPE_INT64", "i64"], ["TYPE_UINT64", "u64"],
]);

function fieldDeclaration(field, names) {
  if (field.oneofIndex !== undefined || field.defaultValue !== undefined ||
      !/^[a-z][a-z0-9_]*$/u.test(field.name)) throw new TypeError("unsupported vector field");
  let type = scalar.get(field.type);
  if (field.type === "TYPE_MESSAGE") {
    // Preserve JSON numbers and opaque claims exactly as the auditor sees
    // them. A round trip through protobuf double would lose integer precision.
    if (field.typeName === ".google.protobuf.Value") type = "serde_json::Value";
    else type = names.get(field.typeName);
  }
  if (!type) throw new TypeError("unsupported vector field type");
  switch (field.label) {
    case "LABEL_REQUIRED": break;
    case "LABEL_REPEATED": type = `Vec<${type}>`; break;
    case "LABEL_OPTIONAL": type = `Option<${type}>`; break;
    default: throw new TypeError("missing vector field label");
  }
  return `pub(super) ${field.name}: ${type},`;
}

export function vectorReader(document) {
  const files = document.file.filter(file => file.package === namespace);
  const [file] = files;
  if (files.length !== 1 || !file.messageType?.length || file.service || file.enumType) {
    throw new TypeError("expected one vector schema");
  }
  const names = new Map(file.messageType.map(({ name }) => [`.${namespace}.${name}`, name]));
  const source = [`// @generated from vectors.proto by scripts/generate-contract-values.mjs.

pub(super) trait VectorFile: Sized {
    fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error>;
}`];
  for (const message of file.messageType) {
    const { name, field, options } = message;
    if (!/^[A-Z][A-Za-z0-9]*$/u.test(name) || !field?.length || message.oneofDecl ||
        message.nestedType || message.enumType || message.extensionRange) {
      throw new TypeError("unsupported vector message");
    }
    const transparent = options?.[`[${namespace}.transparent]`];
    const strict = options?.[`[${namespace}.reject_unknown]`];
    if (transparent && (strict || field.length !== 1 || field[0].label !== "LABEL_REQUIRED" ||
        field[0].typeName !== ".google.protobuf.Value")) throw new TypeError("invalid transparent document");
    const traits = transparent ? "Clone, PartialEq, serde::Deserialize" : "serde::Deserialize";
    const attribute = strict ? "#[serde(deny_unknown_fields)]\n" : transparent ? "#[serde(transparent)]\n" : "";
    source.push(`#[derive(${traits})]
${attribute}pub(super) struct ${name} {
    ${field.map(item => fieldDeclaration(item, names)).join("\n")}
}`);
    if (options?.[`[${namespace}.vector_file]`]) source.push(`impl VectorFile for ${name} {
    fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}`);
  }
  const result = spawnSync("rustfmt", ["--edition", "2021", "--emit", "stdout"], {
    encoding: "utf8", input: source.join("\n\n"), timeout: 30_000,
  });
  if (result.status !== 0 || !result.stdout) throw new TypeError("formatting vector reader failed");
  return result.stdout;
}
