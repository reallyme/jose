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

// A value tree has already collapsed repeated keys. Walk the input before
// that conversion and consume the entire document even after a duplicate.
function duplicateReport(name) {
  return `impl ${name} {
    pub(super) fn has_duplicate_members(bytes: &[u8]) -> Result<bool, serde_json::Error> {
        use serde::de::{MapAccess, SeqAccess, Visitor};
        struct Report(bool);
        struct Inspect;
        impl<'de> serde::Deserialize<'de> for Report {
            fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
                input.deserialize_any(Inspect)
            }
        }
        impl<'de> Visitor<'de> for Inspect {
            type Value = Report;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON value")
            }
            fn visit_bool<E>(self, _: bool) -> Result<Report, E> { Ok(Report(false)) }
            fn visit_i64<E>(self, _: i64) -> Result<Report, E> { Ok(Report(false)) }
            fn visit_u64<E>(self, _: u64) -> Result<Report, E> { Ok(Report(false)) }
            fn visit_f64<E>(self, _: f64) -> Result<Report, E> { Ok(Report(false)) }
            fn visit_str<E>(self, _: &str) -> Result<Report, E> { Ok(Report(false)) }
            fn visit_unit<E>(self) -> Result<Report, E> { Ok(Report(false)) }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Report, A::Error> {
                let mut found = false;
                while let Some(item) = seq.next_element::<Report>()? {
                    found |= item.0;
                }
                Ok(Report(found))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Report, A::Error> {
                let mut seen = std::collections::HashSet::new();
                let mut found = false;
                while let Some(key) = map.next_key::<String>()? {
                    found |= !seen.insert(key);
                    found |= map.next_value::<Report>()?.0;
                }
                Ok(Report(found))
            }
        }
        serde_json::from_slice::<Report>(bytes).map(|report| report.0)
    }
}`;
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
    if (options?.[`[${namespace}.report_duplicate_members]`]) {
      if (!transparent || !options[`[${namespace}.vector_file]`]) {
        throw new TypeError("duplicate reports require a transparent file");
      }
      source.push(duplicateReport(name));
    }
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

// Preserve the producer's field order and the original snake_case fixture
// keys. Embedded documents belong to the independent interoperability tool.
function writerFields(message) {
  if (!message?.options?.[`[${namespace}.reject_unknown]`] || !message.field?.length) {
    throw new TypeError("expected a closed fixture layout");
  }
  return message.field.map(field => {
    fieldDeclaration(field, new Map([[`.${namespace}.EmbeddedDocument`, "document"], [`.${namespace}.PanvaCase`, "entry"]]));
    let check;
    if (field.type === "TYPE_STRING") check = "text";
    else if (field.type === "TYPE_BOOL") check = "boolean";
    else if (field.typeName === `.${namespace}.EmbeddedDocument`) check = "object";
    else if (field.typeName === `.${namespace}.PanvaCase` && message.name === "PanvaSuite") check = "cases";
    if (!check || (check === "cases") !== (field.label === "LABEL_REPEATED")) {
      throw new TypeError("unsupported fixture writer field");
    }
    return `  { key: "${field.name}", check: ${check}, required: ${field.label !== "LABEL_OPTIONAL"} },`;
  }).join("\n");
}

export function vectorWriter(document) {
  const messages = document.file.filter(file => file.package === namespace).flatMap(file => file.messageType);
  const embedded = messages.find(message => message.name === "EmbeddedDocument");
  if (!embedded?.options?.[`[${namespace}.transparent]`] || embedded.field.length !== 1 ||
      embedded.field[0].typeName !== ".google.protobuf.Value") throw new TypeError("invalid embedded document");
  const entry = writerFields(messages.find(message => message.name === "PanvaCase"));
  const suite = writerFields(messages.find(message => message.name === "PanvaSuite"));
  return `const text = value => typeof value === "string";
const boolean = value => typeof value === "boolean";
const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
const entry = [
${entry}
];
const cases = values => Array.isArray(values) && values.length > 0 && values.every(value => valid(value, entry));
const suite = [
${suite}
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
  return encoded + "\\n";
}
`;
}
