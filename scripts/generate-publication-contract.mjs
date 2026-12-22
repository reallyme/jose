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
  if (files.length !== 1 || "contracts/" + file.name !== publicationSchema ||
      file.enumType?.length !== 1 || file.enumType[0].name !== "ReleasePayload" ||
      source.length === 0 || source.length > 16_384) throw new TypeError("invalid publication schema");
  const [sentinel, ...values] = file.enumType[0].value;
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
  const python = header.replace(/^\/\//gmu, "#") + `from enum import Enum


class ReleasePayload(str, Enum):
${members.map(name => `    ${name} = "${name.toLowerCase()}"`).join("\n")}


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
