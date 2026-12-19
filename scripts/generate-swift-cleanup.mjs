// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { schemaMessages } from "./read-proto-schema.mjs";

const directory = "packages/swift/Sources/ReallyMeJOSE/";
const camel = (value) => value.toLowerCase().replace(/_([a-z0-9])/gu, (_match, letter) => letter.toUpperCase());

function moduleFor(name) {
  if (name === "JoseOperationRequest" || name === "JoseOperationResponse") return "ClearOperationMemory.swift";
  if (name.startsWith("JoseJws")) return "ClearJwsMemory.swift";
  if (name.startsWith("JoseJwt")) return "ClearJwtMemory.swift";
  if (name.startsWith("JoseJwe")) return "ClearJweMemory.swift";
  return "ContractMemory.swift";
}

export function swiftInPlaceCleanup(schema) {
  const messages = schemaMessages(schema);
  const messageNames = new Set(messages.map(({ name }) => name));
  const methods = new Map();
  for (const { name, body } of messages) {
    const oneofs = [...body.matchAll(/\boneof\s+(\w+)\s*\{([\s\S]*?)\}/gu)];
    let ordinary = body;
    for (const [block] of oneofs) ordinary = ordinary.replace(block, "");
    const statements = [];
    for (const [, cardinality, type, field] of ordinary.matchAll(/^\s*(?:(optional|repeated)\s+)?(\w+)\s+(\w+)\s*=/gmu)) {
      const property = camel(field);
      if (type === "bytes") {
        if (cardinality === "repeated") {
          statements.push(`    for index in self.${property}.indices {\n      clearData(&self.${property}[index])\n    }`);
        } else if (cardinality === "optional") {
          statements.push(`    if var value = self._${property} {\n      self._${property} = nil\n      clearData(&value)\n    }`);
        } else {
          statements.push(`    clearData(&self.${property})`);
        }
      }
      if (messageNames.has(type)) {
        if (cardinality === "repeated") {
          statements.push(`    for index in self.${property}.indices {\n      self.${property}[index].reallyMeClearSensitiveFields(clearData: clearData)\n    }`);
        } else {
          statements.push(`    if var value = self._${property} {\n      self._${property} = nil\n      value.reallyMeClearSensitiveFields(clearData: clearData)\n    }`);
        }
      }
    }
    for (const [, oneofName, oneofBody] of oneofs) {
      const property = camel(oneofName);
      const local = `taken_${property}`;
      statements.push(`    var ${local} = self.${property}`, `    self.${property} = nil`, `    switch ${local} {`);
      for (const [, type, field] of oneofBody.matchAll(/^\s*(\w+)\s+(\w+)\s*=/gmu)) {
        const variant = camel(field);
        if (messageNames.has(type)) {
          statements.push(`    case .${variant}(var value)?:\n      ${local} = nil\n      value.reallyMeClearSensitiveFields(clearData: clearData)`);
        } else if (type === "bytes") {
          statements.push(`    case .${variant}(var value)?:\n      ${local} = nil\n      clearData(&value)`);
        } else {
          statements.push(`    case .${variant}?: break`);
        }
      }
      statements.push("    case nil: break", "    }");
    }
    statements.push("    self = Self()");
    methods.set(
      `ReallyMeProto${name}`,
      `  public mutating func reallyMeClearSensitiveFields(clearData: (inout Data) -> Void) {\n${statements.join("\n")}\n  }`,
    );
  }
  return methods;
}

export function swiftCleanup(schema, header) {
  const messages = schemaMessages(schema);
  const modules = new Map([
    ["ContractMemory.swift", []],
    ["ClearOperationMemory.swift", []],
    ["ClearJwsMemory.swift", []],
    ["ClearJwtMemory.swift", []],
    ["ClearJweMemory.swift", []],
  ]);
  for (const { name } of messages) {
    modules.get(moduleFor(name)).push(
      `func clearSensitiveFields(_ message: inout ReallyMeProto${name}) {\n  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }\n}\n`,
    );
  }
  return new Map([...modules].map(([name, functions]) => [
    directory + name,
    header + "import ReallyMeJOSEProto\n\n" + functions.join("\n"),
  ]));
}
