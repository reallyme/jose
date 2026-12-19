#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { schemaMessages } from "./read-proto-schema.mjs";
import { swiftInPlaceCleanup } from "./generate-swift-cleanup.mjs";

const path = fileURLToPath(new URL("../gen/swift/reallyme/jose/v1/jose.pb.swift", import.meta.url));
const marker = "// Generated JOSE message reflection redaction.";
const checkIdempotent = process.argv.length === 3 && process.argv[2] === "--check-idempotent";
if (process.argv.length > 3 || (process.argv.length === 3 && !checkIdempotent)) {
  throw new Error("unsupported Swift hardening argument");
}

const before = readFileSync(path, "utf8");
const names = [...before.matchAll(/^public nonisolated struct (ReallyMeProtoJose[A-Za-z0-9_]+): Sendable \{$/gmu)]
  .map((match) => match[1]);
const schema = readFileSync(new URL("../crates/proto/proto/reallyme/jose/v1/jose.proto", import.meta.url), "utf8");
const schemaNames = schemaMessages(schema).map(({ name }) => `ReallyMeProto${name}`);
if (names.length !== schemaNames.length || new Set(names).size !== names.length || schemaNames.some((name) => !names.includes(name))) {
  throw new Error("generated Swift message inventory changed unexpectedly");
}
const cleanupMethods = swiftInPlaceCleanup(schema);

// SwiftProtobuf's default debugDescription serializes fields, while dump()
// reflects stored properties. Keep those incidental diagnostics redacted for
// every message and provide in-place sensitive-field cleanup directly over
// stored properties so Foundation Data buffers are wiped without COW copies.
const hardening = `${marker}\n${names.map((name) =>
  `nonisolated extension ${name}: Swift.CustomReflectable {\n` +
  `  public var debugDescription: String { "${name}(<redacted>)" }\n` +
  `  public var customMirror: Mirror {\n` +
  `    Mirror(self, children: [("value", "<redacted>")])\n` +
  `  }\n` +
  `${cleanupMethods.get(name)}\n` +
  `}\n`,
).join("\n")}`;
const markerIndex = before.indexOf(marker);
const generated = markerIndex < 0 ? before.trimEnd() : before.slice(0, markerIndex).trimEnd();
const after = `${generated}\n\n${hardening}`;
if (checkIdempotent && before !== after) {
  throw new Error("generated Swift hardening is not idempotent");
}
if (!checkIdempotent) {
  writeFileSync(path, after);
}
