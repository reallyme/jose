// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { sdkCapabilities } from "./generate-sdk-capabilities.mjs";

// Resolve message shape from the descriptor. The language projections below
// control ownership and spelling only, never field numbers or wire types.
function sdkFields(document) {
  const prefix = ".reallyme.jose.v1.";
  const schemas = document.file.filter(file => "." + file.package + "." === prefix);
  const records = new Map(schemas.flatMap(file => file.messageType ?? []).map(message => [message.name, message]));
  const fields = new Map();
  for (const name of Object.keys(projections)) {
    const source = records.get(name)?.field;
    if (!source?.length) throw new TypeError("missing SDK message " + name);
    for (const field of source) {
      if (field.typeName && !field.typeName.startsWith(prefix)) throw new TypeError("foreign SDK type");
      if (!["TYPE_ENUM", "TYPE_MESSAGE", "TYPE_STRING", "TYPE_BYTES", "TYPE_UINT64", "TYPE_BOOL"].includes(field.type) ||
          (["TYPE_ENUM", "TYPE_MESSAGE"].includes(field.type) !== Boolean(field.typeName))) {
        throw new TypeError("unsupported SDK wire type");
      }
      if (!/^[a-z][a-z0-9_]*$/u.test(field.name) ||
          (!field.proto3Optional && field.oneofIndex !== undefined) ||
          !["LABEL_OPTIONAL", "LABEL_REPEATED"].includes(field.label)) {
        throw new TypeError("unsupported SDK field");
      }
    }
    fields.set(name, source.map(field => ({
      name: field.name,
      key: field.name.replace(/_([a-z])/gu, (_, token) => token.toUpperCase()),
      kind: field.typeName?.slice(prefix.length) ?? field.type.replace(/^TYPE_/u, ""),
      repeated: field.label === "LABEL_REPEATED",
      optional: Boolean(field.proto3Optional),
    })));
  }
  return fields;
}

const projections = {
  JoseJwtHeaderValidationPolicy: "JwtHeaderPolicy",
  JoseJwtTemporalValidationPolicy: "JwtClaimsPolicy",
  JoseJweHeaderValidationPolicy: "JweHeaderPolicy",
  JoseJwtHeaderEncodeOptions: "JwtHeaderOptions",
  JoseJwsSignRequest: "SignJwsOptions",
  JoseJwsVerifyRequest: "VerifyJwsOptions",
  JoseJwtSignRequest: "SignJwtOptions",
  JoseJwtVerifyRequest: "VerifyJwtOptions",
  JoseJweEncryptRequest: "EncryptJweOptions",
  JoseJweDecryptRequest: "DecryptJweOptions",
};

const terms = {
  requireExp: "requireExpiration", requireNbf: "requireNotBefore", requireIat: "requireIssuedAt",
  maxFutureIatSkewSeconds: "maximumFutureIssuedAtSkewSeconds",
  expectedIssuerConstraint: "expectedIssuer", expectedSubjectConstraint: "expectedSubject",
  requireKid: "requireKeyIdentifier", expectedKid: "expectedKeyIdentifier",
  expectedTyp: "expectedType", expectedCty: "expectedContentType",
  expectedApu: "expectedAgreementPartyUInfo", expectedApv: "expectedAgreementPartyVInfo",
  kid: "keyIdentifier", apu: "agreementPartyUInfo", apv: "agreementPartyVInfo",
  typ: "type", cty: "contentType",
};
const types = {
  BOOL: ["boolean", "Bool", "Boolean"], STRING: ["string", "String", "String"],
  BYTES: ["Uint8Array", "[UInt8]", "ByteArray"], UINT64: ["bigint", "UInt64", "Long"],
  JoseJweCompressionAlgorithm: ["JoseJweCompressionAlgorithm", "ReallyMeJOSEJWECompressionAlgorithm", "ReallyMeJoseJweCompressionAlgorithm"],
};

function model(record, policy, language) {
  return record.map(({key, kind, optional, repeated}) => {
    const expected = kind === "JoseExpectedString" || kind === "JoseExpectedBytes";
    if (expected) kind = kind === "JoseExpectedString" ? "STRING" : "BYTES";
    const overrides = language === 0 ? {
      allowMissingTyp: "allowMissingType", allowEmbeddedKeyHeader: "allowEmbeddedKeyHeaders",
      acceptedTypValues: "acceptedTypes", nowUnix: "verificationTimeUnixSeconds",
    } : language === 2 ? {allowMissingTyp: "allowMissingType", acceptedTypValues: "acceptedTypeValues"} : {};
    const name = Object.hasOwn(overrides, key) ? overrides[key] : Object.hasOwn(terms, key) ? terms[key] : key;
    const nullable = optional || expected;
    const defaulted = policy === "JweHeaderPolicy" ||
      policy === "JwtHeaderPolicy" || (policy === "JwtClaimsPolicy" && !["nowUnix", "expectedAudience"].includes(key));
    let type = types[kind]?.[language];
    if (!type && language === 0) {
      type = kind === "JoseJwtVerificationPolicy"
        ? 'import("./contract-verification.js").ReallyMeJoseJwtVerification'
        : projections[kind] ? "ReallyMeJose" + projections[kind] : kind;
    }
    if (!type) throw new TypeError("missing SDK type");
    if (repeated) type = ["ReadonlyArray<" + type + ">", "[" + type + "]", "List<" + type + ">"][language];
    if (language === 0) {
      const absent = nullable || defaulted || ["headerOptions", "headerPolicy", "compressionAlgorithm"].includes(key);
      return { name, declaration: "  " + name + (absent ? "?" : "") + ": " + type + ";" };
    }
    let initial = nullable ? (language === 1 ? " = nil" : " = null") : "";
    if (nullable) type += "?";
    if (policy === "JweHeaderPolicy" && !nullable) initial = repeated ? (language === 1 ? " = []" : " = emptyList()") : " = false";
    return {name, type, initial, owned: repeated || kind === "BYTES"};
  });
}

function swiftRecord(name, fields) {
  const members = fields.map(f => "  public let " + f.name + ": " + f.type);
  const params = fields.map(f => "    " + f.name + ": " + f.type + f.initial);
  const assign = fields.map(f => "    self." + f.name + " = " + f.name);
  return [
    "public struct " + name + ": Sendable, Equatable, CustomReflectable {",
    ...members, "", "  public init(", params.join(",\n"), "  ) {", ...assign, "  }", "",
    '  public var customMirror: Mirror { Mirror(self, children: [("value", "<redacted>")]) }',
    "}", "",
  ].join("\n");
}

function kotlinRecord(name, fields) {
  const params = fields.map(f => "    " + (f.owned ? "" : "public val ") + f.name + ": " + f.type + f.initial + ",");
  const lines = ["public class " + name + "(", ...params];
  if (name.endsWith("JweHeaderPolicy")) {
    lines.push(") : AutoCloseable {", `    private val ownedAgreementPartyUInfo: ByteArray? = expectedAgreementPartyUInfo?.copyOf()
    private val ownedAgreementPartyVInfo: ByteArray? = expectedAgreementPartyVInfo?.copyOf()
    private var closed: Boolean = false
    public val allowedCompressionAlgorithms: List<ReallyMeJoseJweCompressionAlgorithm> =
        allowedCompressionAlgorithms.toList()

    @Synchronized
    internal fun agreementPartyUInfoCopy(): ByteArray? {
        if (closed) throw ReallyMeJoseException.InvalidInput()
        return ownedAgreementPartyUInfo?.copyOf()
    }

    @Synchronized
    internal fun agreementPartyVInfoCopy(): ByteArray? {
        if (closed) throw ReallyMeJoseException.InvalidInput()
        return ownedAgreementPartyVInfo?.copyOf()
    }

    /** Clears the policy's owned party-information copies. */
    @Synchronized
    override fun close() {
        closed = true
        ownedAgreementPartyUInfo?.fill(0)
        ownedAgreementPartyVInfo?.fill(0)
    }`, "}");
  } else if (name.endsWith("JwtHeaderPolicy")) {
    lines.push(") {", "    public val acceptedTypeValues: List<String> = acceptedTypeValues.toList()", "}");
  } else if (name.endsWith("JwtHeaderOptions")) {
    const declaration = params.length === 1
      ? "public class " + name + "(" + params[0].trim().slice(0, -1) + ") {"
      : [...lines, ") {"].join("\n");
    return [declaration, '    override fun toString(): String = "' + name + '{<redacted>}"', "}", ""].join("\n");
  } else lines.push(")");
  return lines.join("\n") + "\n";
}

export function sdkModels(document, header, schema) {
  const capabilities = sdkCapabilities(document, schema, header);
  const records = sdkFields(document);
  const ts = [header + 'import type { JoseExternalSignatureCompleteRequest, JoseJweCompressionAlgorithm, JoseJweContentEncryptionAlgorithm, JoseJweKeyManagementAlgorithm, JoseSignatureAlgorithm } from "./proto/generated/reallyme/jose/v1/jose_pb.js";', ""];
  const shapes = [header + "import type {", ...Object.values(projections).map(name => "  ReallyMeJose" + name + ","),
    '} from "./sdk-models.js";', ""];
  const swift = ["import ReallyMeJOSEProto\n", capabilities.swift];
  const kotlin = ["package me.really.jose", "", "import me.really.jose.v1.JoseSignatureEncoding", "", capabilities.kotlin];
  ts.push(capabilities.ts);
  for (const [source, policy] of Object.entries(projections)) {
    const record = records.get(source);
    const name = "ReallyMeJose" + policy;
    const fields = model(record, policy, 0);
    if (new Set(fields.map(field => field.name)).size !== fields.length) throw new TypeError("duplicate SDK member");
    ts.push("export type " + name + " = Readonly<{", ...fields.map(field => field.declaration), "}>;", "");
    const key = policy.replace(/Options$/u, policy === "JwtHeaderOptions" ? "Option" : "")
      .replace(/([a-z])([A-Z])/gu, "$1_$2").toUpperCase();
    shapes.push("export const " + key + "_FIELDS = Object.freeze({",
      ...fields.map(field => "  " + field.name + ": true,"),
      "} satisfies Record<keyof " + name + ", true>);", "");
    if (source.endsWith("Request")) continue;
    const swiftName = "ReallyMeJOSE" + policy.replace(/^Jw[te]/u, value => value.toUpperCase());
    swift.push(swiftRecord(swiftName, model(record, policy, 1)));
    kotlin.push(kotlinRecord(name, model(record, policy, 2)));
  }
  return new Map([
    ["packages/ts/src/wasmModuleTypes.ts", capabilities.wasm],
    ["packages/ts/src/facade-shapes.ts", shapes.join("\n")],
    ["packages/ts/src/sdk-models.ts", ts.join("\n")],
    ["packages/swift/Sources/ReallyMeJOSE/Domain.swift", header + swift.join("\n")],
    ["packages/kotlin/src/main/kotlin/me/really/jose/Domain.kt", header + kotlin.join("\n")],
  ]);
}
