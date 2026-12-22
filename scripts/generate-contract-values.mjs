#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { readDescriptor } from "./generate-descriptor-reader.mjs";
import { sdkModels } from "./generate-sdk-models.mjs";
import { protocolReaders } from "./generate-protocol-readers.mjs";
import { publicationBindings, publicationSchema } from "./generate-publication-contract.mjs";
import { vectorReader, vectorWriter } from "./generate-vector-reader.mjs";
import { jwkProjections } from "./generate-jwk-projections.mjs";
import { nativeProjections, protectedHeaders } from "./generate-native-projections.mjs";
import { createRequire } from "node:module";
import { createHash } from "node:crypto";
import { globSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { sdkVerification } from "./generate-sdk-verification.mjs";
import { policyPresets } from "./generate-policy-presets.mjs";
import { schemaMessages } from "./read-proto-schema.mjs";
import { adapterProofs } from "./generate-adapter-proofs.mjs";
import { nativeAbi } from "./generate-native-abi.mjs";
import { nativeSelectors } from "./generate-native-selectors.mjs";
import { swiftCleanup } from "./generate-swift-cleanup.mjs";

const root = new URL("../", import.meta.url);
const header = readFileSync(new URL(import.meta.url), "utf8").split("\n").slice(1, 4).join("\n") +
  "\n\n// Derived from the protobuf contract. Change the schema and regenerate.\n\n";
const camel = (value) => value.toLowerCase().replace(/_([a-z0-9])/gu, (_match, letter) => letter.toUpperCase());
const swift = (value) => camel(value).replaceAll("Json", "JSON").replaceAll("Base64url", "Base64URL");
const swiftNumber = (value) => value.replace(/\B(?=(?:\d{3})+(?!\d))/gu, "_");

function enumeration(schema, name, prefix) {
  const body = new RegExp(`enum ${name} \\{([\\s\\S]*?)\\n\\}`, "u").exec(schema)?.[1];
  if (body === undefined) throw new TypeError("required schema enumeration missing");
  return [...body.matchAll(/^\s*([A-Z][A-Z_0-9]+)\s*=\s*(\d+);/gmu)]
    .map((match) => ({ name: match[1].slice(prefix.length), number: match[2] }))
    .filter((value) => value.name !== "UNSPECIFIED");
}

export function postQuantumSignatures(schema) {
  const annotation = /\/\/ Rust variant: JwtAlgorithm\.\w+; label=((?:ML|SLH)-DSA-[^;]+); [^\n]*?public_key_bytes=(\d+);[^\n]*\n\s+JOSE_SIGNATURE_ALGORITHM_([A-Z_0-9]+) = /gu;
  const suites = [...schema.matchAll(annotation)].map(([, label, publicBytes, name]) => {
    // All three SDKs emit the same ASCII label. Reject interpolation,
    // escapes and annotations attached to a different enum member.
    if (!/^[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*$/u.test(label) || label.toUpperCase().replaceAll("-", "_") !== name) {
      throw new TypeError("invalid signature label binding");
    }
    const width = Number(publicBytes);
    const slh = label.startsWith("SLH-DSA-");
    if (!Number.isSafeInteger(width) || width < 1 || (slh && width % 2 !== 0)) {
      throw new TypeError("invalid signature width binding");
    }
    return { name, label, slhSeedBytes: slh ? width / 2 : null };
  });
  const cases = enumeration(schema, "JoseSignatureAlgorithm", "JOSE_SIGNATURE_ALGORITHM_")
    .filter(({ name }) => /^(?:ML|SLH)_DSA_/u.test(name));
  if (suites.length !== cases.length || cases.some(({ name }) => !suites.some((suite) => suite.name === name))) {
    throw new TypeError("post-quantum signature sizing is missing from the schema");
  }
  return suites;
}

function typescriptSdkErrorCodes(schema) {
  const prefix = "JOSE_SDK_ERROR_CODE_";
  const values = enumeration(schema, "JoseSdkErrorCode", prefix);
  const names = new Set(values.map(({ name }) => name));
  const entries = [...schema.matchAll(/^\s*\/\/ TypeScript SDK code: ([a-z]+(?:-[a-z]+)*)\n\s+JOSE_SDK_ERROR_CODE_([A-Z_]+)\s*=/gmu)];
  const declarations = [...schema.matchAll(/\/\/ TypeScript SDK code:/gu)];
  if (entries.length === 0 || entries.length !== declarations.length ||
      entries.some(([, , name]) => !names.has(name)) ||
      new Set(entries.map(([, code]) => code)).size !== entries.length ||
      new Set(entries.map(([, , name]) => name)).size !== entries.length) {
    throw new TypeError("invalid TypeScript SDK error code binding");
  }
  return `/** Stable TypeScript error labels declared by the SDK contract. */\nexport const ReallyMeJoseSdkErrorCode = Object.freeze({\n` +
    entries.map(([, code, name]) => `  ${name}: "${code}",`).join("\n") +
    `\n});\n\nexport type ReallyMeJoseSdkErrorCode =\n  typeof ReallyMeJoseSdkErrorCode[keyof typeof ReallyMeJoseSdkErrorCode];\n\n` +
    `export const sdkErrorSchemaCodes: Readonly<Record<ReallyMeJoseSdkErrorCode, JoseSdkErrorCode>> = Object.freeze({\n` +
    entries.map(([, , name]) => `  [ReallyMeJoseSdkErrorCode.${name}]: JoseSdkErrorCode.${name},`).join("\n") +
    "\n});\n\n";
}

// Bind each distributed projection to its inputs. The independent freshness
// check recomputes this list from generator output, never from destination files.
function projectionInventory(files) {
  const inputs = [
    "crates/ffi/include/reallyme_jose.h",
    "packages/kotlin/src/main/kotlin/me/really/jose/ReallyMeJoseNative.kt",
    "buf.yaml", "buf.gen.yaml", "scripts/read-proto-schema.mjs",
    "packages/ts/src/proto/generated/reallyme/jose/v1/jose_pb.ts",
    ...globSync(["crates/proto/proto/**/*.proto", "contracts/**/*.proto", "scripts/generate-*.mjs"],
      { cwd: root, exclude: ["**/*.test.mjs"] }),
  ];
  const digest = (value) => createHash("sha256").update(value).digest("hex");
  const entries = inputs.sort().map(path => ({ path, sha256: digest(readFileSync(new URL(path, root))) }));
  const outputs = [...files.keys()].sort().map(path => ({ path, sha256: digest(files.get(path)) }));
  // The publication binding has just been regenerated or checked byte for byte.
  const { encodeProjectionInventory } = createRequire(import.meta.url)("./publication_contract/records.mjs");
  return encodeProjectionInventory({ version: 1, inputs: entries, outputs });
}

// The private fields prevent unauthenticated text from being promoted to an
// authenticated result. A wire shape or sensitivity change requires review
// of the native borrow and ownership transfer signatures together.
function jwsOwners(schema) {
  const messages = schemaMessages(schema);
  const outputs = new Map();
  for (const [message, file, owner, summary, fields, methods] of [
    ["JoseVerifyResult", "jws/authenticated", "AuthenticatedCompactJws",
      "Protected header and payload bytes released only after JWS verification.",
      ["bytes protected_header_json", "bytes payload"],
      [["into_parts", "(Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>)"], ["into_payload", "Zeroizing<Vec<u8>>"]]],
    ["JoseJwsTransportCompactResult", "jws/transport/compose", "UnauthenticatedCompactJws",
      "Wipe-owned forwarded text that may fail framing, inspection or verification.",
      ["string compact"], [["as_str", "&str"], ["into_zeroizing", "Zeroizing<String>"]]],
  ]) {
    const model = messages.find(entry => entry.name === message);
    const binding = `// Rust view: ${file}.rs#${owner}\n`;
    if (!model || !schema.slice(0, model.start).endsWith(binding) ||
        model.body.trim().replace(/\s+/gu, " ") !== fields.map((field, i) => `${field} = ${i + 1};`).join(" ")) {
      throw new TypeError("unexpected JWS result binding");
    }
    // A sensitive marker can contain punctuation. Associate it only with
    // the immediately following scalar declaration.
    const declarations = [...model.rawBody.matchAll(/^  \/\/ SENSITIVE:[^\n]*\n  (bytes|string) (\w+) = (\d+);$/gmu)];
    if (declarations.length !== fields.length) throw new TypeError("unprotected JWS result member");
    const storage = declarations.map(([, type, name]) =>
      `    ${name.replace(/_json$/u, "")}: Zeroizing<${type === "bytes" ? "Vec<u8>" : "String"}>,`).join("\n");
    const proofs = methods.map(([name, result]) => {
      const alias = owner + name.split("_").map(word => word[0].toUpperCase() + word.slice(1)).join("");
      const receiver = result.startsWith("&") ? "&" + owner : owner;
      return `type ${alias} = fn(${receiver}) -> ${result};\nconst _: ${alias} = ${owner}::${name};`;
    }).join("\n");
    const input = header + `/// ${summary}\npub struct ${owner} {\n${storage}\n}\n\n${proofs}\n`;
    const formatted = spawnSync("rustfmt", ["--edition", "2021", "--emit", "stdout"], { input, encoding: "utf8" });
    if (formatted.status !== 0) throw new TypeError("JWS owner formatting failed");
    outputs.set(`crates/jose/src/${file}.${owner}.rs`, formatted.stdout);
  }
  return outputs;
}

export function generateContractValues({ check = false } = {}) {
  const schema = readFileSync(new URL("crates/proto/proto/reallyme/jose/v1/jose.proto", root), "utf8");
  const limits = [
    ...enumeration(schema, "JoseContractLimit", "JOSE_CONTRACT_LIMIT_"),
    ...enumeration(schema, "JoseJwtPolicyLimit", "JOSE_JWT_POLICY_LIMIT_"),
  ];
  const abi = enumeration(schema, "JoseNativeAbiVersion", "JOSE_NATIVE_ABI_VERSION_");
  if (abi.length !== 1) throw new TypeError("exactly one current native ABI is required");
  const packageName = /^package ([a-z0-9_.]+);$/mu.exec(schema)?.[1];
  if (packageName === undefined) throw new TypeError("schema package missing");
  const reasons = enumeration(schema, "JoseErrorReason", "JOSE_ERROR_REASON_");
  const branches = enumeration(schema, "JoseErrorBranch", "JOSE_ERROR_BRANCH_");
  const branch = (name) => name.startsWith("PROVIDER_") ? "provider" : name.startsWith("BACKEND_") ? "backend" : "primitive";
  const title = (value) => value[0].toUpperCase() + value.slice(1);
  const failureBindings = new Map();
  let pendingFailures = [];
  for (const line of schema.split("\n")) {
    const binding = /^\s*\/\/ Rust failure: (\w+::\w+(?:\(_\))?)$/u.exec(line);
    if (binding !== null) pendingFailures.push(binding[1]);
    const reason = /^\s*(JOSE_ERROR_REASON_[A-Z0-9_]+)\s*=/u.exec(line);
    if (reason === null) continue;
    for (const identity of pendingFailures) {
      if (failureBindings.has(identity)) throw new TypeError("native failure has multiple schema reasons");
      failureBindings.set(identity, reason[1]);
    }
    pendingFailures = [];
  }
  if (pendingFailures.length !== 0) throw new TypeError("native failure lacks a schema reason");
  const transportBindings = [...schema.matchAll(/\/\/ Rust transport failure: (\w+::\w+)\n\s*(JOSE_JWS_TRANSPORT_ERROR_REASON_[A-Z_]+)\s*=/gu)];
  if (transportBindings.length === 0 || new Set(transportBindings.map(([, native]) => native)).size !== transportBindings.length) {
    throw new TypeError("invalid transport reason bindings");
  }
  const transportReasons = header +
    "use super::JwsTransportErrorReason;\nuse crate::api::contract::JoseJwsTransportErrorReason;\n\n" +
    `impl JwsTransportErrorReason {
    /// Returns the operation-local transport code, distinct from the JOSE stack reason.
    #[must_use]
    pub const fn reason(&self) -> JoseJwsTransportErrorReason {
        match self {
` +
    transportBindings.map(([, native, reason]) => `            ${native} => {\n                JoseJwsTransportErrorReason::${reason}\n            }`).join("\n") +
    "\n        }\n    }\n}\n\n" +
    "pub(crate) const fn stack_reason(reason: JoseJwsTransportErrorReason) -> Option<crate::api::contract::JoseErrorReason> {\n    match reason {\n" +
    transportBindings.map(([, native, reason]) => {
      const stack = failureBindings.get(native);
      if (stack === undefined) throw new TypeError("transport failure lacks a stack projection");
      return `        JoseJwsTransportErrorReason::${reason} => Some(crate::api::contract::JoseErrorReason::${stack}),`;
    }).join("\n") +
    "\n        JoseJwsTransportErrorReason::Unspecified => None,\n    }\n}\n";
  let failureSource = header + `//! Total native failure mappings derived from schema bindings.

use crate::jwe::JweError;
use crate::jws::suites::{eddsa::JwsEddsaError, es256::JwsEs256Error};
use crate::jws::transport::JwsTransportErrorReason;
use crate::jwt::JwtError;
use crate::jwk::JwkThumbprintErrorReason;
use crate::operation_contract::jws::{JwsSignError, JwsSignErrorReason, JwsVerifyError, JwsVerifyErrorReason};
use crate::wire::{JoseWireError, JoseWireErrorConstructionError};
use reallyme_jose_proto::generated::proto::reallyme::jose::v1::JoseErrorReason;

`;
  for (const [name, input, matched] of [
    ["construction", "JoseWireErrorConstructionError", "JoseWireErrorConstructionError"],
    ["jwe", "JweError", "JweError"], ["jwt", "JwtError", "JwtError"],
    ["jwk_thumbprint", "JwkThumbprintErrorReason", "JwkThumbprintErrorReason"],
    ["jws_transport", "JwsTransportErrorReason", "JwsTransportErrorReason"],
    ["jws_sign", "JwsSignError", "JwsSignErrorReason"], ["jws_verify", "JwsVerifyError", "JwsVerifyErrorReason"],
    ["eddsa", "JwsEddsaError", "JwsEddsaError"], ["es256", "JwsEs256Error", "JwsEs256Error"],
  ]) {
    const direct = name === "construction";
    const bindings = [...failureBindings].filter(([identity]) => identity.startsWith(`${matched}::`));
    if (bindings.length === 0) throw new TypeError("native failure family lacks bindings");
    failureSource += `pub(crate) const fn ${name}(error: &${input}) -> ${direct ? "JoseErrorReason" : "JoseWireError"} {\n    match ${input === matched ? "error" : "error.reason()"} {\n`;
    failureSource += bindings.map(([identity, reason]) => `        ${identity} => ${direct ? `JoseErrorReason::${reason}` : `JoseWireError::${branch(reason.slice("JOSE_ERROR_REASON_".length))}_internal(JoseErrorReason::${reason})`},`).join("\n");
    failureSource += "\n    }\n}\n\n";
    // Internal sign/verify wrappers already expose their operation-local reasons.
    if (input === matched) {
      const method = name === "jws_transport" ? "stack_reason" : "reason";
      failureSource += `impl ${input} {
    /// Returns the JOSE stack reason without exposing caller data.
    #[must_use]
    pub const fn ${method}(&self) -> JoseErrorReason {
        ${name}(self)${direct ? "" : ".reason()"}
    }
}

`;
    }
  }
  const messageNames = schemaMessages(schema).map(message => message.name);
  if (!messageNames.includes("JoseOperationRequest") || !messageNames.includes("JoseOperationResponse") ||
      new Set(messageNames).size !== messageNames.length || messageNames.some(name => !/^Jose[A-Z]\w*$/u.test(name))) {
    throw new TypeError("invalid JOSE wire message set");
  }
  // Only schema messages participate in the public codecs. Requiring every
  // generated owner to implement the bounds also catches a lost cleanup policy.
  const wireMessages = `mod sealed {
    use super::super::proto::reallyme::jose::v1;
    pub trait Sealed: buffa::Message + serde::Serialize + serde::de::DeserializeOwned + zeroize::ZeroizeOnDrop {}
    ${messageNames.map(name => "impl Sealed for v1::" + name + " {}").join("\n")}
  }

  /// Generated JOSE messages with protobuf, ProtoJSON and drop cleanup support.
  pub trait JoseMessage: sealed::Sealed {}

  impl<T> JoseMessage for T where T: sealed::Sealed {}

  `;
  const rust = header + "use super::proto::reallyme::jose::v1::{JoseErrorReason, JoseErrorBranch};\n\n" +
    wireMessages +
    `/// Current native function ABI.\npub const NATIVE_ABI_VERSION: u32 = ${abi[0].number};\n\n` +
    limits.map(({ name, number }) => `/// Schema-defined ${name.toLowerCase().replaceAll("_", " ")}.\npub const ${name}: ${name.endsWith("SECONDS") ? "u64" : name.endsWith("DEPTH") ? "u32" : "usize"} = ${number};`).join("\n") +
    "\n\n/// Returns the branch assigned by the schema's reason family.\n#[must_use]\npub const fn error_branch(reason: JoseErrorReason) -> Option<JoseErrorBranch> {\n    match reason {\n" +
    reasons.map(({ name }) => `        JoseErrorReason::JOSE_ERROR_REASON_${name} => Some(JoseErrorBranch::${title(branch(name))}),`).join("\n") +
    "\n        JoseErrorReason::Unspecified => None,\n    }\n}\n";
  const { temporalDefaults, files: policyFiles } = policyPresets(schema, header);
  const postQuantum = postQuantumSignatures(schema);
  const external = new Set(enumeration(schema, "JoseExternalJwsAlgorithm", "JOSE_EXTERNAL_JWS_ALGORITHM_").map(value => value.name));
  const shared = enumeration(schema, "JoseSignatureAlgorithm", "JOSE_SIGNATURE_ALGORITHM_").filter(value => external.has(value.name));
  const jweKeyManagement = enumeration(schema, "JoseJweKeyManagementAlgorithm", "JOSE_JWE_KEY_MANAGEMENT_ALGORITHM_");
  const jweContentEncryption = enumeration(schema, "JoseJweContentEncryptionAlgorithm", "JOSE_JWE_CONTENT_ENCRYPTION_ALGORITHM_");
  const jweCompression = enumeration(schema, "JoseJweCompressionAlgorithm", "JOSE_JWE_COMPRESSION_ALGORITHM_");
  const typescript = header + 'import type { ReallyMeSignatureAlgorithm } from "@reallyme/crypto";\n' +
    'import { JoseErrorReason, JoseExternalJwsAlgorithm, JoseJweCompressionAlgorithm, JoseJweContentEncryptionAlgorithm, JoseJweKeyManagementAlgorithm, JoseSdkErrorCode, JoseSignatureAlgorithm } from "./generated/reallyme/jose/v1/jose_pb.js";\n\n' +
    'const externalAlgorithms = new Map<JoseSignatureAlgorithm, JoseExternalJwsAlgorithm>([\n' +
    shared.map(({name}) => `  [JoseSignatureAlgorithm.${name}, JoseExternalJwsAlgorithm.${name}],`).join("\n") +
    '\n]);\nexport const JWS_ALGORITHMS = Object.freeze([...externalAlgorithms.keys()]);\n' +
    `export const JWE_KEY_MANAGEMENT_ALGORITHMS = Object.freeze([${jweKeyManagement.map(({ name }) => `JoseJweKeyManagementAlgorithm.${name}`).join(", ")}]);\n` +
    `export const JWE_CONTENT_ENCRYPTION_ALGORITHMS = Object.freeze([${jweContentEncryption.map(({ name }) => `JoseJweContentEncryptionAlgorithm.${name}`).join(", ")}]);\n` +
    `export const JWE_COMPRESSION_ALGORITHMS = Object.freeze([${jweCompression.map(({ name }) => `JoseJweCompressionAlgorithm.${name}`).join(", ")}]);\n` +
    'export const externalJwsAlgorithm = (value: JoseSignatureAlgorithm): JoseExternalJwsAlgorithm | undefined => externalAlgorithms.get(value);\n\n' +
    'const postQuantumSignatures = new Map<JoseSignatureAlgorithm, Readonly<{ name: ReallyMeSignatureAlgorithm; slhSeedBytes: number | null }>>([\n' +
    postQuantum.map(({ name, label, slhSeedBytes }) => `  [JoseSignatureAlgorithm.${name}, { name: "${label}", slhSeedBytes: ${slhSeedBytes} }],`).join("\n") +
    '\n]);\n\nexport const postQuantumSignature = (algorithm: JoseSignatureAlgorithm) => postQuantumSignatures.get(algorithm);\n\n' +
    typescriptSdkErrorCodes(schema) +
    `export type ReallyMeJoseErrorBranch = ${branches.map(({ name }) => `"${name.toLowerCase()}"`).join(" | ")};\n\n` +
    `export const STRICT_TEMPORAL_DEFAULTS = Object.freeze({ requireExp: ${temporalDefaults.requireExp}, requireNbf: ${temporalDefaults.requireNbf}, requireIat: ${temporalDefaults.requireIat}, clockSkewSeconds: ${temporalDefaults.clockSkewSeconds}n, maxFutureIatSkewSeconds: ${temporalDefaults.maxFutureIatSkewSeconds}n });\n\n` +
    limits.map(({ name, number }) => `export const ${name} = ${number}${name.endsWith("SECONDS") ? "n" : ""};`).join("\n") +
    '\n\nexport const errorBranch = (reason: JoseErrorReason): ReallyMeJoseErrorBranch | undefined => {\n  switch (reason) {\n' +
    reasons.map(({ name }) => `    case JoseErrorReason.${name}: return "${branch(name)}";`).join("\n") +
    "\n    default: return undefined;\n  }\n};\n";
  const swiftSource = header + "enum JoseContractValues {\n" +
    `  static let nativeAbiVersion: UInt32 = ${abi[0].number}\n` +
    limits.map(({ name, number }) => `  static let ${camel(name)}: ${name.endsWith("SECONDS") ? "UInt64" : "Int"} = ${swiftNumber(number)}`).join("\n") +
    "\n}\n\n/// Schema-derived stable reason codes without caller data.\npublic enum ReallyMeJOSEErrorReason: Int, Sendable, Equatable {\n" +
    reasons.map(({ name, number }) => `  case ${swift(name)} = ${number}`).join("\n") +
    "\n\n  /// The schema branch that owns this reason.\n  public var branch: ReallyMeJOSEErrorBranch {\n    switch self {\n" +
    reasons.map(({ name }) => `    case .${swift(name)}: .${branch(name)}`).join("\n") +
    "\n    }\n  }\n\n  func validate(branch: ReallyMeJOSEErrorBranch) throws(ReallyMeJOSEError) {\n    guard self.branch == branch else { throw .malformedProviderResponse }\n  }\n}\n";
  const kotlin = header + "package me.really.jose\n\ninternal object JoseContractValues {\n" +
    `    const val NATIVE_ABI_VERSION: Int = ${abi[0].number}\n` +
    limits.map(({ name, number }) => `    const val ${name}: ${name.endsWith("SECONDS") ? "Long" : "Int"} = ${number}${name.endsWith("SECONDS") ? "L" : ""}`).join("\n") +
    "\n}\n\n/** Schema-derived stable reason codes without caller data. */\npublic enum class ReallyMeJoseErrorReason(public val code: Int, internal val branch: ReallyMeJoseErrorBranch) {\n" +
    reasons.map(({ name, number }) => `    ${name}(${number}, ReallyMeJoseErrorBranch.${branch(name).toUpperCase()}),`).join("\n") +
    "\n    ;\n    internal companion object {\n        private val byCode: Map<Int, ReallyMeJoseErrorReason> = entries.associateBy { it.code }\n        fun fromCode(code: Int): ReallyMeJoseErrorReason? = byCode[code]\n    }\n}\n";
  const families = [
    ["JoseErrorBranch", "JOSE_ERROR_BRANCH_", "ErrorBranch", "ErrorBranch", "backendInternal", "BACKEND_INTERNAL"],
    ["JoseSignatureAlgorithm", "JOSE_SIGNATURE_ALGORITHM_", "SignatureAlgorithm", "SignatureAlgorithm", "providerUnsupported", "PROVIDER_UNSUPPORTED"],
    ["JoseJweKeyManagementAlgorithm", "JOSE_JWE_KEY_MANAGEMENT_ALGORITHM_", "JWEKeyManagementAlgorithm", "KeyManagementAlgorithm", "providerUnsupported", "PROVIDER_UNSUPPORTED"],
    ["JoseJweContentEncryptionAlgorithm", "JOSE_JWE_CONTENT_ENCRYPTION_ALGORITHM_", "JWEContentEncryptionAlgorithm", "ContentEncryptionAlgorithm", "providerUnsupported", "PROVIDER_UNSUPPORTED"],
    ["JoseJweCompressionAlgorithm", "JOSE_JWE_COMPRESSION_ALGORITHM_", "JWECompressionAlgorithm", "CompressionAlgorithm", "jweUnsupportedCompressionAlgorithm", "JWE_UNSUPPORTED_COMPRESSION_ALGORITHM"],
  ];
  let swiftAlgorithms = header + "import ReallyMeJOSEProto\n\n";
  let kotlinAlgorithms = header + "package me.really.jose\n\n";
  for (const [schemaName, prefix, swiftName, converter, swiftUnknownReason, kotlinUnknownReason] of families) {
    const values = enumeration(schema, schemaName, prefix);
    const protoSwiftCase = (name) => camel(name).replace(/^(a\d+)gcm$/u, "$1Gcm").replace(/^(es\d+)k$/u, "$1K")
      .replace(/^(slhDsaSha(?:2|ke)\d+)([sf])$/u, (_match, suite, speed) => suite + speed.toUpperCase());
    const swiftCase = (name) => name === "EDDSA" ? "edDSA" : camel(name).replaceAll("ecdhEs", "ecdhES").replaceAll("gcm", "GCM");
    const kotlinCase = (name) => name === "EDDSA" ? "ED_DSA" : name.replace(/^(A\d+)GCM$/u, "$1_GCM");
    const sdkSwift = `ReallyMeJOSE${swiftName}`;
    const sdkKotlin = `ReallyMeJose${swiftName.replace("JWE", "Jwe")}`;
    if (schemaName === "JoseSignatureAlgorithm") {
      swiftAlgorithms += `func externalAlgorithm(_ value: ${sdkSwift}) throws(ReallyMeJOSEError)\n  -> ReallyMeProtoJoseExternalJwsAlgorithm\n{\n  switch value {\n` +
        shared.map(({name}) => `  case .${swiftCase(name)}: .${protoSwiftCase(name)}`).join("\n") +
        "\n  default: throw .jose(reason: .providerUnsupported)\n  }\n}\n\n";
      kotlinAlgorithms += `internal fun externalAlgorithm(value: ${sdkKotlin}): me.really.jose.v1.JoseExternalJwsAlgorithm = when (value) {\n` +
        shared.map(({name}) => `    ${sdkKotlin}.${kotlinCase(name)} -> me.really.jose.v1.JoseExternalJwsAlgorithm.JOSE_EXTERNAL_JWS_ALGORITHM_${name}`).join("\n") +
        "\n    else -> throw providerFailure()\n}\n\n";
    }
    swiftAlgorithms += `public enum ${sdkSwift}: Sendable, Equatable, CaseIterable {\n` + values.map(({ name }) => `  case ${swiftCase(name)}`).join("\n") +
      `\n\n  public init(contract: ReallyMeProto${schemaName}) throws(ReallyMeJOSEError) {\n    switch contract {\n` +
      values.map(({ name }) => `    case .${protoSwiftCase(name)}: self = .${swiftCase(name)}`).join("\n") +
      `\n    default: throw .jose(reason: .${swiftUnknownReason})\n    }\n  }\n}\n\n` +
      `func proto${converter}(\n  _ value: ${sdkSwift}\n) -> ReallyMeProto${schemaName} {\n  switch value {\n` +
      values.map(({ name }) => `  case .${swiftCase(name)}: .${protoSwiftCase(name)}`).join("\n") + "\n  }\n}\n\n";
    kotlinAlgorithms += `public enum class ${sdkKotlin} {\n` + values.map(({ name }) => `    ${kotlinCase(name)},`).join("\n") +
      `\n    ;\n    public companion object {\n        @JvmStatic\n        public fun fromContract(value: me.really.jose.v1.${schemaName}?): ${sdkKotlin} = when (value) {\n` +
      values.map(({ name }) => `            me.really.jose.v1.${schemaName}.${prefix}${name} -> ${kotlinCase(name)}`).join("\n") +
      `\n            else -> throw ReallyMeJoseException.JoseFailure(ReallyMeJoseErrorReason.${kotlinUnknownReason})\n        }\n    }\n}\n\n` +
      `internal fun proto${converter}(value: ${sdkKotlin}): me.really.jose.v1.${schemaName} = when (value) {\n` +
      values.map(({ name }) => `    ${sdkKotlin}.${kotlinCase(name)} -> me.really.jose.v1.${schemaName}.${prefix}${name}`).join("\n") + "\n}\n\n";
  }
  swiftAlgorithms += "func postQuantumSignature(_ algorithm: ReallyMeJOSESignatureAlgorithm) -> (\n  name: String, slhSeedBytes: Int?\n)? {\n  switch algorithm {\n" +
    postQuantum.map(({ name, label, slhSeedBytes }) => `  case .${camel(name)}: ("${label}", ${slhSeedBytes ?? "nil"})`).join("\n") +
    "\n  default: nil\n  }\n}\n";
  kotlinAlgorithms += "internal data class PostQuantumSignature(val name: String, val slhSeedBytes: Int?)\n\n" +
    "internal fun postQuantumSignature(algorithm: ReallyMeJoseSignatureAlgorithm): PostQuantumSignature? = when (algorithm) {\n" +
    postQuantum.map(({ name, label, slhSeedBytes }) => `    ReallyMeJoseSignatureAlgorithm.${name} -> PostQuantumSignature("${label}", ${slhSeedBytes})`).join("\n") +
    "\n    else -> null\n}\n";
  const tsGenerated = readFileSync(new URL("packages/ts/src/proto/generated/reallyme/jose/v1/jose_pb.ts", root), "utf8");
  const tsTypes = [...tsGenerated.matchAll(/^export type (\w+)/gmu)].map((value) => value[1]);
  const tsValues = [...tsGenerated.matchAll(/^export (?:const|enum) (\w+)/gmu)].map((value) => value[1]);
  const exports = header + `export {\n${tsValues.map((name) => `  ${name},`).join("\n")}\n} from "./proto/generated/reallyme/jose/v1/jose_pb.js";\n` +
    `export type {\n${tsTypes.map((name) => `  ${name},`).join("\n")}\n} from "./proto/generated/reallyme/jose/v1/jose_pb.js";\n`;
  const formattedRust = spawnSync("rustfmt", ["--edition", "2021", "--emit", "stdout"], { input: rust, encoding: "utf8" });
  if (formattedRust.status !== 0) throw new TypeError("formatting schema-derived Rust values failed");
  const formattedFailures = spawnSync("rustfmt", ["--edition", "2021", "--emit", "stdout"], { input: failureSource, encoding: "utf8" });
  if (formattedFailures.status !== 0) throw new TypeError("formatting schema-derived failure mappings failed");
  const formattedTransportReasons = spawnSync("rustfmt", ["--edition", "2021", "--emit", "stdout"], { input: transportReasons, encoding: "utf8" });
  if (formattedTransportReasons.status !== 0) throw new TypeError("formatting transport reason mappings failed");
  const protocol = spawnSync("buf", ["build", "contracts", "--exclude-source-info", "--as-file-descriptor-set", "-o", "-#format=json"], {
    cwd: root,
    encoding: "utf8",
  });
  if (protocol.status !== 0) throw new TypeError("cannot compile JOSE JSON schemas");
  const transport = spawnSync("buf", ["build", "--exclude-source-info", "--as-file-descriptor-set", "-o", "-#format=json"], {cwd: root, encoding: "utf8"});
  if (transport.status !== 0) throw new TypeError("cannot compile JOSE operation schema");
  const document = readDescriptor(protocol.stdout);
  const operations = readDescriptor(transport.stdout);
  const files = new Map([
    ...adapterProofs(schema, header),
    ...jwsOwners(schema),
    ...nativeAbi(schema, header,
      readFileSync(new URL("crates/ffi/include/reallyme_jose.h", root), "utf8"),
      readFileSync(new URL("packages/kotlin/src/main/kotlin/me/really/jose/ReallyMeJoseNative.kt", root), "utf8")),
    ...sdkModels(operations, header, schema),
    ...protocolReaders(document, operations, header),
    ...jwkProjections(operations, document, header),
    ...protectedHeaders(document, header),
    ...nativeProjections(schema, header),
    ...nativeSelectors(schema, header, document),
    ...policyFiles,
    ...sdkVerification(schema, header),
    ["crates/jose/src/map_failure.rs", formattedFailures.stdout],
    ["crates/jose/src/jws/transport/map_reason.rs", formattedTransportReasons.stdout],
    ["crates/proto/src/generated/package.rs", header + `/// Canonical protobuf package for ReallyMe JOSE boundary messages.\npub const JOSE_PROTO_PACKAGE: &str = "${packageName}";\n`],
    ["crates/proto/src/generated/contract_values.rs", formattedRust.stdout],
    ["packages/ts/src/proto/contract-values.ts", typescript],
    ["packages/swift/Sources/ReallyMeJOSE/ContractValues.swift", swiftSource],
    ["packages/kotlin/src/main/kotlin/me/really/jose/ContractValues.kt", kotlin],
    ["packages/swift/Sources/ReallyMeJOSE/ContractAlgorithms.swift", swiftAlgorithms.trimEnd() + "\n"],
    ["packages/kotlin/src/main/kotlin/me/really/jose/ContractAlgorithms.kt", kotlinAlgorithms.trimEnd() + "\n"],
    ["packages/ts/src/proto.ts", exports],
    ...swiftCleanup(schema, header),
  ]);
  // The independent audit reader is outside the SDK projection inventory.
  // Keep it in the same clean regeneration and byte comparison.
  const reader = header + vectorReader(document);
  const publication = publicationBindings(document, readFileSync(new URL(publicationSchema, root)), header);
  const projections = new Map(files);
  files.set("tools/vector-audit/src/vector_contract.rs", reader);
  files.set("tools/panva-goldens/bindings/vector_contract.mjs", header + vectorWriter(document));
  for (const [path, content] of publication) files.set(path, content);
  function emit(relative, content) {
    const path = fileURLToPath(new URL(relative, root));
    if (check) {
      if (readFileSync(path, "utf8") !== content) throw new TypeError("schema-derived contract values are stale");
    } else {
      mkdirSync(new URL(".", new URL(relative, root)), { recursive: true });
      writeFileSync(path, content);
    }
  }
  for (const [relative, content] of files) emit(relative, content);
  emit("gen/projections/jose.json", projectionInventory(projections));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (process.argv.slice(2).some((value) => value !== "--check")) throw new TypeError("unsupported generation argument");
  generateContractValues({ check: process.argv.includes("--check") });
}
