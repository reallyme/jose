// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";
import { schemaMessages } from "./read-proto-schema.mjs";

// Borrowed request views must retain the caller's lifetimes. JOSE signing also
// requires NumericDate numbers, base64url and untagged audience semantics which
// cannot be represented by serializing the transport message as ProtoJSON.
const profiles = [
  ["JoseJwtTemporalOptions", ["JwtTemporalValidationPolicy", "jwt/validate_temporal_claims", "pub ", "", "Debug, Clone, Copy"]],
  ["JoseJwtTemporalValidationPolicy", ["JwtClaimsValidationPolicy", "jwt/validate_registered_claims", "pub ", "<'a>", "Clone, Copy"]],
  ["JoseJwePolicy", ["CompactJwePolicy", "jwe/validate_header", "pub ", "<'a>", "Clone, Copy"]],
  ["JoseJweProtectedHeader", ["CompactJweProtectedHeader", "jwe/validate_header", "pub ", ""]],
  ["JoseJweProtectedHeader", ["RawCompactJweProtectedHeader", "jwe/validate_header", "pub(crate) ", ""]],
  ["JoseJwsTransportFrameRequest", ["FrameCompactJwsRequest", "jws/transport/frame", "pub ", "<'a, 'policy>"]],
  ["JoseJwsTransportComposeRequest", ["ComposeCompactJwsRequest", "jws/transport/compose", "pub ", "<'a>"]],
  ["JoseJweEncryptRequest", ["CompactJweEncryptRequest", "jwe/encrypt", "pub ", "<'a>"]],
  ["JoseJweProtectedHeader", ["SerializableCompactJweProtectedHeader", "jwe/encrypt", "", "<'a>", "Serialize"]],
  ["JoseJwsEncodeX509ProtectedHeaderRequest", ["X509ProtectedHeader", "jws/encode_x509_protected_header", "", "<'a>", "Serialize"]],
  ["JoseJwtRegisteredClaims", ["RegisteredClaims", "jwt/claims/registered", "pub ", "", "Default, Clone, PartialEq, Eq, Serialize, Deserialize"]],
  ["JoseJwtHeaderEncodeOptions", ["JwtHeaderEncodeOptions", "jwt/validate_header", "pub ", "", "Clone, Zeroize, ZeroizeOnDrop"]],
  ["JoseJwtHeaderValidationPolicy", ["JwtHeaderValidationOptions", "jwt/validate_header", "pub ", "<'a>", "Debug, Clone, Copy"]],
];

function projection(name, type, field, label) {
  const optional = label === "optional";
  if (name === "JoseJwtTemporalOptions") {
    return [field, {bool: "bool", uint64: "u64"}[type], false, ""];
  }
  if (name === "JoseJwtTemporalValidationPolicy") {
    if (type === "JoseJwtTemporalOptions") return [field, "JwtTemporalValidationPolicy", false, ""];
    return [field.replace(/_constraint$/u, ""), {string: "&'a str", JoseExpectedString: "&'a str"}[type], type === "JoseExpectedString", ""];
  }
  if (name === "JoseJwePolicy") {
    if (label === "repeated") {
      const algorithm = {
        JoseJweHeaderAlgorithm: "JweKeyManagementAlgorithm",
        JoseJweContentEncryptionAlgorithm: "JweContentEncryptionAlgorithm",
        JoseJweCompressionAlgorithm: "JweCompressionAlgorithm",
      }[type];
      if (!algorithm) throw new TypeError("invalid JWE algorithm policy");
      return [field, "&'a [" + algorithm + "]", false, ""];
    }
    const kind = {JoseExpectedBytes: "&'a [u8]", JoseExpectedString: "&'a str", bool: "bool"}[type];
    return [field, kind, type !== "bool", ""];
  }
  if (name.startsWith("JoseJwsTransport")) {
    const lifetime = name.includes("Frame") ? "'policy" : "'a";
    return [field, type === "string" ? "&'a str" : "&" + lifetime + " " + type, false, "pub "];
  }
  if (name === "JoseJwtRegisteredClaims") {
    const kind = {string: field === "jti" ? "String" : "StringOrURI", sint64: "NumericDate", JoseJwtAudience: "Vec<StringOrURI>"}[type];
    return [field, kind, true, "pub "];
  }
  if (name === "JoseJwtHeaderValidationPolicy") {
    return [field, type === "bool" ? "bool" : "&'a [&'a str]", false, ""];
  }
  if (name === "JoseJwtHeaderEncodeOptions") return [field, "String", optional, "pub(super) "];
  if (name === "JoseJwsEncodeX509ProtectedHeaderRequest") {
    if (type === "JoseExternalJwsAlgorithm") return ["alg", "&'static str", false, ""];
    if (type === "bytes" && label === "repeated") return ["x5c", "&'a [String]", false, ""];
    return [field, "&'a str", optional, ""];
  }
  const header = name === "JoseJweProtectedHeader";
  if (type === "JoseJweHeaderAlgorithm") return ["alg", "JweKeyManagementAlgorithm", false, ""];
  if (type === "JoseJweContentEncryptionAlgorithm") return ["enc", "JweContentEncryptionAlgorithm", false, ""];
  if (type === "JoseJweCompressionAlgorithm") return [header ? "zip" : "compression", "JweCompressionAlgorithm", true, ""];
  if (field === "epk_json") return ["epk", "&'a JsonValue", optional, ""];
  if (type === "bytes") return [field, header ? "String" : "&'a [u8]", optional, ""];
  if (type === "string") return [field, "&'a str", optional, ""];
  throw new TypeError("unmapped native projection field");
}

export function nativeProjections(schema, header) {
  const messages = new Map(schemaMessages(schema).map((m) => [m.name, m]));
  const outputs = new Map();
  function fieldsFor(name) {
    const body = messages.get(name)?.body.replace(/^\s*reserved [^;]+;/gmu, (value) => name === "JoseJwtTemporalValidationPolicy" ? "" : value);
    if (!body) throw new TypeError("missing projection contract");
    const fields = [...body.matchAll(/^\s*(?:(optional|repeated)\s+)?(\w+)\s+(\w+)\s*=\s*\d+;/gmu)];
    if (!fields.length || fields.length !== body.split(";").length - 1) throw new TypeError("unsupported projection shape");
    return fields;
  }
  for (const [name, [native, source, visibility, lifetime, derives]] of profiles) {
    let fields = fieldsFor(name);
    if (name === "JoseJwePolicy") {
      fields = fields.flatMap(field => field[2] === "JoseJweHeaderValidationPolicy"
        ? fieldsFor(field[2]) : [field]);
    }
    if (name === "JoseJwtTemporalValidationPolicy") {
      // The operation carries its own verification instant. The reusable
      // policy groups only the temporal options and the recipient constraints.
      for (const [, label, type, key] of fieldsFor("JoseJwtTemporalOptions")) {
        const index = fields.findIndex(([, l, t, k]) => l === label && t === type && k === key);
        if (index < 0) throw new TypeError("inconsistent temporal policies");
        fields.splice(index, 1);
      }
      fields = fields.filter(([, , type, key]) => key !== "now_unix" || type !== "uint64");
      fields.unshift(["", "", "JoseJwtTemporalOptions", "temporal_policy"]);
    }
    const members = [];
    const skeleton = Object.create(null);
    const lines = ["/// Native projection of `" + name + "`."];
    if (derives) lines.push("#[derive(" + derives + ")]");
    lines.push(visibility + "struct " + native + lifetime + " {");
    for (const [, label, type, field] of fields) {
      // Key custody and algorithm selection are separate provider arguments.
      if (name === "JoseJweEncryptRequest" && ["key", "key_management_algorithm"].includes(field)) continue;
      let [member, kind, optional, access] = projection(name, type, field, label);
      if (native === "X509ProtectedHeader") skeleton[member] = label === "repeated" ? [] : "";
      if (native === "RawCompactJweProtectedHeader") {
        kind = member === "epk" ? "JsonValue" : "String";
        members.push("const MEMBER_" + member.toUpperCase() + ': &str = "' + member + '";');
      }
      if (native === "CompactJweProtectedHeader") {
        kind = kind.replace(/^&'a str$/u, "String").replace(/^&'a JsonValue$/u, "JsonValue");
        access = "pub ";
      }
      if (!kind) throw new TypeError("invalid native field type");
      if (access) lines.push("/// Projection of `" + name + "." + field + "`.");
      if (optional && derives?.includes("Serialize")) {
        const audience = type === "JoseJwtAudience" ? 'default, deserialize_with = "deserialize_audience", serialize_with = "serialize_audience", ' : "";
        lines.push('#[serde(' + audience + 'skip_serializing_if = "Option::is_none")]');
      }
      lines.push(access + member + ": " + (optional ? "Option<" + kind + ">" : kind) + ",");
    }
    lines.push("}", ...members);
    if (native === "X509ProtectedHeader") {
      lines.push("const HEADER_OVERHEAD: usize = " + Buffer.byteLength(JSON.stringify(skeleton)) + ";");
    }
    const formatted = spawnSync("rustfmt", ["--edition", "2021", "--emit", "stdout"], {input: header + lines.join("\n"), encoding: "utf8"});
    if (formatted.status !== 0) throw new TypeError("invalid generated JOSE projection");
    outputs.set("crates/jose/src/" + source + "." + native + ".rs", formatted.stdout);
  }
  return outputs;
}

// Protocol JSON types have different presence rules from operation envelopes.
// Inspect the compiled names directly so a schema change cannot leave an
// independent list of member names in either serializer or admission logic.
export function protectedHeaders(document, header) {
  const source = document.file.find(file => file.package === "reallyme.jose.json.v1" && file.messageType.some(message => message.name === "SignedJwtHeader"));
  const outputs = new Map();
  for (const [name, path] of [["SignedJwtHeader", "validate_header"], ["UnsignedJwtHeader", "unsigned"]]) {
    const signed = name === "SignedJwtHeader";
    const native = signed ? "JwtHeader" : name;
    const message = source?.messageType.find(value => value.name === name);
    if (!message?.field?.length) throw new TypeError("missing JWT header");
    const lines = [header, "#[derive(Clone, Serialize)]", (signed ? "pub(crate) " : "") + "struct " + native + " {"];
    const labels = [];
    for (const field of message.field) {
      if (field.type !== "TYPE_STRING" || field.label !== "LABEL_OPTIONAL" ||
          !/^[a-z][a-z0-9_]*$/u.test(field.name) || field.jsonName !== field.name ||
          (field.name !== "alg" && !field.options?.debugRedact)) throw new TypeError("unsupported JWT member");
      if (field.proto3Optional) lines.push('    #[serde(skip_serializing_if = "Option::is_none")]');
      lines.push("    " + (signed ? "pub " : "") + field.name + ": " + (field.proto3Optional ? "Option<String>" : "String") + ",");
      labels.push("const MEMBER_" + field.name.toUpperCase() + ': &str = "' + field.jsonName + '";');
    }
    if (signed) lines.push("    // Verification evidence is never a JOSE member.", "    #[serde(skip)]", "    pub embedded_key_header: bool,");
    lines.push("}", "", ...labels, "", "impl zeroize::ZeroizeOnDrop for " + native + " {}", "");
    outputs.set("crates/jose/src/jwt/" + path + "." + native + ".rs", lines.join("\n"));
  }
  return outputs;
}
