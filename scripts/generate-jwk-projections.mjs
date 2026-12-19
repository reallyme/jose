// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";

function fields(document, pkg, name) {
  const messages = document.file.filter(file => file.package === pkg).flatMap(file => file.messageType);
  const values = messages.find(message => message.name === name)?.field;
  if (!values?.length || new Set(values.map(field => field.jsonName)).size !== values.length) {
    throw new TypeError("missing or ambiguous key projection");
  }
  return values;
}

function formatted(source) {
  const result = spawnSync("rustfmt", ["--edition", "2021", "--emit", "stdout"], {input: source, encoding: "utf8"});
  if (result.status !== 0) throw new TypeError("invalid generated key projection");
  return result.stdout;
}

// Thumbprints hash the required JOSE members, never a serialized transport
// envelope. Join the oneof to the protocol descriptors by field identity.
export function jwkProjections(transport, protocol, header) {
  const json = name => fields(protocol, "reallyme.jose.json.v1", name);
  const api = name => fields(transport, "reallyme.jose.v1", name);
  const members = new Map(json("JwkMembers").map(field => [field.name, field]));
  const types = json("JwkKeyTypes");
  const arms = api("JoseJwkThumbprintSha256Request");
  const forbidden = json("PrivateJwkMembers");
  const jws = json("CompactJwsHeader");
  const quote = JSON.stringify;
  for (const field of [...members.values(), ...types, ...forbidden, ...jws]) {
    if (!/^[a-z][a-z_]*$/u.test(field.name) || !/^[a-zA-Z]+$/u.test(field.jsonName) ||
        field.label !== "LABEL_OPTIONAL" || (field.type !== "TYPE_STRING" && field.name !== "jwk")) {
      throw new TypeError("unsupported JOSE wire name or type");
    }
  }
  if (members.get("public_key")?.jsonName !== "pub" || types.find(field => field.name === "akp")?.jsonName !== "AKP" ||
      !forbidden.some(field => field.jsonName === "priv") || jws.find(field => field.name === "alg")?.jsonName !== "alg") {
    throw new TypeError("missing RFC 9964 binding");
  }
  if (arms.length !== types.length || forbidden.some(field => !field.options?.debugRedact)) {
    throw new TypeError("incomplete key family or private member policy");
  }
  const kty = members.get("kty").jsonName;
  const variants = [], borrowed = [], decoded = [], encoded = [];
  for (const arm of arms) {
    const type = types.find(field => field.name === arm.name && field.number === arm.number);
    if (!type || arm.oneofIndex !== 0 || arm.type !== "TYPE_MESSAGE") throw new TypeError("invalid thumbprint arm");
    const label = type.jsonName;
    const variant = arm.name[0].toUpperCase() + arm.name.slice(1);
    const required = api(arm.typeName.split(".").at(-1)).map(field => {
      const member = members.get(field.name);
      if (field.type !== "TYPE_STRING" || field.label !== "LABEL_OPTIONAL" || field.proto3Optional ||
          !member || member.type !== field.type || member.proto3Optional || member.jsonName === kty) {
        throw new TypeError("unsupported required JWK member");
      }
      return member;
    });
    const names = required.map(field => field.name);
    variants.push(`/// Required members for \`${label}\` key.
    ${variant} { ${required.map(field => `/// Encoded \`${field.jsonName}\` member.\n${field.name}: &'a str,`).join("\n")} },`);
    borrowed.push(`Some(Key::${variant}(key)) => Ok(Self::${variant} { ${names.map(name => `${name}: &key.${name},`).join(" ")} }),`);
    decoded.push(`${quote(label)} => Ok(Self::${variant} { ${required.map(field => `${field.name}: member(object, ${quote(field.jsonName)})?,`).join(" ")} }),`);
    const pairs = required.map(field => [field.jsonName, field.name]);
    pairs.push([kty, quote(label)]);
    pairs.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0);
    // Serialize a fixed borrowed struct in RFC 7638 order. In particular the
    // Rust identifier public_key must retain its JOSE spelling on the wire.
    const columns = pairs.map(([key,value]) => ({
      key, value, identifier: key === kty ? "kty" : value,
    }));
    encoded.push(`Self::${variant} { ${names.join(", ")} } => {
      #[derive(serde::Serialize)]
      struct Canonical<'a> {
        ${columns.map(({key,identifier}) => `#[serde(rename = ${quote(key)})] ${identifier}: &'a str,`).join("\n")}
      }
      let canonical = Canonical { ${columns.map(({identifier,value}) => identifier === value ? identifier : identifier + ": " + value).join(", ")} };
      encode_fields(&canonical, &[${names.join(", ")}])
    },`);
  }
  const view = `/// Borrowed JWK text. Callers retain ownership and cleanup of all members,
  /// including symmetric keys. No optional metadata enters canonical encoding.
  pub enum JwkThumbprintMembers<'a> { ${variants.join("\n")} }`;
  const mapping = `use crate::api::contract::{__buffa::oneof::jose_jwk_thumbprint_sha256request::Key, JoseJwkThumbprintSha256Request};
  use super::{JwkThumbprintMembers, JwkThumbprintErrorReason, borrow_json_members::member, encode_required_members::encode_fields};
  use serde_json::{Map, Value};
  use zeroize::Zeroizing;

  impl<'a> TryFrom<&'a JoseJwkThumbprintSha256Request> for JwkThumbprintMembers<'a> {
      type Error = JwkThumbprintErrorReason;
      fn try_from(request: &'a JoseJwkThumbprintSha256Request) -> Result<Self, Self::Error> {
          match request.key.as_ref() {
              ${borrowed.join("\n")}
              None => Err(JwkThumbprintErrorReason::MissingMember),
          }
      }
  }
  impl<'a> JwkThumbprintMembers<'a> {
      pub(crate) fn from_object(object: &'a Map<String, Value>) -> Result<Self, JwkThumbprintErrorReason> {
          match member(object, ${quote(kty)})? {
              ${decoded.join("\n")}
              _ => Err(JwkThumbprintErrorReason::UnsupportedKeyType),
          }
      }
      pub(super) fn canonical(&self) -> Result<Zeroizing<Vec<u8>>, JwkThumbprintErrorReason> {
          match self { ${encoded.join("\n")} }
      }
  }`;
  const names = `pub(crate) const PRIVATE_JWK_MEMBER_NAMES: &[&str] = &[${forbidden.map(field => quote(field.jsonName)).join(", ")}];
  ${jws.map(field => `pub(crate) const HEADER_${field.name.toUpperCase()}: &str = ${quote(field.jsonName)};`).join("\n")}
  ${[...members.values()].filter(field => !["n", "e", "k"].includes(field.name)).map(field =>
    `pub(crate) const KEY_${field.name.toUpperCase()}: &str = ${quote(field.jsonName)};`).join("\n")}
  ${types.filter(field => ["akp", "okp", "ec"].includes(field.name)).map(field =>
    `pub(crate) const ${field.name.toUpperCase()}: &str = ${quote(field.jsonName)};`).join("\n")}`;
  return new Map([
    ["crates/jose/src/jwk/thumbprint_sha256.JwkThumbprintMembers.rs", formatted(header + view)],
    ["crates/jose/src/jwk/borrow_contract_members.rs", formatted(header + mapping)],
    ["crates/jose/src/jwk/member_names.rs", formatted(header + names)],
  ]);
}
