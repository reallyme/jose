// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";

// Ordinary ProtoJSON decoding permits aliases and loses duplicate object keys.
// Read the original member stream once, before any cryptographic operation.
export function protocolReaders(document, transport, header) {
  const outputs = new Map();
  function fields(source, pkg, name) {
    const messages = source.file.filter(file => file.package === pkg)
      .flatMap(file => file.messageType ?? []).filter(message => message.name === name);
    const result = messages[0]?.field;
    if (messages.length !== 1 || !result?.length ||
        new Set(result.map(field => field.jsonName)).size !== result.length ||
        result.some(field => !/^[a-z][a-z0-9_]*$/u.test(field.name) || !/^[a-z][a-zA-Z0-9_]*$/u.test(field.jsonName))) {
      throw new TypeError("invalid protocol projection");
    }
    return result;
  }
  const json = name => fields(document, "reallyme.jose.json.v1", name);
  const api = name => fields(transport, "reallyme.jose.v1", name);
  function emit(path, body) {
    const rust = spawnSync("rustfmt", ["--edition", "2021", "--emit", "stdout"],
      { input: header + body, encoding: "utf8" });
    if (rust.status !== 0) throw new TypeError("invalid protocol reader");
    outputs.set("crates/jose/src/" + path + ".rs", rust.stdout);
  }
  function names(name) {
    const members = json(name);
    if (members.some(field => field.type !== "TYPE_BOOL" || field.label !== "LABEL_OPTIONAL")) {
      throw new TypeError("invalid protected member classification");
    }
    return members.map(field => JSON.stringify(field.jsonName)).join(" | ");
  }

  // A key source must never be admitted just because a projection was
  // renamed. Check the relationship between the JOSE profiles explicitly.
  const embedded = json("EmbeddedKeyMembers").map(field => field.jsonName);
  const jwsFields = json("CompactJwsHeader");
  for (const member of embedded) {
    for (const policy of ["UnsupportedJweMembers", "UnsupportedUnsignedJwtMembers"]) {
      if (!json(policy).some(f => f.jsonName === member)) throw new TypeError("unclassified key source");
    }
  }
  const jwk = jwsFields.find(field => field.type === "TYPE_MESSAGE");
  if (!jwk || !embedded.includes(jwk.jsonName) ||
      !json("UnsupportedJwsMembers").some(f => f.jsonName === jwk.jsonName)) {
    throw new TypeError("unclassified JWS key source");
  }
  const jwe = api("JoseJweProtectedHeader").map(field => ({
    ...field, name: ({algorithm:"alg", content_encryption_algorithm:"enc",
      compression_algorithm:"zip", epk_json:"epk"})[field.name] ?? field.name,
  }));
  for (const [path, native, members, policy, predicate, reason] of [
    ["jws/parse_header", "JwsProtectedHeader", json("CompactJwsHeader").filter(f => !f.proto3Optional),
      "UnsupportedJwsMembers", "forbidden_protected_member", "JwsHeaderError::Invalid"],
    ["jwt/validate_header", "JwtHeader", json("SignedJwtHeader"),
      "UnsupportedSignedJwtMembers", "forbidden_signed_header_member", "JwtError::InvalidHeader"],
    ["jwt/unsigned", "UnsignedJwtHeader", json("UnsignedJwtHeader"),
      "UnsupportedUnsignedJwtMembers", "forbidden_unsigned_member", "JwtError::InvalidHeader"],
    ["jwe/validate_header", "RawCompactJweProtectedHeader", jwe,
      "UnsupportedJweMembers", "forbidden_jwe_member", "JweError::InvalidHeader"],
  ]) {
    const signed = native === "JwtHeader";
    const jws = native === "JwsProtectedHeader";
    const error = `serde::de::Error::custom(${reason})`;
    const assignments = members.map(({name}) => {
      const key = jws ? "HEADER_" : "MEMBER_";
      const read = name === "epk" ? "map.next_value::<PublicEpkJwk>()?" : "map.next_value::<String>()?";
      return `${key}${name.toUpperCase()} => scratch.${name} = Some(${read}),`;
    });
    const values = members.map(({name, proto3Optional}) => {
      if (name === "epk") return `${name}: scratch.${name}.take().map(PublicEpkJwk::into_json)`;
      if (proto3Optional) return `${name}: scratch.${name}.take()`;
      const required = `scratch.${name}.take().ok_or_else(|| ${error})?`;
      if (jws) {
        return `${name}: { let value = Zeroizing::new(${required}); JwsAlgorithm::parse(&value).map_err(serde::de::Error::custom)? }`;
      }
      return `${name}: ${required}`;
    });
    const scratchFields = members.map(({name}) => `${name}: Option<${name === "epk" ? "PublicEpkJwk" : "String"}>,`).join("\n");
    const scratchWipes = members.filter(({name}) => name !== "epk").map(({name}) => `self.${name}.zeroize();`).join("\n");
    emit(path + ".reader", `
      ${jws ? "#[derive(Clone, Debug, Eq, PartialEq)] pub(crate) struct JwsProtectedHeader { pub(crate) alg: JwsAlgorithm }" : ""}
      pub(super) fn ${predicate}(name: &str) -> bool { matches!(name, ${names(policy)}) }
      #[derive(Default)]
      struct ${native}Scratch {
        seen: BTreeSet<String>,
        ${scratchFields}
      }
      impl Drop for ${native}Scratch {
        fn drop(&mut self) {
          while let Some(mut key) = self.seen.pop_first() {
            key.zeroize();
          }
          ${scratchWipes}
        }
      }
      impl<'de> Deserialize<'de> for ${native} {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer:D) -> Result<Self,D::Error> {
          deserializer.deserialize_map(${native}Visitor)
        }
      }
      struct ${native}Visitor;
      impl<'de> Visitor<'de> for ${native}Visitor {
        type Value = ${native};
        fn expecting(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
          formatter.write_str("a JOSE protected header object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map:A) -> Result<Self::Value,A::Error> {
          let mut scratch = ${native}Scratch::default();
          ${signed ? "let mut embedded_key_header = false;" : ""}
          while let Some(key) = map.next_key::<String>()? {
            let key = Zeroizing::new(key);
            if !scratch.seen.insert((*key).clone()) { return Err(${error}); }
            match key.as_str() {
              ${assignments.join("\n")}
              ${signed ? `${names("EmbeddedKeyMembers")} => { embedded_key_header = true; let _ = map.next_value::<IgnoredAny>()?; }` : ""}
              name if ${predicate}(name) => return Err(${error}),
              _ => { let _ = map.next_value::<IgnoredAny>()?; }
            }
          }
          Ok(${native} { ${values.join(", ")}, ${signed ? "embedded_key_header," : ""} })
        }
      }`);
  }

  const epk = json("PublicEphemeralJwk");
  const members = json("JwkMembers");
  if (epk.some(f => f.type !== "TYPE_STRING" || f.proto3Optional || f.label !== "LABEL_OPTIONAL" ||
      !members.some(m => m.jsonName === f.jsonName) || (["x","y"].includes(f.name) && !f.options?.debugRedact))) {
    throw new TypeError("invalid ECDH public key projection");
  }
  emit("jwe/validate_ephemeral_key.PublicEphemeralJwk", `
    #[derive(serde::Serialize)]
    pub(super) struct PublicEphemeralJwk<'a> {
      ${epk.map(f => `#[serde(rename = "${f.jsonName}")] pub(super) ${f.name}: &'a str,`).join("\n")}
    }
    pub(super) const PUBLIC_MEMBERS: &[&str] = &[${epk.map(f=>JSON.stringify(f.jsonName)).join(", ")}];
    fn read_public_members<'a>(member_count:usize, read: impl Fn(&str)->Option<&'a str>) -> Result<PublicEphemeralJwk<'a>,JweError> {
      // All required members must exhaust the map, including for caller-built keys.
      if member_count != PUBLIC_MEMBERS.len() { return Err(JweError::InvalidKeyAgreementKey); }
      Ok(PublicEphemeralJwk {
        ${epk.map(f => `${f.name}: read("${f.jsonName}").ok_or(JweError::InvalidKeyAgreementKey)?,`).join("\n")}
      })
    }`);
  // Never decode an ephemeral key through an unconstrained JSON map. Consume
  // only public strings, rejecting unknown names before allocating their values.
  emit("jwe/validate_header.PublicEpkJwk", `
    struct PublicEpkJwk { fields: Map<String, JsonValue> }
    impl Drop for PublicEpkJwk {
      fn drop(&mut self) {
        zeroize_json_value(JsonValue::Object(core::mem::take(&mut self.fields)));
      }
    }
    impl PublicEpkJwk {
      fn into_json(mut self) -> JsonValue {
        JsonValue::Object(core::mem::take(&mut self.fields))
      }
    }
    impl<'de> Deserialize<'de> for PublicEpkJwk {
      fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self,D::Error> {
        deserializer.deserialize_map(PublicEpkJwkVisitor)
      }
    }
    struct PublicEpkJwkVisitor;
    impl<'de> Visitor<'de> for PublicEpkJwkVisitor {
      type Value = PublicEpkJwk;
      fn expecting(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a public ECDH-ES ephemeral JWK")
      }
      fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut key = PublicEpkJwk { fields: Map::new() };
        while let Some(name) = map.next_key::<String>()? {
          let mut name = Zeroizing::new(name);
          if !super::validate_ephemeral_key::PUBLIC_MEMBERS.contains(&name.as_str()) ||
             key.fields.contains_key(name.as_str()) {
            return Err(serde::de::Error::custom(JweError::InvalidHeader));
          }
          key.fields.insert(core::mem::take(&mut *name), JsonValue::String(map.next_value()?));
        }
        Ok(key)
      }
    }`);
  const ops = json("JwkOperations");
  const usage = json("JwkUsage");
  emit("jwk/usage", `
    ${usage.map(f => `pub(crate) const ${f.name.toUpperCase()}: &str = "${f.jsonName}";`).join("\n")}
    pub(crate) const OPERATIONS: &[&str] = &[${ops.map(f => JSON.stringify(f.jsonName)).join(", ")}];
    ${ops.filter(f=>["sign","verify"].includes(f.name)).map(f=>`pub(crate) const ${f.name.toUpperCase()}: &str = "${f.jsonName}";`).join("\n")}`);
  const registered = api("JoseJwtRegisteredClaims");
  for (const [scalar, source, kind, primitive, derives] of [
    ["NumericDate", "numeric_date", "TYPE_SINT64", "i64", "Zeroize, ZeroizeOnDrop, PartialOrd, Ord, "],
    ["StringOrURI", "string_or_uri", "TYPE_STRING", "String", ""],
  ]) {
    const projected = registered.filter(field => field.name !== "jti" && field.type === kind);
    if (!projected.length || projected.some(field => !field.proto3Optional)) {
      throw new TypeError("unsupported registered claim scalar");
    }
    emit("jwt/datatype/" + source + "." + scalar, `/// RFC 7519 ${scalar} projection of ${projected.map(f => f.name).join(", ")}.
      #[derive(Clone, ${derives}PartialEq, Eq, Serialize, Deserialize)]
      #[serde(transparent)]
      pub struct ${scalar}(pub ${primitive});`);
  }
  const claims = api("JoseJwtClaimsParseResult").find(f => f.name === "claims_json");
  const [audience] = api("JoseJwtAudience");
  if (claims?.type !== "TYPE_BYTES" || audience.type !== "TYPE_STRING" || audience.label !== "LABEL_REPEATED") {
    throw new TypeError("invalid claims projection");
  }
  emit("jwt/claims/any.AnyClaims", `/// Complete claim object projected from JoseJwtClaimsParseResult.claims_json.
    /// Cloning duplicates sensitive values. Each copy is cleared on drop.
    #[derive(Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(transparent)]
    pub struct AnyClaims(pub BTreeMap<String, JsonValue>);`);
  emit("jwt/claims/deserialize_audience.AudienceWire", `// RFC 7519 admits both representations of the repeated audience.
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum AudienceWire { Single(StringOrURI), Multiple(Vec<StringOrURI>) }`);
  return outputs;
}
