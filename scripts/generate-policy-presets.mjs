// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";
import { readPreset } from "./generate-descriptor-reader.mjs";
import { schemaMessages } from "./read-proto-schema.mjs";

export function policyPresets(schema, header) {
  const presets = new Map();
  for (const [, message, name, json] of schema.matchAll(/^\/\/ Contract preset: (\w+) (\w+) = (.+)$/gmu)) {
    const value = readPreset(message, json);
    if (presets.has(name)) throw new TypeError("ambiguous policy preset");
    presets.set(name, { message, json, value });
  }
  const messages = new Map(schemaMessages(schema).map(({ name, body }) => [name, body]));
  const camel = (field) => field.replace(/_([a-z])/gu, (_, letter) => letter.toUpperCase());
  function preset(name, message, keys) {
    const binding = presets.get(name);
    if (binding?.message !== message || !messages.has(message)) throw new TypeError("missing policy preset binding");
    const fields = new Set([...messages.get(message).matchAll(/\w+ (\w+) =/gu)].map((match) => camel(match[1])));
    const { value } = binding;
    if (Object.keys(value).length !== keys.length || keys.some(key => !fields.has(key) || !Object.hasOwn(value, key))) {
      throw new TypeError("unmapped policy preset field");
    }
    return value;
  }
  const encode = preset("standard_jwt_encode", "JoseJwtHeaderEncodeOptions", ["typ"]);
  const jwt = preset("standard_jwt_header", "JoseJwtHeaderValidationPolicy",
    ["allowMissingTyp", "allowEmbeddedKeyHeader", "acceptedTypValues"]);
  const temporal = preset("strict_temporal", "JoseJwtTemporalOptions",
    ["requireExp", "requireNbf", "requireIat", "clockSkewSeconds", "maxFutureIatSkewSeconds"]);
  const jwe = preset("openid4vp", "JoseJwePolicy",
    ["allowedKeyManagementAlgorithms", "allowedContentEncryptionAlgorithms", "headerPolicy"]);
  // An unimplemented restriction must never silently become a permissive default.
  const { headerPolicy } = jwe;
  const { acceptedTypValues } = jwt;
  if (presets.size !== 4 || headerPolicy === null || typeof headerPolicy !== "object" ||
      Array.isArray(headerPolicy) || Object.keys(headerPolicy).length !== 0 ||
      ![jwe.allowedKeyManagementAlgorithms, jwe.allowedContentEncryptionAlgorithms].every(list =>
        Array.isArray(list) && list.length > 0 && list.every(item => typeof item === "string") && new Set(list).size === list.length) ||
      encode.typ !== "JWT" || !Array.isArray(acceptedTypValues) ||
      acceptedTypValues.length !== 1 || acceptedTypValues[0] !== encode.typ ||
      jwt.allowMissingTyp !== false || jwt.allowEmbeddedKeyHeader !== false ||
      temporal.requireExp !== true || typeof temporal.requireIat !== "boolean" || typeof temporal.requireNbf !== "boolean") {
    throw new TypeError("unsupported policy preset");
  }
  const nativeVariant = (identity, selector) => {
    if (!/^[A-Z][A-Z0-9_]*$/u.test(identity)) throw new TypeError("invalid policy selector identity");
    const start = schema.indexOf(`  ${identity} =`);
    if (start < 0) throw new TypeError("policy selector not found");
    const prefix = schema.slice(0, start);
    const variant = new RegExp(`// Rust variant: ${selector}\\.(\\w+)[^\\n]*\\n$`, "u").exec(prefix)?.[1];
    if (variant === undefined) throw new TypeError("policy preset lacks a native selector binding");
    return `${selector}::${variant}`;
  };
  let source = header + "use crate::jwe::{JweKeyManagementAlgorithm, JweContentEncryptionAlgorithm};\n\n";
  for (const field of ["clockSkewSeconds", "maxFutureIatSkewSeconds"]) {
    if (typeof temporal[field] !== "string" || !/^[0-9]+$/u.test(temporal[field]) ||
        !schema.includes(`JOSE_CONTRACT_LIMIT_DEFAULT_TEMPORAL_SKEW_SECONDS = ${temporal[field]};`)) throw new TypeError("temporal preset and default skew differ");
  }
  source += `pub(crate) const OPENID_KEY_MANAGEMENT: &[JweKeyManagementAlgorithm] = &[${jwe.allowedKeyManagementAlgorithms.map((value) => nativeVariant(value, "JweKeyManagementAlgorithm")).join(", ")}];\n`;
  source += `pub(crate) const OPENID_CONTENT_ENCRYPTION: &[JweContentEncryptionAlgorithm] = &[${jwe.allowedContentEncryptionAlgorithms.map((value) => nativeVariant(value, "JweContentEncryptionAlgorithm")).join(", ")}];\n`;
  source += `
impl crate::jwt::JwtHeaderEncodeOptions {
    /// Returns encode options for a conventional \`typ = "JWT"\` header.
    #[must_use]
    pub fn jwt() -> Self {
        Self::new(Some(
            "${encode.typ}".to_owned(),
        ))
    }
}

impl crate::jwt::JwtHeaderValidationOptions<'_> {
    /// Returns the default signed-JWT policy used by verifier helpers.
    ///
    /// Require explicit \`typ: JWT\` so a signature issued for a generic JWS
    /// cannot be reused as a JWT with the same key. Legacy issuers can opt in
    /// to missing \`typ\` through [\`Self::new\`].
    #[must_use]
    pub const fn standard_jwt() -> Self {
        Self::new(
            ${jwt.allowMissingTyp},
            ${jwt.allowEmbeddedKeyHeader},
            &["${acceptedTypValues[0]}"],
        )
    }
}

impl crate::jwt::JwtTemporalValidationPolicy {
    /// Returns a verifier-grade default policy that requires expiration.
    #[must_use]
    pub const fn strict() -> Self {
        Self::new(
            ${temporal.requireExp},
            ${temporal.requireNbf},
            ${temporal.requireIat},
            reallyme_jose_proto::generated::contract_values::DEFAULT_TEMPORAL_SKEW_SECONDS,
            reallyme_jose_proto::generated::contract_values::DEFAULT_TEMPORAL_SKEW_SECONDS,
        )
    }
}

impl crate::jwe::CompactJwePolicy<'_> {
    /// Policy for OpenID4VP \`direct_post.jwt\` response payloads.
    #[must_use]
    pub const fn openid4vp_direct_post_jwt() -> Self {
        Self::new(OPENID_KEY_MANAGEMENT, OPENID_CONTENT_ENCRYPTION)
    }
}

`;
  source += "#[cfg(test)]\nmod tests {\n    use super::*;\n\n    #[test]\n    fn presets_match_generated_contract_and_native_defaults() -> Result<(), serde_json::Error> {\n";
  for (const [name, { message, json }] of presets) source += `        let ${name}: crate::api::contract::${message} = serde_json::from_str(r#"${json}"# )?;\n`;
  source += `        assert_eq!(standard_jwt_encode.typ.as_deref(), crate::jwt::JwtHeaderEncodeOptions::jwt().typ());
        let header = crate::jwt::JwtHeaderValidationOptions::standard_jwt();
        assert_eq!(standard_jwt_header.allow_missing_typ, header.allow_missing_typ());
        assert_eq!(standard_jwt_header.allow_embedded_key_header, header.allow_embedded_key_header());
        assert_eq!(standard_jwt_header.accepted_typ_values.iter().map(|value| value.as_str()).collect::<Vec<_>>(), header.accepted_typ_values());
        let temporal = crate::jwt::JwtTemporalValidationPolicy::strict();
        assert_eq!(strict_temporal.require_exp, temporal.require_exp());
        assert_eq!(strict_temporal.require_nbf, temporal.require_nbf());
        assert_eq!(strict_temporal.require_iat, temporal.require_iat());
        assert_eq!(strict_temporal.clock_skew_seconds, temporal.clock_skew_seconds());
        assert_eq!(strict_temporal.max_future_iat_skew_seconds, temporal.max_future_iat_skew_seconds());
        let profile = crate::jwe::CompactJwePolicy::openid4vp_direct_post_jwt();
        for &alg in OPENID_KEY_MANAGEMENT {
            for &enc in OPENID_CONTENT_ENCRYPTION {
                let mut header = crate::jwe::CompactJweProtectedHeader {
                    alg, enc, zip: None, kid: None, apu: None, apv: None, epk: None, typ: None, cty: None,
                };
                match alg {
                    crate::jwe::JweKeyManagementAlgorithm::Direct => assert!(profile.validate(&header).is_ok()),
                    crate::jwe::JweKeyManagementAlgorithm::EcdhEs => assert!(matches!(
                        profile.validate(&header), Err(crate::jwe::JweError::MissingRequiredHeaderParameter)
                    )),
                }
                header.zip = Some(crate::jwe::JweCompressionAlgorithm::Deflate);
                assert!(matches!(profile.validate(&header), Err(crate::jwe::JweError::UnsupportedCompressionAlgorithm)));
            }
        }
        assert_eq!(openid4vp.allowed_key_management_algorithms.as_ref(), OPENID_KEY_MANAGEMENT.iter().copied().map(crate::api::contract::JoseJweHeaderAlgorithm::from).map(buffa::EnumValue::from).collect::<Vec<_>>().as_slice());
        assert_eq!(openid4vp.allowed_content_encryption_algorithms.as_ref(), OPENID_CONTENT_ENCRYPTION.iter().copied().map(crate::api::contract::JoseJweContentEncryptionAlgorithm::from).map(buffa::EnumValue::from).collect::<Vec<_>>().as_slice());
        Ok(())
    }
}
`;
  const marker = "#[cfg(test)]\nmod tests {\n";
  const split = source.indexOf(marker);
  const tests = source.slice(split + marker.length).replace(/\n\}\n$/u, "\n").replace(/^ {4}/gmu, "")
    .replace("use super::*;", "use super::{OPENID_KEY_MANAGEMENT, OPENID_CONTENT_ENCRYPTION};");
  const production = source.slice(0, split) + '#[cfg(test)]\n#[path = "policy_defaults_tests.rs"]\nmod tests;\n';
  const files = new Map();
  for (const [name, content] of [["policy_defaults.rs", production], ["policy_defaults_tests.rs", header + tests]]) {
    const formatted = spawnSync("rustfmt", ["--edition", "2021", "--emit", "stdout"], { input: content, encoding: "utf8" });
    if (formatted.status !== 0) throw new TypeError("formatting policy presets failed");
    files.set(`crates/jose/src/generated_contract/${name}`, formatted.stdout);
  }
  return { files, temporalDefaults: temporal };
}
