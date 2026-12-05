// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;
use std::fmt::Formatter;

use serde::de::{IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{resolve_algorithm::JwtAlgorithm, Jwk};

use super::error::JwtError;

#[derive(Debug, Clone, Serialize)]
pub(crate) struct JwtHeader {
    /// JOSE `alg` value.
    pub alg: String,

    /// Optional JOSE `typ` value.
    #[serde(rename = "typ", skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,

    /// Optional JOSE key identifier.
    #[serde(rename = "kid", skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,

    /// Whether an embedded key header was present in the untrusted input.
    #[serde(skip)]
    pub embedded_key_header: bool,
}

impl Drop for JwtHeader {
    fn drop(&mut self) {
        self.alg.zeroize();
        self.typ.zeroize();
        self.kid.zeroize();
    }
}

impl<'de> Deserialize<'de> for JwtHeader {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_map(JwtHeaderVisitor)
    }
}

struct JwtHeaderVisitor;

impl<'de> Visitor<'de> for JwtHeaderVisitor {
    type Value = JwtHeader;

    fn expecting(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a JWT JOSE header object")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut seen = BTreeSet::new();
        let mut alg = None;
        let mut typ = None;
        let mut kid = None;
        let mut embedded_key_header = false;

        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(serde::de::Error::custom(JwtError::InvalidHeader));
            }

            match key.as_str() {
                "alg" => alg = Some(map.next_value()?),
                "typ" => typ = Some(map.next_value()?),
                "kid" => kid = Some(map.next_value()?),
                "jwk" | "x5c" => {
                    embedded_key_header = true;
                    let _ = map.next_value::<IgnoredAny>()?;
                }
                name if forbidden_signed_header_member(name) => {
                    let _ = map.next_value::<IgnoredAny>()?;
                    return Err(serde::de::Error::custom(JwtError::InvalidHeader));
                }
                _ => {
                    let _ = map.next_value::<IgnoredAny>()?;
                }
            }
        }

        Ok(JwtHeader {
            alg: alg.ok_or_else(|| serde::de::Error::custom(JwtError::InvalidHeader))?,
            typ,
            kid,
            embedded_key_header,
        })
    }
}

pub(super) fn forbidden_signed_header_member(name: &str) -> bool {
    matches!(name, "b64" | "crit" | "cty" | "zip" | "jku" | "x5u")
}

pub(super) fn validate_signed_header(
    algorithm: &str,
    media_type: Option<&str>,
    embedded_key_header: bool,
    options: &JwtHeaderValidationOptions<'_>,
) -> Result<JwtAlgorithm, JwtError> {
    if options.accepted_typ_values.len()
        > reallyme_jose_proto::generated::contract_values::ACCEPTED_TYPE_VALUES
    {
        return Err(JwtError::InputTooLarge);
    }
    if algorithm == "none" {
        return Err(JwtError::InvalidHeader);
    }
    let algorithm =
        JwtAlgorithm::from_jose_name(algorithm).ok_or(JwtError::UnsupportedAlgorithm)?;

    let media_type_matches = media_type.map(|typ| {
        options
            .accepted_typ_values
            .iter()
            .any(|accepted| jwt_typ_matches(typ, accepted))
    });
    validate_header_policy(media_type_matches, embedded_key_header, options)?;
    Ok(algorithm)
}

pub(super) const fn validate_header_policy(
    media_type_matches: Option<bool>,
    embedded_key_header: bool,
    options: &JwtHeaderValidationOptions<'_>,
) -> Result<(), JwtError> {
    let allows_type = match media_type_matches {
        Some(matches) => matches,
        None => options.allow_missing_typ,
    };
    if !allows_type || (embedded_key_header && !options.allow_embedded_key_header) {
        return Err(JwtError::InvalidHeader);
    }
    Ok(())
}

fn jwt_typ_matches(actual: &str, accepted: &str) -> bool {
    crate::match_media_type::match_media_type(actual, accepted)
}

/// JOSE header options used when encoding signed JWTs.
/// Cloning creates another metadata owner that is wiped independently on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct JwtHeaderEncodeOptions {
    /// Optional JOSE `typ` value to emit.
    pub(super) typ: Option<String>,
}

impl core::fmt::Debug for JwtHeaderEncodeOptions {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("JwtHeaderEncodeOptions(<redacted>)")
    }
}

impl JwtHeaderEncodeOptions {
    /// Builds signed-JWT header options with an explicit optional `typ` value.
    #[must_use]
    pub const fn new(typ: Option<String>) -> Self {
        Self { typ }
    }

    /// Returns encode options for a conventional `typ = "JWT"` header.
    #[must_use]
    pub fn jwt() -> Self {
        Self::new(Some(
            crate::generated_contract::policy_defaults::JWT_TYPE.to_owned(),
        ))
    }

    /// Returns the configured protected-header `typ` value.
    #[must_use]
    pub fn typ(&self) -> Option<&str> {
        self.typ.as_deref()
    }
}

/// JOSE header validation policy for signed JWT verification.
#[derive(Debug, Clone, Copy)]
pub struct JwtHeaderValidationOptions<'a> {
    /// Allows signed JWTs that omit `typ`.
    allow_missing_typ: bool,
    /// Allows embedded `jwk` or `x5c` headers.
    allow_embedded_key_header: bool,
    /// Accepted `typ` media types. Comparison is ASCII case-insensitive and
    /// treats the optional `application/` prefix as equivalent.
    accepted_typ_values: &'a [&'a str],
}

impl<'a> JwtHeaderValidationOptions<'a> {
    /// Builds a signed-JWT header validation policy.
    #[must_use]
    pub const fn new(
        allow_missing_typ: bool,
        allow_embedded_key_header: bool,
        accepted_typ_values: &'a [&'a str],
    ) -> Self {
        Self {
            allow_missing_typ,
            allow_embedded_key_header,
            accepted_typ_values,
        }
    }

    /// Returns the default signed-JWT policy used by verifier helpers.
    ///
    /// Require explicit `typ: JWT` so a signature issued for a generic JWS
    /// cannot be reused as a JWT with the same key. Legacy issuers can opt in
    /// to missing `typ` through [`Self::new`].
    #[must_use]
    pub const fn standard_jwt() -> Self {
        Self::new(
            crate::generated_contract::policy_defaults::JWT_ALLOW_MISSING_TYPE,
            crate::generated_contract::policy_defaults::JWT_ALLOW_EMBEDDED_KEY,
            crate::generated_contract::policy_defaults::JWT_ACCEPTED_TYPES,
        )
    }

    /// Allows signed JWTs that omit `typ`.
    #[must_use]
    pub const fn allow_missing_typ(&self) -> bool {
        self.allow_missing_typ
    }

    /// Allows embedded `jwk` or `x5c` headers.
    #[must_use]
    pub const fn allow_embedded_key_header(&self) -> bool {
        self.allow_embedded_key_header
    }

    /// Returns exact accepted `typ` values.
    #[must_use]
    pub const fn accepted_typ_values(&self) -> &'a [&'a str] {
        self.accepted_typ_values
    }
}

pub(super) fn select_jwk_algorithm(jwk: &Jwk) -> Result<JwtAlgorithm, JwtError> {
    let use_ = match jwk {
        Jwk::Ec(j) => j.use_.as_deref(),
        Jwk::Okp(j) => j.use_.as_deref(),
        Jwk::Akp(j) => j.use_.as_deref(),
    };
    if use_.is_some_and(|value| value != "sig") {
        return Err(JwtError::AlgorithmMismatch);
    }

    let alg = match jwk {
        Jwk::Ec(j) => j.alg.as_deref(),
        Jwk::Okp(j) => j.alg.as_deref(),
        Jwk::Akp(j) => Some(j.alg.as_str()),
    }
    .ok_or(JwtError::MissingAlgorithm)?;

    let selected = JwtAlgorithm::from_jose_name(alg).ok_or(JwtError::UnsupportedAlgorithm)?;
    if !selected.matches_jwk(jwk) {
        return Err(JwtError::UnsupportedAlgorithm);
    }
    Ok(selected)
}

pub(super) fn select_jwk_key_id(jwk: &Jwk) -> Option<String> {
    match jwk {
        Jwk::Ec(j) => j.kid.clone(),
        Jwk::Okp(j) => j.kid.clone(),
        Jwk::Akp(j) => j.kid.clone(),
    }
}
