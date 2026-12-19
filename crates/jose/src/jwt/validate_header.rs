// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;
use std::fmt::Formatter;

use serde::de::{IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{resolve_algorithm::JwtAlgorithm, Jwk};

use super::error::JwtError;

include!("validate_header.JwtHeader.rs");

impl Drop for JwtHeader {
    fn drop(&mut self) {
        self.alg.zeroize();
        self.typ.zeroize();
        self.kid.zeroize();
    }
}

include!("validate_header.reader.rs");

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

include!("validate_header.JwtHeaderEncodeOptions.rs");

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

    /// Returns the configured protected-header `typ` value.
    #[must_use]
    pub fn typ(&self) -> Option<&str> {
        self.typ.as_deref()
    }
}

include!("validate_header.JwtHeaderValidationOptions.rs");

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
