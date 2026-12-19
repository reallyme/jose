// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde_json::{Map as JsonMap, Value as JsonValue};

use super::{JwtError, JwtRegisteredClaim, JwtTemporalClaim, JwtTemporalValidationPolicy};

/// Registered-claims policy for verifier-grade signed JWT processing.
///
/// An expected audience is mandatory because signature and time validation do
/// not establish that a token was issued for the current recipient. Issuer and
/// subject constraints are optional, but become required claims when supplied.
///
/// This type intentionally does not implement `Debug`: expected claim values
/// can be correlating identifiers and must not be copied into diagnostics.
#[derive(Clone, Copy)]
pub struct JwtClaimsValidationPolicy<'a> {
    temporal_policy: JwtTemporalValidationPolicy,
    expected_audience: &'a str,
    expected_issuer: Option<&'a str>,
    expected_subject: Option<&'a str>,
}

impl<'a> JwtClaimsValidationPolicy<'a> {
    /// Builds a signed-JWT registered-claims validation policy.
    #[must_use]
    pub const fn new(
        temporal_policy: JwtTemporalValidationPolicy,
        expected_audience: &'a str,
        expected_issuer: Option<&'a str>,
        expected_subject: Option<&'a str>,
    ) -> Self {
        Self {
            temporal_policy,
            expected_audience,
            expected_issuer,
            expected_subject,
        }
    }

    /// Returns a verifier-grade policy requiring expiration and audience.
    #[must_use]
    pub const fn strict(expected_audience: &'a str) -> Self {
        Self::new(
            JwtTemporalValidationPolicy::strict(),
            expected_audience,
            None,
            None,
        )
    }

    /// Returns the temporal validation component.
    #[must_use]
    pub const fn temporal_policy(&self) -> JwtTemporalValidationPolicy {
        self.temporal_policy
    }

    /// Returns the recipient identifier that must appear in `aud`.
    #[must_use]
    pub const fn expected_audience(&self) -> &'a str {
        self.expected_audience
    }

    /// Returns the exact required issuer, when configured.
    #[must_use]
    pub const fn expected_issuer(&self) -> Option<&'a str> {
        self.expected_issuer
    }

    /// Returns the exact required subject, when configured.
    #[must_use]
    pub const fn expected_subject(&self) -> Option<&'a str> {
        self.expected_subject
    }

    fn validate(&self) -> Result<(), JwtError> {
        if self.expected_audience.is_empty()
            || self.expected_issuer.is_some_and(str::is_empty)
            || self.expected_subject.is_some_and(str::is_empty)
        {
            return Err(JwtError::InvalidClaimsPolicy);
        }
        Ok(())
    }
}

pub(super) fn validate_claims_set(
    payload: &JsonValue,
) -> Result<&JsonMap<String, JsonValue>, JwtError> {
    payload.as_object().ok_or(JwtError::InvalidClaims)
}

/// Reject claim shapes that the verifier cannot interpret before authenticating
/// the bytes. Issuers must not create tokens that this crate would reject.
pub(super) fn validate_claims_for_encoding(payload: &JsonValue) -> Result<(), JwtError> {
    let claims = validate_claims_set(payload)?;
    for claim in [
        JwtTemporalClaim::Exp,
        JwtTemporalClaim::Nbf,
        JwtTemporalClaim::Iat,
    ] {
        if claims
            .get(claim.as_str())
            .is_some_and(|value| value.as_u64().is_none_or(|time| time == 0))
        {
            return Err(JwtError::InvalidClaims);
        }
    }
    for name in [
        JwtRegisteredClaim::Issuer.as_str(),
        JwtRegisteredClaim::Subject.as_str(),
        "jti",
    ] {
        if claims
            .get(name)
            .is_some_and(|value| nonempty_string(value).is_none())
        {
            return Err(JwtError::InvalidClaims);
        }
    }
    if let Some(audience) = claims.get(JwtRegisteredClaim::Audience.as_str()) {
        validate_audience(audience, None).map_err(|_| JwtError::InvalidClaims)?;
    }
    Ok(())
}

pub(super) fn validate_registered_claims(
    payload: &JsonValue,
    policy: JwtClaimsValidationPolicy<'_>,
) -> Result<(), JwtError> {
    policy.validate()?;
    let claims = validate_claims_set(payload)?;

    let audience = claims.get(JwtRegisteredClaim::Audience.as_str()).ok_or(
        JwtError::MissingRequiredRegisteredClaim(JwtRegisteredClaim::Audience),
    )?;
    validate_audience(audience, Some(policy.expected_audience))?;
    validate_string_claim(
        claims,
        JwtRegisteredClaim::Issuer,
        policy.expected_issuer,
        JwtError::IssuerMismatch,
    )?;
    validate_string_claim(
        claims,
        JwtRegisteredClaim::Subject,
        policy.expected_subject,
        JwtError::SubjectMismatch,
    )
}

fn nonempty_string(value: &JsonValue) -> Option<&str> {
    value.as_str().filter(|text| !text.is_empty())
}

fn validate_audience(value: &JsonValue, expected: Option<&str>) -> Result<(), JwtError> {
    let entries = match value {
        JsonValue::Array(entries) => entries.as_slice(),
        _ => core::slice::from_ref(value),
    };
    if entries.is_empty() {
        return Err(JwtError::InvalidRegisteredClaimValue(
            JwtRegisteredClaim::Audience,
        ));
    }

    // Issuers check shape only. Verifiers must still inspect every element
    // after a match so a malformed trailing audience cannot be ignored.
    let mut matched = expected.is_none();
    for entry in entries {
        let audience = nonempty_string(entry).ok_or(JwtError::InvalidRegisteredClaimValue(
            JwtRegisteredClaim::Audience,
        ))?;
        matched |= Some(audience) == expected;
    }
    if matched {
        Ok(())
    } else {
        Err(JwtError::AudienceMismatch)
    }
}

fn validate_string_claim(
    claims: &JsonMap<String, JsonValue>,
    claim: JwtRegisteredClaim,
    expected: Option<&str>,
    mismatch: JwtError,
) -> Result<(), JwtError> {
    let Some(value) = claims.get(claim.as_str()) else {
        return if expected.is_some() {
            Err(JwtError::MissingRequiredRegisteredClaim(claim))
        } else {
            Ok(())
        };
    };
    let actual = nonempty_string(value).ok_or(JwtError::InvalidRegisteredClaimValue(claim))?;
    if expected.is_some_and(|expected_value| actual != expected_value) {
        return Err(mismatch);
    }
    Ok(())
}
