// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

/// Native projection of `JoseJwtRegisteredClaims`.
#[derive(Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredClaims {
    /// Projection of `JoseJwtRegisteredClaims.iss`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<StringOrURI>,
    /// Projection of `JoseJwtRegisteredClaims.sub`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<StringOrURI>,
    /// Projection of `JoseJwtRegisteredClaims.aud`.
    #[serde(
        default,
        deserialize_with = "deserialize_audience",
        serialize_with = "serialize_audience",
        skip_serializing_if = "Option::is_none"
    )]
    pub aud: Option<Vec<StringOrURI>>,
    /// Projection of `JoseJwtRegisteredClaims.exp`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<NumericDate>,
    /// Projection of `JoseJwtRegisteredClaims.nbf`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<NumericDate>,
    /// Projection of `JoseJwtRegisteredClaims.iat`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<NumericDate>,
    /// Projection of `JoseJwtRegisteredClaims.jti`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
}
