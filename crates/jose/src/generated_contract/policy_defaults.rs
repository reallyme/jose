// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

use crate::jwe::{JweContentEncryptionAlgorithm, JweKeyManagementAlgorithm};

pub(crate) const OPENID_KEY_MANAGEMENT: &[JweKeyManagementAlgorithm] = &[
    JweKeyManagementAlgorithm::EcdhEs,
    JweKeyManagementAlgorithm::Direct,
];
pub(crate) const OPENID_CONTENT_ENCRYPTION: &[JweContentEncryptionAlgorithm] = &[
    JweContentEncryptionAlgorithm::A128Gcm,
    JweContentEncryptionAlgorithm::A192Gcm,
    JweContentEncryptionAlgorithm::A256Gcm,
];

impl crate::jwt::JwtHeaderEncodeOptions {
    /// Returns encode options for a conventional `typ = "JWT"` header.
    #[must_use]
    pub fn jwt() -> Self {
        Self::new(Some("JWT".to_owned()))
    }
}

impl crate::jwt::JwtHeaderValidationOptions<'_> {
    /// Returns the default signed-JWT policy used by verifier helpers.
    ///
    /// Require explicit `typ: JWT` so a signature issued for a generic JWS
    /// cannot be reused as a JWT with the same key. Legacy issuers can opt in
    /// to missing `typ` through [`Self::new`].
    #[must_use]
    pub const fn standard_jwt() -> Self {
        Self::new(false, false, &["JWT"])
    }
}

impl crate::jwt::JwtTemporalValidationPolicy {
    /// Returns a verifier-grade default policy that requires expiration.
    #[must_use]
    pub const fn strict() -> Self {
        Self::new(
            true,
            false,
            false,
            reallyme_jose_proto::generated::contract_values::DEFAULT_TEMPORAL_SKEW_SECONDS,
            reallyme_jose_proto::generated::contract_values::DEFAULT_TEMPORAL_SKEW_SECONDS,
        )
    }
}

impl crate::jwe::CompactJwePolicy<'_> {
    /// Policy for OpenID4VP `direct_post.jwt` response payloads.
    #[must_use]
    pub const fn openid4vp_direct_post_jwt() -> Self {
        Self::new(OPENID_KEY_MANAGEMENT, OPENID_CONTENT_ENCRYPTION)
    }
}

#[cfg(test)]
#[path = "policy_defaults_tests.rs"]
mod tests;
