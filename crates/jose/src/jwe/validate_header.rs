// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;
use std::fmt::Formatter;

use serde::de::{IgnoredAny, MapAccess, Visitor};
use serde::Deserialize;
use serde_json::Map;
use zeroize::{Zeroize, Zeroizing};

use crate::zeroize_json::zeroize_json_value;
use crate::JsonValue;
use reallyme_codec::base64url::bytes_to_base64url;

use super::JweError;

mod algorithms;
mod policy_debug;

pub use algorithms::{
    JweCompressionAlgorithm, JweContentEncryptionAlgorithm, JweKeyManagementAlgorithm,
};

include!("validate_header.CompactJweProtectedHeader.rs");

impl<'de> Deserialize<'de> for CompactJweProtectedHeader {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = RawCompactJweProtectedHeader::deserialize(deserializer)?;
        Self::try_from(raw).map_err(serde::de::Error::custom)
    }
}

impl Drop for CompactJweProtectedHeader {
    fn drop(&mut self) {
        self.kid.zeroize();
        self.apu.zeroize();
        self.apv.zeroize();
        if let Some(epk) = self.epk.take() {
            zeroize_json_value(epk);
        }
        self.typ.zeroize();
        self.cty.zeroize();
    }
}

include!("validate_header.RawCompactJweProtectedHeader.rs");

impl Drop for RawCompactJweProtectedHeader {
    fn drop(&mut self) {
        self.alg.zeroize();
        self.enc.zeroize();
        self.zip.zeroize();
        self.kid.zeroize();
        self.apu.zeroize();
        self.apv.zeroize();
        if let Some(epk) = self.epk.take() {
            zeroize_json_value(epk);
        }
        self.typ.zeroize();
        self.cty.zeroize();
    }
}

include!("validate_header.reader.rs");

impl TryFrom<RawCompactJweProtectedHeader> for CompactJweProtectedHeader {
    type Error = JweError;

    fn try_from(mut value: RawCompactJweProtectedHeader) -> Result<Self, Self::Error> {
        let alg = JweKeyManagementAlgorithm::parse(&value.alg)?;
        if value.apu.is_some() && value.apu == value.apv {
            return Err(JweError::InvalidHeader);
        }
        validate_jwe_header_structure(
            alg,
            value.epk.is_some(),
            value.apu.is_some(),
            value.apv.is_some(),
        )?;
        Ok(Self {
            alg,
            enc: JweContentEncryptionAlgorithm::parse(&value.enc)?,
            zip: value
                .zip
                .as_deref()
                .map(JweCompressionAlgorithm::parse)
                .transpose()?,
            kid: value.kid.take(),
            apu: value.apu.take(),
            apv: value.apv.take(),
            epk: value.epk.take(),
            typ: value.typ.take(),
            cty: value.cty.take(),
        })
    }
}

include!("validate_header.PublicEpkJwk.rs");

include!("validate_header.CompactJwePolicy.rs");

impl<'a> CompactJwePolicy<'a> {
    /// Builds a compact-JWE policy from the permitted algorithm sets.
    #[must_use]
    pub const fn new(
        allowed_key_management_algorithms: &'a [JweKeyManagementAlgorithm],
        allowed_content_encryption_algorithms: &'a [JweContentEncryptionAlgorithm],
    ) -> Self {
        Self {
            allowed_key_management_algorithms,
            allowed_content_encryption_algorithms,
            allowed_compression_algorithms: &[],
            require_kid: false,
            expected_kid: None,
            expected_typ: None,
            expected_cty: None,
            expected_apu: None,
            expected_apv: None,
        }
    }

    /// Permits the selected protected-header compression algorithms.
    ///
    /// An empty slice, which is the default, rejects every `zip` value. This
    /// preserves the JOSE rule that compression must be explicitly negotiated.
    #[must_use]
    pub const fn with_allowed_compression_algorithms(
        mut self,
        algorithms: &'a [JweCompressionAlgorithm],
    ) -> Self {
        self.allowed_compression_algorithms = algorithms;
        self
    }

    /// Requires a `kid` protected-header parameter.
    #[must_use]
    pub const fn require_kid(mut self) -> Self {
        self.require_kid = true;
        self
    }

    /// Requires the protected header to carry this exact `kid` value.
    #[must_use]
    pub const fn with_expected_kid(mut self, expected_kid: &'a str) -> Self {
        self.expected_kid = Some(expected_kid);
        self
    }

    /// Requires the protected header to carry this exact `typ` value.
    #[must_use]
    pub const fn with_expected_typ(mut self, expected_typ: &'a str) -> Self {
        self.expected_typ = Some(expected_typ);
        self
    }

    /// Requires the protected header to carry this exact `cty` value.
    #[must_use]
    pub const fn with_expected_cty(mut self, expected_cty: &'a str) -> Self {
        self.expected_cty = Some(expected_cty);
        self
    }

    /// Requires this exact raw Agreement PartyUInfo value.
    #[must_use]
    pub const fn with_expected_apu(mut self, expected_apu: &'a [u8]) -> Self {
        self.expected_apu = Some(expected_apu);
        self
    }

    /// Requires this exact raw Agreement PartyVInfo value.
    #[must_use]
    pub const fn with_expected_apv(mut self, expected_apv: &'a [u8]) -> Self {
        self.expected_apv = Some(expected_apv);
        self
    }

    pub(crate) fn validate(&self, header: &CompactJweProtectedHeader) -> Result<(), JweError> {
        if !self.allowed_key_management_algorithms.contains(&header.alg) {
            return Err(JweError::UnsupportedKeyManagementAlgorithm);
        }
        if !self
            .allowed_content_encryption_algorithms
            .contains(&header.enc)
        {
            return Err(JweError::UnsupportedContentEncryptionAlgorithm);
        }
        if let Some(compression) = header.zip {
            if !self.allowed_compression_algorithms.contains(&compression) {
                return Err(JweError::UnsupportedCompressionAlgorithm);
            }
        }
        if self.require_kid && header.kid.is_none() {
            return Err(JweError::MissingRequiredHeaderParameter);
        }
        if let Some(expected) = self.expected_kid {
            if header.kid.as_deref() != Some(expected) {
                return Err(JweError::KidPolicyMismatch);
            }
        }
        if let Some(expected) = self.expected_typ {
            if !header
                .typ
                .as_deref()
                .is_some_and(|actual| crate::match_media_type::match_media_type(actual, expected))
            {
                return Err(JweError::TypPolicyMismatch);
            }
        }
        if let Some(expected) = self.expected_cty {
            if !header
                .cty
                .as_deref()
                .is_some_and(|actual| crate::match_media_type::match_media_type(actual, expected))
            {
                return Err(JweError::CtyPolicyMismatch);
            }
        }
        if !party_matches(self.expected_apu, header.apu.as_deref()) {
            return Err(JweError::ApuPolicyMismatch);
        }
        if !party_matches(self.expected_apv, header.apv.as_deref()) {
            return Err(JweError::ApvPolicyMismatch);
        }
        validate_jwe_header_structure(
            header.alg,
            header.epk.is_some(),
            header.apu.is_some(),
            header.apv.is_some(),
        )
    }
}

fn party_matches(expected: Option<&[u8]>, encoded: Option<&str>) -> bool {
    let Some(expected) = expected else {
        return true;
    };
    let Some(encoded) = encoded else {
        return false;
    };
    // Bound the temporary by the admitted header and wipe identifiers even
    // when the expected party does not match the received value.
    if crate::measure_encoding::base64url_len(expected.len()) != Some(encoded.len()) {
        return false;
    }
    let canonical = zeroize::Zeroizing::new(bytes_to_base64url(expected));
    canonical.as_str() == encoded
}

pub(crate) const fn validate_jwe_header_structure(
    alg: JweKeyManagementAlgorithm,
    has_epk: bool,
    has_apu: bool,
    has_apv: bool,
) -> Result<(), JweError> {
    match alg {
        JweKeyManagementAlgorithm::Direct if has_epk || has_apu || has_apv => {
            Err(JweError::InvalidHeader)
        }
        JweKeyManagementAlgorithm::EcdhEs if !has_epk => {
            Err(JweError::MissingRequiredHeaderParameter)
        }
        JweKeyManagementAlgorithm::Direct | JweKeyManagementAlgorithm::EcdhEs => Ok(()),
    }
}
