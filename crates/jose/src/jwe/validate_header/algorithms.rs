// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::jwe::JweError;

pub use crate::generated_contract::JweKeyManagementAlgorithm;

impl JweKeyManagementAlgorithm {
    pub(crate) fn parse(input: &str) -> Result<Self, JweError> {
        Self::from_jose_name(input).ok_or(JweError::UnsupportedKeyManagementAlgorithm)
    }
}

pub use crate::generated_contract::JweContentEncryptionAlgorithm;

impl JweContentEncryptionAlgorithm {
    pub(crate) fn parse(input: &str) -> Result<Self, JweError> {
        Self::from_jose_name(input).ok_or(JweError::UnsupportedContentEncryptionAlgorithm)
    }
}

pub use crate::generated_contract::JweCompressionAlgorithm;

impl JweCompressionAlgorithm {
    pub(crate) fn parse(input: &str) -> Result<Self, JweError> {
        Self::from_jose_name(input).ok_or(JweError::UnsupportedCompressionAlgorithm)
    }
}
