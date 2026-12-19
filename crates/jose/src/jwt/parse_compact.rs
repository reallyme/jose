// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::JwtError;
use crate::jws::transport::UnauthenticatedCompactJwsView;

/// Maximum accepted compact JWT size in bytes.
pub const MAX_COMPACT_JWT_BYTES: usize =
    reallyme_jose_proto::generated::contract_values::COMPACT_BYTES;

pub(crate) fn parse_compact_jwt(jwt: &str) -> Result<UnauthenticatedCompactJwsView<'_>, JwtError> {
    if jwt.len() > MAX_COMPACT_JWT_BYTES {
        return Err(JwtError::InputTooLarge);
    }
    UnauthenticatedCompactJwsView::split(jwt, JwtError::InvalidJwtFormat, JwtError::LengthOverflow)
}
