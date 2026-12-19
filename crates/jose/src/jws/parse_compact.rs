// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::jws::transport::UnauthenticatedCompactJwsView;
use zeroize::Zeroizing;

/// Maximum accepted compact JWS size in bytes.
pub const MAX_COMPACT_JWS_BYTES: usize =
    reallyme_jose_proto::generated::contract_values::COMPACT_BYTES;

pub(crate) fn parse_compact_jws<E>(
    jws: &str,
    invalid_compact: E,
    length_overflow: E,
) -> Result<UnauthenticatedCompactJwsView<'_>, E> {
    if jws.len() > MAX_COMPACT_JWS_BYTES {
        return Err(invalid_compact);
    }
    UnauthenticatedCompactJwsView::split(jws, invalid_compact, length_overflow)
}

pub(crate) fn build_sig_structure<E>(
    protected_header: &str,
    payload: &str,
    length_overflow: E,
) -> Result<Zeroizing<Vec<u8>>, E> {
    let len = protected_header
        .len()
        .checked_add(1)
        .and_then(|with_separator| with_separator.checked_add(payload.len()))
        .ok_or(length_overflow)?;

    // The encoded payload can be reversed into plaintext claims or other PII.
    // Make zeroization an invariant of the constructor so signing callers cannot
    // accidentally choose a weaker owner.
    let mut structure = Zeroizing::new(Vec::with_capacity(len));
    structure.extend_from_slice(protected_header.as_bytes());
    structure.push(b'.');
    structure.extend_from_slice(payload.as_bytes());
    Ok(structure)
}
