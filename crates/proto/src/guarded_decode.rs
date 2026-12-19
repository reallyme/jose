// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Read bounded fields without ordinary fragmented-input scratch storage.

use buffa::{bytes::Buf, DecodeError, FieldPayload};
use zeroize::Zeroizing;

pub(crate) fn read(
    payload: &mut FieldPayload<impl Buf>,
) -> Result<Zeroizing<Vec<u8>>, DecodeError> {
    let mut bytes = Zeroizing::new(Vec::new());
    // The runtime validated this exact field length. Reserve before copying
    // any secret so growth cannot free an earlier, unwiped allocation.
    bytes
        .try_reserve_exact(payload.remaining())
        .map_err(|_| DecodeError::MessageTooLarge)?;
    while payload.has_remaining() {
        let chunk = payload.chunk();
        bytes.extend_from_slice(chunk);
        let count = chunk.len();
        payload.advance(count);
    }
    Ok(bytes)
}

pub(crate) fn copy_with_limit(
    value: &[u8],
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, DecodeError> {
    if value.len() > limit {
        return Err(DecodeError::MessageTooLarge);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(value.len())
        .map_err(|_| DecodeError::MessageTooLarge)?;
    bytes.extend_from_slice(value);
    Ok(bytes)
}

pub(crate) fn text(mut bytes: Zeroizing<Vec<u8>>) -> Result<String, DecodeError> {
    // String reuses the initialized allocation. Reclaim the same allocation
    // on invalid UTF-8 before the conversion error can discard it.
    String::from_utf8(core::mem::take(&mut *bytes)).map_err(|error| {
        let _rejected = Zeroizing::new(error.into_bytes());
        DecodeError::InvalidUtf8
    })
}
