// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::io::{Error, ErrorKind, Write};

use serde::Serialize;
use zeroize::Zeroizing;

use super::{JwkThumbprintErrorReason, JwkThumbprintMembers, MAX_JWK_THUMBPRINT_MEMBER_BYTES};

pub(super) fn encode(
    members: &JwkThumbprintMembers<'_>,
) -> Result<Zeroizing<Vec<u8>>, JwkThumbprintErrorReason> {
    members.canonical()
}

pub(super) fn encode_fields(
    canonical: &impl Serialize,
    fields: &[&str],
) -> Result<Zeroizing<Vec<u8>>, JwkThumbprintErrorReason> {
    for value in fields {
        if value.is_empty() {
            return Err(JwkThumbprintErrorReason::MissingMember);
        }
        if value.len() > MAX_JWK_THUMBPRINT_MEMBER_BYTES {
            return Err(JwkThumbprintErrorReason::MemberTooLarge);
        }
    }

    // Measure through the same serializer before allocating. Reserving once
    // avoids leaving copies of symmetric key text in abandoned reallocations,
    // including the worst case where each control byte expands to six bytes.
    let mut counter = CountBytes::default();
    serde_json::to_writer(&mut counter, canonical)
        .map_err(|_| JwkThumbprintErrorReason::LengthOverflow)?;
    encode_measured(canonical, counter.0)
}

// A reservation alone permits Vec to grow. A fixed slice ensures that a
// changed representation cannot reallocate or leave a partial digest input.
fn encode_measured(
    canonical: &impl Serialize,
    measured: usize,
) -> Result<Zeroizing<Vec<u8>>, JwkThumbprintErrorReason> {
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(measured)
        .map_err(|_| JwkThumbprintErrorReason::Allocation)?;
    bytes.resize(measured, 0);
    let mut remaining = bytes.as_mut_slice();
    serde_json::to_writer(&mut remaining, canonical)
        .map_err(|_| JwkThumbprintErrorReason::Serialization)?;
    if !remaining.is_empty() {
        return Err(JwkThumbprintErrorReason::Serialization);
    }
    Ok(bytes)
}

#[derive(Default)]
struct CountBytes(usize);

impl Write for CountBytes {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_add(bytes.len())
            .ok_or_else(|| Error::from(ErrorKind::FileTooLarge))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
#[path = "encode_required_members_tests.rs"]
mod tests;
