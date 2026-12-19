// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

/// Wipe-owned forwarded text that may fail framing, inspection or verification.
pub struct UnauthenticatedCompactJws {
    compact: Zeroizing<String>,
}

type UnauthenticatedCompactJwsAsStr = fn(&UnauthenticatedCompactJws) -> &str;
const _: UnauthenticatedCompactJwsAsStr = UnauthenticatedCompactJws::as_str;
type UnauthenticatedCompactJwsIntoZeroizing = fn(UnauthenticatedCompactJws) -> Zeroizing<String>;
const _: UnauthenticatedCompactJwsIntoZeroizing = UnauthenticatedCompactJws::into_zeroizing;
