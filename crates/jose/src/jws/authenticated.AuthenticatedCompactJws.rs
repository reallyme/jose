// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

/// Protected header and payload bytes released only after JWS verification.
pub struct AuthenticatedCompactJws {
    protected_header: Zeroizing<Vec<u8>>,
    payload: Zeroizing<Vec<u8>>,
}

type AuthenticatedCompactJwsIntoParts =
    fn(AuthenticatedCompactJws) -> (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);
const _: AuthenticatedCompactJwsIntoParts = AuthenticatedCompactJws::into_parts;
type AuthenticatedCompactJwsIntoPayload = fn(AuthenticatedCompactJws) -> Zeroizing<Vec<u8>>;
const _: AuthenticatedCompactJwsIntoPayload = AuthenticatedCompactJws::into_payload;
