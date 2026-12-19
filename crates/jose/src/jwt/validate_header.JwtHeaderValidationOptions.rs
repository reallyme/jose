// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

/// Native projection of `JoseJwtHeaderValidationPolicy`.
#[derive(Debug, Clone, Copy)]
pub struct JwtHeaderValidationOptions<'a> {
    allow_missing_typ: bool,
    allow_embedded_key_header: bool,
    accepted_typ_values: &'a [&'a str],
}
