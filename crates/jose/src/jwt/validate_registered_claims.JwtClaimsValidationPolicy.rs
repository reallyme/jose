// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

/// Native projection of `JoseJwtTemporalValidationPolicy`.
#[derive(Clone, Copy)]
pub struct JwtClaimsValidationPolicy<'a> {
    temporal_policy: JwtTemporalValidationPolicy,
    expected_audience: &'a str,
    expected_issuer: Option<&'a str>,
    expected_subject: Option<&'a str>,
}
