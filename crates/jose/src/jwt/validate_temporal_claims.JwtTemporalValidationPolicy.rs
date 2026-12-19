// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

/// Native projection of `JoseJwtTemporalOptions`.
#[derive(Debug, Clone, Copy)]
pub struct JwtTemporalValidationPolicy {
    require_exp: bool,
    require_nbf: bool,
    require_iat: bool,
    clock_skew_seconds: u64,
    max_future_iat_skew_seconds: u64,
}
