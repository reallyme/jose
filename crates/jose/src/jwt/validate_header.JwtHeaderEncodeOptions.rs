// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

/// Native projection of `JoseJwtHeaderEncodeOptions`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct JwtHeaderEncodeOptions {
    /// Projection of `JoseJwtHeaderEncodeOptions.typ`.
    pub(super) typ: Option<String>,
}
