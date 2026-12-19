// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

/// Native projection of `JoseJweEncryptRequest`.
pub struct CompactJweEncryptRequest<'a> {
    enc: JweContentEncryptionAlgorithm,
    plaintext: &'a [u8],
    kid: Option<&'a str>,
    apu: Option<&'a [u8]>,
    apv: Option<&'a [u8]>,
    typ: Option<&'a str>,
    cty: Option<&'a str>,
    compression: Option<JweCompressionAlgorithm>,
}
