// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

/// Native projection of `JoseJweProtectedHeader`.
pub struct CompactJweProtectedHeader {
    /// Projection of `JoseJweProtectedHeader.algorithm`.
    pub alg: JweKeyManagementAlgorithm,
    /// Projection of `JoseJweProtectedHeader.content_encryption_algorithm`.
    pub enc: JweContentEncryptionAlgorithm,
    /// Projection of `JoseJweProtectedHeader.compression_algorithm`.
    pub zip: Option<JweCompressionAlgorithm>,
    /// Projection of `JoseJweProtectedHeader.kid`.
    pub kid: Option<String>,
    /// Projection of `JoseJweProtectedHeader.apu`.
    pub apu: Option<String>,
    /// Projection of `JoseJweProtectedHeader.apv`.
    pub apv: Option<String>,
    /// Projection of `JoseJweProtectedHeader.epk_json`.
    pub epk: Option<JsonValue>,
    /// Projection of `JoseJweProtectedHeader.typ`.
    pub typ: Option<String>,
    /// Projection of `JoseJweProtectedHeader.cty`.
    pub cty: Option<String>,
}
