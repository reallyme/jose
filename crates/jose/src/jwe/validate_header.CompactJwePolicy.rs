// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

/// Native projection of `JoseJwePolicy`.
#[derive(Clone, Copy)]
pub struct CompactJwePolicy<'a> {
    allowed_key_management_algorithms: &'a [JweKeyManagementAlgorithm],
    allowed_content_encryption_algorithms: &'a [JweContentEncryptionAlgorithm],
    require_kid: bool,
    expected_kid: Option<&'a str>,
    expected_typ: Option<&'a str>,
    expected_cty: Option<&'a str>,
    expected_apu: Option<&'a [u8]>,
    expected_apv: Option<&'a [u8]>,
    allowed_compression_algorithms: &'a [JweCompressionAlgorithm],
}
