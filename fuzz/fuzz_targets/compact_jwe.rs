// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fuzz compact JWE parsing and fail-closed direct-key decryption.

#![no_main]

use libfuzzer_sys::fuzz_target;
use reallyme_jose::jwe::{
    decrypt_compact_jwe_bytes, CompactJwePolicy, DirectJweKeyResolver, JweCompressionAlgorithm,
    JweContentEncryptionAlgorithm, JweKeyManagementAlgorithm,
};

const A128GCM_KEY: [u8; 16] = [0u8; 16];
const A256GCM_KEY: [u8; 32] = [0u8; 32];
const DEFLATE_ONLY: [JweCompressionAlgorithm; 1] = [JweCompressionAlgorithm::Deflate];

fuzz_target!(|data: &[u8]| {
    if let Ok(input) = core::str::from_utf8(data) {
        let resolver = DirectJweKeyResolver::new(&A128GCM_KEY);
        let _ = decrypt_compact_jwe_bytes(
            input,
            &CompactJwePolicy::openid4vp_direct_post_jwt(),
            &resolver,
        );
        let compressed_policy = CompactJwePolicy::new(
            &[JweKeyManagementAlgorithm::Direct],
            &[
                JweContentEncryptionAlgorithm::A128Gcm,
                JweContentEncryptionAlgorithm::A256Gcm,
            ],
        )
        .with_allowed_compression_algorithms(&DEFLATE_ONLY);
        let _ = decrypt_compact_jwe_bytes(input, &compressed_policy, &resolver);
        let resolver_256 = DirectJweKeyResolver::new(&A256GCM_KEY);
        let _ = decrypt_compact_jwe_bytes(input, &compressed_policy, &resolver_256);
    }
});
