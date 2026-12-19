// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fuzz compact JWE ECDH-ES parsing and fail-closed key agreement.

#![no_main]

use libfuzzer_sys::fuzz_target;
use reallyme_jose::jwe::{
    decrypt_compact_jwe_bytes, CompactJwePolicy, JweCompressionAlgorithm,
    JweContentEncryptionAlgorithm, JweKeyManagementAlgorithm, P256EcdhEsJweKeyResolver,
    P384EcdhEsJweKeyResolver, P521EcdhEsJweKeyResolver,
};

const P256_RECIPIENT_PRIVATE_KEY: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5,
];
const P384_RECIPIENT_PRIVATE_KEY: [u8; 48] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5,
];
const P521_RECIPIENT_PRIVATE_KEY: [u8; 66] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 5,
];
const DEFLATE_ONLY: [JweCompressionAlgorithm; 1] = [JweCompressionAlgorithm::Deflate];

fuzz_target!(|data: &[u8]| {
    if let Ok(input) = core::str::from_utf8(data) {
        let resolver_256 = P256EcdhEsJweKeyResolver::new(&P256_RECIPIENT_PRIVATE_KEY);
        let _ = decrypt_compact_jwe_bytes(
            input,
            &CompactJwePolicy::openid4vp_direct_post_jwt(),
            &resolver_256,
        );
        let policy = CompactJwePolicy::new(
            &[JweKeyManagementAlgorithm::EcdhEs],
            &[
                JweContentEncryptionAlgorithm::A128Gcm,
                JweContentEncryptionAlgorithm::A192Gcm,
                JweContentEncryptionAlgorithm::A256Gcm,
            ],
        )
        .with_allowed_compression_algorithms(&DEFLATE_ONLY);
        let _ = decrypt_compact_jwe_bytes(input, &policy, &resolver_256);
        let resolver_384 = P384EcdhEsJweKeyResolver::new(&P384_RECIPIENT_PRIVATE_KEY);
        let _ = decrypt_compact_jwe_bytes(input, &policy, &resolver_384);
        let resolver_521 = P521EcdhEsJweKeyResolver::new(&P521_RECIPIENT_PRIVATE_KEY);
        let _ = decrypt_compact_jwe_bytes(input, &policy, &resolver_521);
    }
});
