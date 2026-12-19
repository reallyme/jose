// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{map_keypair_generation_error, CryptoError, JweError};

#[test]
fn preserves_entropy_failure_without_mislabeling_invalid_key_material() {
    assert!(matches!(
        map_keypair_generation_error(CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE),
        JweError::Randomness
    ));
    assert!(matches!(
        map_keypair_generation_error(CryptoError::PRIMITIVE_INVALID_KEY),
        JweError::InvalidKeyAgreementKey
    ));
}

#[test]
fn rejects_failed_agreement_before_encoding_ephemeral_key() {
    let request = super::CompactJweEncryptRequest::new(
        b"payload",
        crate::jwe::JweContentEncryptionAlgorithm::A128Gcm,
    );
    let mut encoded = false;
    let result = super::prepare_ecdh_es_cek(
        &request,
        b"recipient",
        Ok((Vec::new(), crate::Zeroizing::new(vec![1]))),
        |private, recipient| {
            assert_eq!(private, &[1]);
            assert_eq!(recipient, b"recipient");
            Err(CryptoError::PRIMITIVE_INVALID_KEY)
        },
        |_| {
            encoded = true;
            Err(JweError::InvalidHeader)
        },
    );
    assert!(matches!(result, Err(JweError::InvalidKeyAgreementKey)));
    assert!(!encoded);
}

#[test]
fn protects_provider_output_even_when_rejected_before_jwk_validation() {
    fn requires_cleanup<T: zeroize::ZeroizeOnDrop>() {}
    requires_cleanup::<super::PreparedJweEncryptionKey>();

    let mut nested = crate::JsonValue::String("private".into());
    for _ in 0..10_000 {
        nested = crate::JsonValue::Array(vec![nested]);
    }
    let result = super::PreparedJweEncryptionKey::new(
        super::JweKeyManagementAlgorithm::EcdhEs,
        crate::Zeroizing::new(vec![0; 16]),
        vec![1],
        Some(nested),
    );
    assert!(matches!(result, Err(JweError::InvalidEncryptedKey)));
}
