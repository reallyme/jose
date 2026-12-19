// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde::ser::SerializeSeq;
use serde::Serialize;

use super::encode;
use crate::jwt::JwtError;

#[test]
fn escaped_bytes_count_toward_the_limit() -> Result<(), JwtError> {
    let expected = br#""\n""#;
    let result = encode(
        &"\n",
        expected.len(),
        JwtError::InputTooLarge,
        JwtError::Serialization,
    )?;
    assert_eq!(result.as_slice(), expected);
    Ok(())
}

#[test]
fn a_serializer_cannot_recover_from_a_limit_failure() {
    struct SuppressFailure;
    impl Serialize for SuppressFailure {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut sequence = serializer.serialize_seq(None)?;
            assert!(sequence.serialize_element("oversized").is_err());
            sequence.end()
        }
    }

    assert!(matches!(
        encode(
            &SuppressFailure,
            4,
            JwtError::InputTooLarge,
            JwtError::Serialization
        ),
        Err(JwtError::InputTooLarge)
    ));
}

#[test]
fn invalid_map_keys_are_serialization_failures() {
    let value = std::collections::BTreeMap::from([((1, 2), 3)]);
    assert!(matches!(
        encode(&value, 64, JwtError::InputTooLarge, JwtError::Serialization),
        Err(JwtError::Serialization)
    ));
}
