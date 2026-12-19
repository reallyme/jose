// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde_json::Value as JsonValue;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::JwtError;
use crate::reject_duplicate_json_members::reject_duplicate_json_members as reject_duplicates;

pub(crate) fn reject_duplicate_object_members(bytes: &[u8]) -> Result<(), JwtError> {
    reject_duplicates(bytes).map_err(|_| JwtError::InvalidClaims)
}

pub(super) fn serialize_claims_or_header<T: serde::Serialize>(
    value: &T,
) -> Result<crate::Zeroizing<Vec<u8>>, JwtError> {
    crate::serialize_bounded::encode(
        value,
        super::MAX_COMPACT_JWT_BYTES,
        JwtError::InputTooLarge,
        JwtError::Serialization,
    )
}

pub(crate) struct SensitiveJsonValue(JsonValue);

impl SensitiveJsonValue {
    // A JWK transfers selected strings into a separate wipe owner. Leave the
    // member names and all unconsumed values under this object's drop guard.
    pub(crate) fn as_object_mut(&mut self) -> Option<&mut serde_json::Map<String, JsonValue>> {
        self.0.as_object_mut()
    }

    #[cfg(kani)]
    pub(super) fn from_parsed_model(value: JsonValue) -> Self {
        Self(value)
    }
}

impl core::ops::Deref for SensitiveJsonValue {
    type Target = JsonValue;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl ZeroizeOnDrop for SensitiveJsonValue {}

impl Drop for SensitiveJsonValue {
    fn drop(&mut self) {
        zeroize_json_value(self.0.take());
    }
}

// A JSON object map loses evidence of duplicate members. Keep the check
// and the parse tied to the same immutable input, including in proof models.
pub(super) struct UniqueJson<'a>(&'a [u8]);

impl UniqueJson<'_> {
    pub(super) const fn bytes(&self) -> &[u8] {
        self.0
    }
}

pub(crate) fn parse_sensitive_json(bytes: &[u8]) -> Result<SensitiveJsonValue, JwtError> {
    reject_duplicate_object_members(bytes)?;
    deserialize_unique_json(UniqueJson(bytes))
}

pub(super) fn deserialize_unique_json(
    input: UniqueJson<'_>,
) -> Result<SensitiveJsonValue, JwtError> {
    serde_json::from_slice(input.bytes())
        .map(SensitiveJsonValue)
        .map_err(|_| JwtError::Serialization)
}

pub(crate) fn zeroize_json_value(value: JsonValue) {
    match value {
        JsonValue::String(mut value) => value.zeroize(),
        JsonValue::Array(values) => values.into_iter().for_each(zeroize_json_value),
        JsonValue::Object(values) => values.into_iter().for_each(|(mut key, value)| {
            key.zeroize();
            zeroize_json_value(value);
        }),
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_sensitive_json, JwtError};

    #[test]
    fn rejects_ambiguous_members_before_building_the_map() {
        for input in [
            br#"{"a":1,"\u0061":2}"#.as_slice(),
            br#"{"a":[{"b":1,"b":2}]}"#,
            br#"{"a":1}{}"#,
        ] {
            assert!(matches!(
                parse_sensitive_json(input),
                Err(JwtError::InvalidClaims)
            ));
        }
        assert!(parse_sensitive_json(br#"[{"a":1},{"a":2}]"#).is_ok());
    }
}
