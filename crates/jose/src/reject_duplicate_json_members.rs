// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;
use std::fmt::Formatter;

use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer as _};
use thiserror::Error;
use zeroize::Zeroize;

#[derive(Debug, Error)]
#[error("JSON contains malformed or duplicate object members")]
pub(crate) struct DuplicateJsonMemberError;

pub(crate) fn reject_duplicate_json_members(bytes: &[u8]) -> Result<(), DuplicateJsonMemberError> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    deserializer
        .deserialize_any(DuplicateRejectingJson)
        .map_err(|_| DuplicateJsonMemberError)?;
    deserializer.end().map_err(|_| DuplicateJsonMemberError)
}

// A typed reader may ignore unknown fields or collapse repeated names.
// Inspect the same immutable bytes before handing them to that reader.
pub(crate) fn decode_unique_json<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, DuplicateJsonMemberError> {
    reject_duplicate_json_members(bytes)?;
    serde_json::from_slice(bytes).map_err(|_| DuplicateJsonMemberError)
}

struct DuplicateRejectingJson;

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct SensitiveString(String);

impl Drop for SensitiveString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<'de> Deserialize<'de> for SensitiveString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self)
    }
}

impl<'de> DeserializeSeed<'de> for DuplicateRejectingJson {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for DuplicateRejectingJson {
    type Value = ();

    fn expecting(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("JSON without duplicate object members")
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_borrowed_str<E>(self, _value: &'de str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_string<E>(self, mut value: String) -> Result<Self::Value, E> {
        value.zeroize();
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(DuplicateRejectingJson)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while seq.next_element_seed(DuplicateRejectingJson)?.is_some() {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut seen = BTreeSet::new();
        while let Some(key) = map.next_key::<SensitiveString>()? {
            if !seen.insert(key) {
                return Err(serde::de::Error::custom(DuplicateJsonMemberError));
            }
            map.next_value_seed(DuplicateRejectingJson)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::decode_unique_json;
    use serde::de::IgnoredAny;

    #[test]
    fn typed_reader_cannot_ignore_ambiguous_nested_members() {
        assert!(decode_unique_json::<IgnoredAny>(br#"[{"a":1},{"a":2}]"#).is_ok());
        for invalid in [
            br#"{"extra":[{"a":1,"\u0061":2}]}"#.as_slice(),
            b"{}{}",
            b"{",
        ] {
            assert!(decode_unique_json::<IgnoredAny>(invalid).is_err());
        }
        assert!(decode_unique_json::<u32>(b"false").is_err());
    }
}
