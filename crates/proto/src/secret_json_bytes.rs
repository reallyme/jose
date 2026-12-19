// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Keep partially decoded ProtoJSON bytes wipe-owned when Base64 fails.

use crate::generated::proto::reallyme::jose::v1::JoseErrorReason;
use buffa::Enumeration;

use crate::SecretBytes;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine;
use serde::de::{Error, Visitor};
use zeroize::Zeroizing;

// Serde requires Display; retain the generated reason rather than creating a
// second decoder error vocabulary or carrying parser/backend input text.
pub(super) struct JsonReason(pub(super) JoseErrorReason);
impl core::fmt::Display for JsonReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0.proto_name())
    }
}

// Match the pinned protobuf runtime's accepted standard and URL-safe spellings.
const CONFIG: GeneralPurposeConfig = GeneralPurposeConfig::new()
    .with_decode_allow_trailing_bits(true)
    .with_decode_padding_mode(DecodePaddingMode::Indifferent);
const STANDARD: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, CONFIG);
const URL_SAFE: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, CONFIG);

// Generated messages can be decoded directly, outside the operation envelope.
// Use its JSON ceiling here so the binary budget is still checked separately.
pub(super) const MAX_JSON_FIELD_BYTES: usize = crate::generated::contract_values::PROTO_JSON_BYTES;

pub(crate) fn deserialize<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<SecretBytes, D::Error> {
    struct Bytes;
    impl Visitor<'_> for Bytes {
        type Value = SecretBytes;

        fn expecting(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            formatter.write_str("a base64 string or null")
        }

        fn visit_unit<E: Error>(self) -> Result<Self::Value, E> {
            Ok(SecretBytes::default())
        }

        fn visit_str<E: Error>(self, value: &str) -> Result<Self::Value, E> {
            if value.len() > MAX_JSON_FIELD_BYTES {
                return Err(E::custom(JsonReason(
                    JoseErrorReason::CommonResourceLimitExceeded,
                )));
            }
            let engine = if value.bytes().any(|byte| byte == b'-' || byte == b'_') {
                &URL_SAFE
            } else {
                &STANDARD
            };
            let mut decoded = Zeroizing::new(Vec::new());
            // Decode into one already-owned allocation. decode_vec can grow an
            // ordinary backing buffer after it has received secret bytes.
            decoded
                .try_reserve_exact(value.len())
                .map_err(|_| E::custom(JsonReason(JoseErrorReason::CommonResourceLimitExceeded)))?;
            decoded.resize(value.len(), 0);
            let length = engine
                .decode_slice(value, &mut decoded)
                .map_err(|_| E::custom(JsonReason(JoseErrorReason::CommonMalformedJson)))?;
            decoded.truncate(length);
            Ok(core::mem::take(&mut *decoded).into())
        }

        fn visit_string<E: Error>(self, value: String) -> Result<Self::Value, E> {
            let encoded = Zeroizing::new(value);
            self.visit_str(&encoded)
        }
    }
    deserializer.deserialize_any(Bytes)
}

pub(crate) fn serialize<S: serde::Serializer>(
    bytes: &[u8],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::Error;
    let length = base64::encoded_len(bytes.len(), true)
        .ok_or_else(|| S::Error::custom(JsonReason(JoseErrorReason::BackendJsonSerialization)))?;
    let mut encoded = Zeroizing::new(Vec::new());
    encoded
        .try_reserve_exact(length)
        .map_err(|_| S::Error::custom(JsonReason(JoseErrorReason::BackendJsonSerialization)))?;
    encoded.resize(length, 0);
    let count = STANDARD
        .encode_slice(bytes, &mut encoded)
        .map_err(|_| S::Error::custom(JsonReason(JoseErrorReason::BackendJsonSerialization)))?;
    let output = encoded
        .get(..count)
        .ok_or_else(|| S::Error::custom(JsonReason(JoseErrorReason::BackendJsonSerialization)))?;
    let output = core::str::from_utf8(output)
        .map_err(|_| S::Error::custom(JsonReason(JoseErrorReason::BackendJsonSerialization)))?;
    serializer.serialize_str(output)
}
