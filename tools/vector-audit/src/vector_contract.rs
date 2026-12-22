// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

// @generated from vectors.proto by scripts/generate-contract-values.mjs.

pub(super) trait VectorFile: Sized {
    fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error>;
}

impl EmbeddedDocument {
    pub(super) fn has_duplicate_members(bytes: &[u8]) -> Result<bool, serde_json::Error> {
        use serde::de::{MapAccess, SeqAccess, Visitor};
        struct Report(bool);
        struct Inspect;
        impl<'de> serde::Deserialize<'de> for Report {
            fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
                input.deserialize_any(Inspect)
            }
        }
        impl<'de> Visitor<'de> for Inspect {
            type Value = Report;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON value")
            }
            fn visit_bool<E>(self, _: bool) -> Result<Report, E> {
                Ok(Report(false))
            }
            fn visit_i64<E>(self, _: i64) -> Result<Report, E> {
                Ok(Report(false))
            }
            fn visit_u64<E>(self, _: u64) -> Result<Report, E> {
                Ok(Report(false))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Report, E> {
                Ok(Report(false))
            }
            fn visit_str<E>(self, _: &str) -> Result<Report, E> {
                Ok(Report(false))
            }
            fn visit_unit<E>(self) -> Result<Report, E> {
                Ok(Report(false))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Report, A::Error> {
                let mut found = false;
                while let Some(item) = seq.next_element::<Report>()? {
                    found |= item.0;
                }
                Ok(Report(found))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Report, A::Error> {
                let mut seen = std::collections::HashSet::new();
                let mut found = false;
                while let Some(key) = map.next_key::<String>()? {
                    found |= !seen.insert(key);
                    found |= map.next_value::<Report>()?.0;
                }
                Ok(Report(found))
            }
        }
        serde_json::from_slice::<Report>(bytes).map(|report| report.0)
    }
}

#[derive(Clone, PartialEq, serde::Deserialize)]
#[serde(transparent)]
pub(super) struct EmbeddedDocument {
    pub(super) value: serde_json::Value,
}

impl VectorFile for EmbeddedDocument {
    fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    pub(super) schema: String,
    pub(super) suites: Vec<ManifestSuite>,
}

impl VectorFile for Manifest {
    fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ManifestSuite {
    pub(super) id: String,
    pub(super) path: String,
    pub(super) case_count: u64,
    pub(super) source: String,
}

#[derive(serde::Deserialize)]
pub(super) struct JwsSuite {
    pub(super) schema: String,
    pub(super) suite: String,
    pub(super) cases: Vec<JwsCase>,
}

impl VectorFile for JwsSuite {
    fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

#[derive(serde::Deserialize)]
pub(super) struct JwsCase {
    pub(super) id: String,
    pub(super) alg: String,
    pub(super) compact: String,
    pub(super) public_key_hex: String,
    pub(super) payload_utf8: Option<String>,
    pub(super) expected_valid: Option<bool>,
    pub(super) expected_error: Option<String>,
}

#[derive(serde::Deserialize)]
pub(super) struct SignedJwtSuite {
    pub(super) schema: String,
    pub(super) suite: String,
    pub(super) cases: Vec<SignedJwtCase>,
}

impl VectorFile for SignedJwtSuite {
    fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

#[derive(serde::Deserialize)]
pub(super) struct SignedJwtCase {
    pub(super) id: String,
    pub(super) alg: String,
    pub(super) compact: String,
    pub(super) public_key_hex: String,
    pub(super) verification_jwk: EmbeddedDocument,
    pub(super) now_unix: Option<i64>,
    pub(super) expected_claims_json: Option<EmbeddedDocument>,
    pub(super) expected_error: Option<String>,
}

#[derive(serde::Deserialize)]
pub(super) struct UnsignedJwtSuite {
    pub(super) schema: String,
    pub(super) suite: String,
    pub(super) cases: Vec<UnsignedJwtCase>,
}

impl VectorFile for UnsignedJwtSuite {
    fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

#[derive(serde::Deserialize)]
pub(super) struct UnsignedJwtCase {
    pub(super) id: String,
    pub(super) compact: String,
    pub(super) expected_claims_json: Option<EmbeddedDocument>,
    pub(super) expected_error: Option<String>,
}

#[derive(serde::Deserialize)]
pub(super) struct JweSuite {
    pub(super) schema: String,
    pub(super) suite: String,
    pub(super) cases: Vec<JweCase>,
}

impl VectorFile for JweSuite {
    fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

#[derive(serde::Deserialize)]
pub(super) struct JweCase {
    pub(super) id: String,
    pub(super) alg: String,
    pub(super) enc: String,
    pub(super) zip: Option<String>,
    pub(super) cek_hex: Option<String>,
    pub(super) protected_header: EmbeddedDocument,
    pub(super) compact: String,
    pub(super) expected_plaintext_json: Option<EmbeddedDocument>,
    pub(super) expected_error: Option<String>,
    pub(super) derived_cek_hex: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PanvaSuite {
    pub(super) schema: String,
    pub(super) suite: String,
    pub(super) cases: Vec<PanvaCase>,
    pub(super) source: String,
    pub(super) note: String,
}

impl VectorFile for PanvaSuite {
    fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PanvaCase {
    pub(super) id: String,
    pub(super) format: String,
    pub(super) alg: String,
    pub(super) enc: Option<String>,
    pub(super) compact: String,
    pub(super) public_key_hex: Option<String>,
    pub(super) payload_utf8: Option<String>,
    pub(super) verification_jwk: Option<EmbeddedDocument>,
    pub(super) expected_claims_json: Option<EmbeddedDocument>,
    pub(super) protected_header: Option<EmbeddedDocument>,
    pub(super) expected_plaintext_json: Option<EmbeddedDocument>,
    pub(super) derived_cek_hex: Option<String>,
    pub(super) source: String,
    pub(super) expected_valid: Option<bool>,
    pub(super) plaintext_json_utf8: Option<String>,
    pub(super) recipient_private_key_hex: Option<String>,
    pub(super) recipient_public_key_sec1_hex: Option<String>,
}
