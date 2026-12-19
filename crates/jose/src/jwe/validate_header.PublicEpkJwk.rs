// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

struct PublicEpkJwk {
    fields: Map<String, JsonValue>,
}
impl Drop for PublicEpkJwk {
    fn drop(&mut self) {
        zeroize_json_value(JsonValue::Object(core::mem::take(&mut self.fields)));
    }
}
impl PublicEpkJwk {
    fn into_json(mut self) -> JsonValue {
        JsonValue::Object(core::mem::take(&mut self.fields))
    }
}
impl<'de> Deserialize<'de> for PublicEpkJwk {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(PublicEpkJwkVisitor)
    }
}
struct PublicEpkJwkVisitor;
impl<'de> Visitor<'de> for PublicEpkJwkVisitor {
    type Value = PublicEpkJwk;
    fn expecting(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a public ECDH-ES ephemeral JWK")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut key = PublicEpkJwk { fields: Map::new() };
        while let Some(name) = map.next_key::<String>()? {
            let mut name = Zeroizing::new(name);
            if !super::validate_ephemeral_key::PUBLIC_MEMBERS.contains(&name.as_str())
                || key.fields.contains_key(name.as_str())
            {
                return Err(serde::de::Error::custom(JweError::InvalidHeader));
            }
            key.fields.insert(
                core::mem::take(&mut *name),
                JsonValue::String(map.next_value()?),
            );
        }
        Ok(key)
    }
}
