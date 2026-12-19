// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

pub(super) fn forbidden_unsigned_member(name: &str) -> bool {
    matches!(name, "b64" | "crit" | "zip" | "jku" | "jwk" | "x5u" | "x5c")
}
impl<'de> Deserialize<'de> for UnsignedJwtHeader {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(UnsignedJwtHeaderVisitor)
    }
}
struct UnsignedJwtHeaderVisitor;
impl<'de> Visitor<'de> for UnsignedJwtHeaderVisitor {
    type Value = UnsignedJwtHeader;
    fn expecting(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a JOSE protected header object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut seen = BTreeSet::new();
        let mut alg = None;
        let mut typ = None;

        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(serde::de::Error::custom(JwtError::InvalidHeader));
            }
            match key.as_str() {
                MEMBER_ALG => alg = Some(map.next_value::<String>()?),
                MEMBER_TYP => typ = Some(map.next_value::<String>()?),

                name if forbidden_unsigned_member(name) => {
                    return Err(serde::de::Error::custom(JwtError::InvalidHeader))
                }
                _ => {
                    let _ = map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(UnsignedJwtHeader {
            alg: alg.ok_or_else(|| serde::de::Error::custom(JwtError::InvalidHeader))?,
            typ,
        })
    }
}
