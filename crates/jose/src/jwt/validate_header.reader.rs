// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

pub(super) fn forbidden_signed_header_member(name: &str) -> bool {
    matches!(name, "b64" | "crit" | "cty" | "zip" | "jku" | "x5u")
}
impl<'de> Deserialize<'de> for JwtHeader {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(JwtHeaderVisitor)
    }
}
struct JwtHeaderVisitor;
impl<'de> Visitor<'de> for JwtHeaderVisitor {
    type Value = JwtHeader;
    fn expecting(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a JOSE protected header object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut seen = BTreeSet::new();
        let mut alg = None;
        let mut typ = None;
        let mut kid = None;
        let mut embedded_key_header = false;
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(serde::de::Error::custom(JwtError::InvalidHeader));
            }
            match key.as_str() {
                MEMBER_ALG => alg = Some(map.next_value::<String>()?),
                MEMBER_TYP => typ = Some(map.next_value::<String>()?),
                MEMBER_KID => kid = Some(map.next_value::<String>()?),
                "jwk" | "x5c" => {
                    embedded_key_header = true;
                    let _ = map.next_value::<IgnoredAny>()?;
                }
                name if forbidden_signed_header_member(name) => {
                    return Err(serde::de::Error::custom(JwtError::InvalidHeader))
                }
                _ => {
                    let _ = map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(JwtHeader {
            alg: alg.ok_or_else(|| serde::de::Error::custom(JwtError::InvalidHeader))?,
            typ,
            kid,
            embedded_key_header,
        })
    }
}
