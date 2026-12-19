// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

pub(super) fn forbidden_jwe_member(name: &str) -> bool {
    matches!(name, "b64" | "crit" | "jku" | "x5u" | "x5c" | "jwk")
}
impl<'de> Deserialize<'de> for RawCompactJweProtectedHeader {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(RawCompactJweProtectedHeaderVisitor)
    }
}
struct RawCompactJweProtectedHeaderVisitor;
impl<'de> Visitor<'de> for RawCompactJweProtectedHeaderVisitor {
    type Value = RawCompactJweProtectedHeader;
    fn expecting(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a JOSE protected header object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut seen = BTreeSet::new();
        let mut alg = None;
        let mut enc = None;
        let mut zip = None;
        let mut kid = None;
        let mut apu = None;
        let mut apv = None;
        let mut epk = None;
        let mut typ = None;
        let mut cty = None;

        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(serde::de::Error::custom(JweError::InvalidHeader));
            }
            match key.as_str() {
                MEMBER_ALG => alg = Some(map.next_value::<String>()?),
                MEMBER_ENC => enc = Some(map.next_value::<String>()?),
                MEMBER_ZIP => zip = Some(map.next_value::<String>()?),
                MEMBER_KID => kid = Some(map.next_value::<String>()?),
                MEMBER_APU => apu = Some(map.next_value::<String>()?),
                MEMBER_APV => apv = Some(map.next_value::<String>()?),
                MEMBER_EPK => epk = Some(map.next_value::<PublicEpkJwk>()?.into_json()),
                MEMBER_TYP => typ = Some(map.next_value::<String>()?),
                MEMBER_CTY => cty = Some(map.next_value::<String>()?),

                name if forbidden_jwe_member(name) => {
                    return Err(serde::de::Error::custom(JweError::InvalidHeader))
                }
                _ => {
                    let _ = map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(RawCompactJweProtectedHeader {
            alg: alg.ok_or_else(|| serde::de::Error::custom(JweError::InvalidHeader))?,
            enc: enc.ok_or_else(|| serde::de::Error::custom(JweError::InvalidHeader))?,
            zip,
            kid,
            apu,
            apv,
            epk,
            typ,
            cty,
        })
    }
}
