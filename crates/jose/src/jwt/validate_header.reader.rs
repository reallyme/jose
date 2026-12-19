// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

pub(super) fn forbidden_signed_header_member(name: &str) -> bool {
    matches!(name, "b64" | "crit" | "cty" | "zip" | "jku" | "x5u")
}
#[derive(Default)]
struct JwtHeaderScratch {
    seen: BTreeSet<String>,
    alg: Option<String>,
    typ: Option<String>,
    kid: Option<String>,
}
impl Drop for JwtHeaderScratch {
    fn drop(&mut self) {
        while let Some(mut key) = self.seen.pop_first() {
            key.zeroize();
        }
        self.alg.zeroize();
        self.typ.zeroize();
        self.kid.zeroize();
    }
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
        let mut scratch = JwtHeaderScratch::default();
        let mut embedded_key_header = false;
        while let Some(key) = map.next_key::<String>()? {
            let key = Zeroizing::new(key);
            if !scratch.seen.insert((*key).clone()) {
                return Err(serde::de::Error::custom(JwtError::InvalidHeader));
            }
            match key.as_str() {
                MEMBER_ALG => scratch.alg = Some(map.next_value::<String>()?),
                MEMBER_TYP => scratch.typ = Some(map.next_value::<String>()?),
                MEMBER_KID => scratch.kid = Some(map.next_value::<String>()?),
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
            alg: scratch
                .alg
                .take()
                .ok_or_else(|| serde::de::Error::custom(JwtError::InvalidHeader))?,
            typ: scratch.typ.take(),
            kid: scratch.kid.take(),
            embedded_key_header,
        })
    }
}
