// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

pub(super) fn forbidden_jwe_member(name: &str) -> bool {
    matches!(name, "b64" | "crit" | "jku" | "x5u" | "x5c" | "jwk")
}
#[derive(Default)]
struct RawCompactJweProtectedHeaderScratch {
    seen: BTreeSet<String>,
    alg: Option<String>,
    enc: Option<String>,
    zip: Option<String>,
    kid: Option<String>,
    apu: Option<String>,
    apv: Option<String>,
    epk: Option<PublicEpkJwk>,
    typ: Option<String>,
    cty: Option<String>,
}
impl Drop for RawCompactJweProtectedHeaderScratch {
    fn drop(&mut self) {
        while let Some(mut key) = self.seen.pop_first() {
            key.zeroize();
        }
        self.alg.zeroize();
        self.enc.zeroize();
        self.zip.zeroize();
        self.kid.zeroize();
        self.apu.zeroize();
        self.apv.zeroize();
        self.typ.zeroize();
        self.cty.zeroize();
    }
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
        let mut scratch = RawCompactJweProtectedHeaderScratch::default();

        while let Some(key) = map.next_key::<String>()? {
            let key = Zeroizing::new(key);
            if !scratch.seen.insert((*key).clone()) {
                return Err(serde::de::Error::custom(JweError::InvalidHeader));
            }
            match key.as_str() {
                MEMBER_ALG => scratch.alg = Some(map.next_value::<String>()?),
                MEMBER_ENC => scratch.enc = Some(map.next_value::<String>()?),
                MEMBER_ZIP => scratch.zip = Some(map.next_value::<String>()?),
                MEMBER_KID => scratch.kid = Some(map.next_value::<String>()?),
                MEMBER_APU => scratch.apu = Some(map.next_value::<String>()?),
                MEMBER_APV => scratch.apv = Some(map.next_value::<String>()?),
                MEMBER_EPK => scratch.epk = Some(map.next_value::<PublicEpkJwk>()?),
                MEMBER_TYP => scratch.typ = Some(map.next_value::<String>()?),
                MEMBER_CTY => scratch.cty = Some(map.next_value::<String>()?),

                name if forbidden_jwe_member(name) => {
                    return Err(serde::de::Error::custom(JweError::InvalidHeader))
                }
                _ => {
                    let _ = map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(RawCompactJweProtectedHeader {
            alg: scratch
                .alg
                .take()
                .ok_or_else(|| serde::de::Error::custom(JweError::InvalidHeader))?,
            enc: scratch
                .enc
                .take()
                .ok_or_else(|| serde::de::Error::custom(JweError::InvalidHeader))?,
            zip: scratch.zip.take(),
            kid: scratch.kid.take(),
            apu: scratch.apu.take(),
            apv: scratch.apv.take(),
            epk: scratch.epk.take().map(PublicEpkJwk::into_json),
            typ: scratch.typ.take(),
            cty: scratch.cty.take(),
        })
    }
}
