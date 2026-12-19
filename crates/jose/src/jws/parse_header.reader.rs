// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct JwsProtectedHeader {
    pub(crate) alg: JwsAlgorithm,
}
pub(super) fn forbidden_protected_member(name: &str) -> bool {
    matches!(name, "b64" | "crit" | "zip" | "jku" | "x5u" | "jwk")
}
#[derive(Default)]
struct JwsProtectedHeaderScratch {
    seen: BTreeSet<String>,
    alg: Option<String>,
}
impl Drop for JwsProtectedHeaderScratch {
    fn drop(&mut self) {
        while let Some(mut key) = self.seen.pop_first() {
            key.zeroize();
        }
        self.alg.zeroize();
    }
}
impl<'de> Deserialize<'de> for JwsProtectedHeader {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(JwsProtectedHeaderVisitor)
    }
}
struct JwsProtectedHeaderVisitor;
impl<'de> Visitor<'de> for JwsProtectedHeaderVisitor {
    type Value = JwsProtectedHeader;
    fn expecting(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a JOSE protected header object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut scratch = JwsProtectedHeaderScratch::default();

        while let Some(key) = map.next_key::<String>()? {
            let key = Zeroizing::new(key);
            if !scratch.seen.insert((*key).clone()) {
                return Err(serde::de::Error::custom(JwsHeaderError::Invalid));
            }
            match key.as_str() {
                HEADER_ALG => scratch.alg = Some(map.next_value::<String>()?),

                name if forbidden_protected_member(name) => {
                    return Err(serde::de::Error::custom(JwsHeaderError::Invalid))
                }
                _ => {
                    let _ = map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(JwsProtectedHeader {
            alg: {
                let value = Zeroizing::new(
                    scratch
                        .alg
                        .take()
                        .ok_or_else(|| serde::de::Error::custom(JwsHeaderError::Invalid))?,
                );
                JwsAlgorithm::parse(&value).map_err(serde::de::Error::custom)?
            },
        })
    }
}
