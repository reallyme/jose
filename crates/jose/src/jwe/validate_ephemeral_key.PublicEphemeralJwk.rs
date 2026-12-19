// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

#[derive(serde::Serialize)]
pub(super) struct PublicEphemeralJwk<'a> {
    #[serde(rename = "kty")]
    pub(super) key_type: &'a str,
    #[serde(rename = "crv")]
    pub(super) curve: &'a str,
    #[serde(rename = "x")]
    pub(super) x: &'a str,
    #[serde(rename = "y")]
    pub(super) y: &'a str,
}
pub(super) const PUBLIC_MEMBERS: &[&str] = &["kty", "crv", "x", "y"];
fn read_public_members<'a>(
    member_count: usize,
    read: impl Fn(&str) -> Option<&'a str>,
) -> Result<PublicEphemeralJwk<'a>, JweError> {
    // All required members must exhaust the map, including for caller-built keys.
    if member_count != PUBLIC_MEMBERS.len() {
        return Err(JweError::InvalidKeyAgreementKey);
    }
    Ok(PublicEphemeralJwk {
        key_type: read("kty").ok_or(JweError::InvalidKeyAgreementKey)?,
        curve: read("crv").ok_or(JweError::InvalidKeyAgreementKey)?,
        x: read("x").ok_or(JweError::InvalidKeyAgreementKey)?,
        y: read("y").ok_or(JweError::InvalidKeyAgreementKey)?,
    })
}
