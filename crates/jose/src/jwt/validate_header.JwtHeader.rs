// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.


#[derive(Clone, Serialize)]
pub(crate) struct JwtHeader {
    pub alg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    // Verification evidence is never a JOSE member.
    #[serde(skip)]
    pub embedded_key_header: bool,
}

const MEMBER_ALG: &str = "alg";
const MEMBER_TYP: &str = "typ";
const MEMBER_KID: &str = "kid";

impl zeroize::ZeroizeOnDrop for JwtHeader {}
