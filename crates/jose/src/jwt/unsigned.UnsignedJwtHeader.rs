// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.


#[derive(Clone, Serialize)]
struct UnsignedJwtHeader {
    alg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    typ: Option<String>,
}

const MEMBER_ALG: &str = "alg";
const MEMBER_TYP: &str = "typ";

impl zeroize::ZeroizeOnDrop for UnsignedJwtHeader {}
