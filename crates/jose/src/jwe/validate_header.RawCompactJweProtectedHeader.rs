// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

/// Native projection of `JoseJweProtectedHeader`.
pub(crate) struct RawCompactJweProtectedHeader {
    alg: String,
    enc: String,
    zip: Option<String>,
    kid: Option<String>,
    apu: Option<String>,
    apv: Option<String>,
    epk: Option<JsonValue>,
    typ: Option<String>,
    cty: Option<String>,
}
const MEMBER_ALG: &str = "alg";
const MEMBER_ENC: &str = "enc";
const MEMBER_ZIP: &str = "zip";
const MEMBER_KID: &str = "kid";
const MEMBER_APU: &str = "apu";
const MEMBER_APV: &str = "apv";
const MEMBER_EPK: &str = "epk";
const MEMBER_TYP: &str = "typ";
const MEMBER_CTY: &str = "cty";
