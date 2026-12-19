// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

/// Native projection of `JoseJwsEncodeX509ProtectedHeaderRequest`.
#[derive(Serialize)]
struct X509ProtectedHeader<'a> {
    alg: &'static str,
    typ: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    kid: Option<&'a str>,
    x5c: &'a [String],
}
const HEADER_OVERHEAD: usize = 37;
