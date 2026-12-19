// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

pub(crate) const PRIVATE_JWK_MEMBER_NAMES: &[&str] = &[
    "d",
    "p",
    "q",
    "dp",
    "dq",
    "qi",
    "oth",
    "k",
    "priv",
    "privateKey",
    "secretKey",
];
pub(crate) const HEADER_ALG: &str = "alg";
pub(crate) const HEADER_JWK: &str = "jwk";
pub(crate) const KEY_KTY: &str = "kty";
pub(crate) const KEY_ALG: &str = "alg";
pub(crate) const KEY_PUBLIC_KEY: &str = "pub";
pub(crate) const KEY_CRV: &str = "crv";
pub(crate) const KEY_X: &str = "x";
pub(crate) const KEY_Y: &str = "y";
pub(crate) const KEY_USE: &str = "use";
pub(crate) const KEY_KID: &str = "kid";
pub(crate) const EC: &str = "EC";
pub(crate) const OKP: &str = "OKP";
pub(crate) const AKP: &str = "AKP";
