// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generated protobuf conversion for operation contracts.

pub(crate) mod capabilities;
pub(crate) mod extended;
pub(crate) mod external_signature;
mod jwe;
pub(crate) mod jwk;
pub(crate) mod jws_provider;
mod jws_sign;
mod jws_verify;
mod jwt;
mod jwt_jwk;
#[cfg(kani)]
mod signature_selector_proofs;

pub(crate) use jwe::{decrypt_jwe_request, encrypt_jwe_request};
pub(crate) use jws_sign::sign_jws_request;
pub(crate) use jws_verify::verify_jws_request;
pub(crate) use jwt::{
    decode_unsigned_jwt_request, encode_unsigned_jwt_request, sign_jwt_request, verify_jwt_request,
};
