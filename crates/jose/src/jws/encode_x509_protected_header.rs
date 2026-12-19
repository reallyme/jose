// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

include!("encode_x509_protected_header.adapters.rs");

use reallyme_codec::base64::bytes_to_base64;
use reallyme_jose_proto::generated::contract_values::{
    X509_HEADER_CERTIFICATES, X509_HEADER_CERTIFICATE_BYTES, X509_HEADER_CHAIN_BYTES,
    X509_HEADER_TEXT_BYTES,
};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::api::contract::{
    JoseErrorReason as Reason, JoseJwsEncodeX509ProtectedHeaderRequest,
    JoseJwsX509ProtectedHeaderResult,
};
use crate::generated_contract::ExternalJwsAlgorithm;
use crate::wire::{JoseWireError, JoseWireResult};

#[derive(Serialize)]
struct X509ProtectedHeader<'a> {
    alg: &'static str,
    typ: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    kid: Option<&'a str>,
    x5c: &'a [String],
}

/// Encodes the exact JSON bytes for a protected JWS header with an `x5c` chain.
///
/// Supply caller-validated DER in leaf-first order. The encoder preserves the
/// bytes and order and uses the RFC 7515 standard Base64 alphabet with padding.
/// Certificate path and key binding remain the responsibility of the caller.
///
/// # Errors
///
/// Rejects missing required values, non-asymmetric JWS algorithms, and inputs
/// above the schema limits. Returns a backend error if serialization fails.
pub fn encode_x509_protected_header(
    request: &JoseJwsEncodeX509ProtectedHeaderRequest,
) -> JoseWireResult<JoseJwsX509ProtectedHeaderResult> {
    let algorithm = ExternalJwsAlgorithm::try_from(request.algorithm)?;
    let typ = request.typ.as_str();
    let kid = request.kid.as_ref().map(|value| value.as_str());
    let chain = &request.certificate_chain_der;
    if algorithm == ExternalJwsAlgorithm::Hs256 || typ.is_empty() || chain.is_empty() {
        return Err(invalid_header());
    }
    if chain.len() > X509_HEADER_CERTIFICATES
        || typ.len() > X509_HEADER_TEXT_BYTES
        || kid.is_some_and(|value| value.len() > X509_HEADER_TEXT_BYTES)
    {
        return Err(resource_limit());
    }

    // Reserve before serialization so escaping a caller field never reallocates
    // an already populated buffer. An escaped UTF-8 byte uses at most six bytes.
    let metadata_bytes = typ
        .len()
        .checked_add(kid.map_or(0, str::len))
        .and_then(|length| length.checked_mul(6))
        .ok_or_else(resource_limit)?;
    let alg = algorithm.as_str();
    let mut json_capacity = br#"{"alg":"","typ":"","kid":"","x5c":[]}"#
        .len()
        .checked_add(alg.len())
        .and_then(|length| length.checked_add(metadata_bytes))
        .ok_or_else(resource_limit)?;
    let mut chain_bytes = 0_usize;
    for certificate in chain {
        let length = certificate.len();
        if length == 0 {
            return Err(invalid_header());
        }
        chain_bytes = chain_bytes.checked_add(length).ok_or_else(resource_limit)?;
        if length > X509_HEADER_CERTIFICATE_BYTES || chain_bytes > X509_HEADER_CHAIN_BYTES {
            return Err(resource_limit());
        }
        // Each Base64 quantum is four bytes. Reserve two quotes and a comma
        // per entry, including one spare comma for the last entry.
        json_capacity = length
            .div_ceil(3)
            .checked_mul(4)
            .and_then(|width| width.checked_add(3))
            .and_then(|width| json_capacity.checked_add(width))
            .ok_or_else(resource_limit)?;
    }

    let x5c = Zeroizing::new(
        chain
            .iter()
            .map(|certificate| bytes_to_base64(certificate.as_slice()))
            .collect::<Vec<_>>(),
    );
    let header = X509ProtectedHeader {
        alg,
        typ,
        kid,
        x5c: &x5c,
    };
    let mut json = Zeroizing::new(Vec::new());
    json.try_reserve_exact(json_capacity)
        .map_err(|_| JoseWireError::backend_internal(Reason::BackendInternal))?;
    serde_json::to_writer(&mut *json, &header)
        .map_err(|_| JoseWireError::backend_internal(Reason::BackendJsonSerialization))?;
    Ok(JoseJwsX509ProtectedHeaderResult::default()
        .with_protected_header_json(core::mem::take(&mut *json)))
}

const fn invalid_header() -> JoseWireError {
    JoseWireError::primitive_internal(Reason::JwsHeaderMismatch)
}

const fn resource_limit() -> JoseWireError {
    JoseWireError::primitive_internal(Reason::CommonResourceLimitExceeded)
}
