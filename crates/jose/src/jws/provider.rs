// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

include!("provider.adapters.rs");

use reallyme_codec::base64url::{base64url_to_bytes, bytes_to_base64url};
use zeroize::Zeroizing;

use crate::api::contract::{
    JoseCompactResult, JoseErrorReason as Reason, JoseExternalJwsAlgorithm,
    JoseInspectedCompactJws, JoseJwsInspectRequest, JoseJwsSignWithProviderRequest,
    JoseJwsVerifyWithProviderRequest, JoseVerifyResult,
};
use crate::generated_contract::{ExternalJwsAlgorithm, JwtAlgorithm};
use crate::jwk::{
    member_names::{AKP, HEADER_ALG, HEADER_JWK, KEY_KTY, KEY_USE, PRIVATE_JWK_MEMBER_NAMES},
    JwkThumbprintMembers,
};
use crate::measure_encoding::base64url_len;
use crate::wire::{JoseWireError, JoseWireResult};

const HS256_TAG_BYTES: usize = 32;

use super::{
    parse_compact::{build_sig_structure, parse_compact_jws, MAX_COMPACT_JWS_BYTES},
    parse_header::forbidden_protected_member,
};

fn akp_suite(algorithm: ExternalJwsAlgorithm) -> Option<JwtAlgorithm> {
    JwtAlgorithm::from_jose_name(algorithm.as_str())
        .filter(|suite| suite.akp_public_key_len().is_some())
}

fn required_width(algorithm: ExternalJwsAlgorithm) -> Option<usize> {
    if algorithm == ExternalJwsAlgorithm::Hs256 {
        return Some(HS256_TAG_BYTES);
    }
    akp_suite(algorithm).map(JwtAlgorithm::signature_len)
}

/// Selects an exact JOSE signature registration for an external provider.
///
/// # Errors
/// Rejects registrations outside the external-provider contract.
pub fn external_jws_algorithm(name: &str) -> JoseWireResult<JoseExternalJwsAlgorithm> {
    ExternalJwsAlgorithm::from_jose_name(name)
        .map(Into::into)
        .ok_or_else(|| primitive(Reason::JwsHeaderMismatch))
}

/// Signs attached compact JWS using the supplied protected-header bytes verbatim.
///
/// The provider is responsible for using the selected algorithm and returning
/// the JOSE wire signature bytes. No keys are selected from the header.
/// The request's provider handle is used only by the operation dispatcher.
///
/// # Errors
/// Rejects invalid headers, algorithm mismatches and compact size violations.
/// Propagates the injected signer's error.
pub fn sign_compact_jws_with_provider<E: From<JoseWireError>>(
    request: &JoseJwsSignWithProviderRequest,
    signer: impl FnOnce(JoseExternalJwsAlgorithm, &[u8]) -> Result<Zeroizing<Vec<u8>>, E>,
) -> Result<JoseCompactResult, E> {
    let prepared = prepare_compact_jws(request)?;
    let signature = signer(prepared.algorithm(), prepared.signing_input())?;
    prepared.complete(&signature).map_err(E::from)
}

/// Owns exact encoded members while a caller-owned signing capability runs.
pub(crate) struct PreparedCompactJws {
    algorithm: ExternalJwsAlgorithm,
    protected: Zeroizing<String>,
    attached: Zeroizing<String>,
    signing_input: Zeroizing<Vec<u8>>,
    limit: usize,
}

impl PreparedCompactJws {
    pub(crate) fn algorithm(&self) -> JoseExternalJwsAlgorithm {
        self.algorithm.into()
    }

    pub(crate) fn signing_input(&self) -> &[u8] {
        &self.signing_input
    }

    pub(crate) fn validate_signature_length(&self, length: usize) -> JoseWireResult<()> {
        check_signed_length(self.signing_input.len(), length, self.limit).map(|_| ())
    }

    pub(crate) fn complete(self, signature: &[u8]) -> JoseWireResult<JoseCompactResult> {
        if signature.is_empty()
            || required_width(self.algorithm).is_some_and(|width| signature.len() != width)
        {
            return Err(primitive(Reason::JwsBadRawSignature));
        }
        let len = check_signed_length(self.signing_input.len(), signature.len(), self.limit)?;
        let signature = Zeroizing::new(bytes_to_base64url(signature));
        let mut compact = Zeroizing::new(String::with_capacity(len));
        compact.push_str(&self.protected);
        compact.push('.');
        compact.push_str(&self.attached);
        compact.push('.');
        compact.push_str(&signature);
        Ok(JoseCompactResult::default().with_compact(core::mem::take(&mut *compact)))
    }
}

pub(crate) fn prepare_compact_jws(
    request: &JoseJwsSignWithProviderRequest,
) -> JoseWireResult<PreparedCompactJws> {
    let limit = compact_limit(request.max_compact_bytes)?;
    let header = request.protected_header_json.as_slice();
    let payload = request.payload.as_slice();
    let encoded_prefix = base64url_len(header.len())
        .and_then(|len| len.checked_add(base64url_len(payload.len())?))
        .and_then(|len| len.checked_add(1))
        .ok_or_else(length_overflow)?;
    check_signed_length(encoded_prefix, 1, limit)?;
    if payload.is_empty() {
        return Err(invalid_compact());
    }
    let expected = ExternalJwsAlgorithm::try_from(request.algorithm)?;
    if validate_header(header, request.allow_embedded_jwk)? != expected {
        return Err(primitive(Reason::JwsHeaderMismatch));
    }

    if let Some(width) = required_width(expected) {
        check_signed_length(encoded_prefix, width, limit)?;
    }
    let protected = Zeroizing::new(bytes_to_base64url(header));
    let attached = Zeroizing::new(bytes_to_base64url(payload));
    let signing_input = build_sig_structure(&protected, &attached, length_overflow())?;
    Ok(PreparedCompactJws {
        algorithm: expected,
        protected,
        attached,
        signing_input,
        limit,
    })
}

/// Borrows the exact JWS signing input and encoded signature from compact framing.
///
/// # Errors
/// Rejects invalid compact framing or a compact token above the JOSE limit.
pub fn compact_jws_signing_parts(compact: &str) -> JoseWireResult<[&str; 2]> {
    let parts = parse_compact_jws(compact, invalid_compact(), length_overflow())?;
    if parts.protected_header().is_empty()
        || parts.payload().is_empty()
        || parts.signature().is_empty()
    {
        return Err(invalid_compact());
    }
    Ok([parts.signing_input(), parts.signature()])
}

/// Inspects an attached compact JWS without authenticating the data.
///
/// # Errors
/// Rejects malformed framing, empty segments, noncanonical base64url and
/// compact inputs exceeding the selected limit.
pub fn inspect_compact_jws(
    request: &JoseJwsInspectRequest,
) -> JoseWireResult<JoseInspectedCompactJws> {
    let compact = request.compact.as_str();
    if compact.len() > compact_limit(request.max_compact_bytes)? {
        return Err(limit_exceeded());
    }
    let parts = parse_compact_jws(compact, invalid_compact(), length_overflow())?;
    let mut header = decode_segment(parts.protected_header(), Reason::JwsBadHeaderBase64)?;
    let mut payload = decode_segment(parts.payload(), Reason::JwsBadPayloadBase64)?;
    let mut signature = decode_segment(parts.signature(), Reason::JwsBadSignatureBase64)?;
    Ok(JoseInspectedCompactJws::default()
        .with_protected_header_json(core::mem::take(&mut *header))
        .with_payload(core::mem::take(&mut *payload))
        .with_signature(core::mem::take(&mut *signature))
        .with_signing_input_len(
            u32::try_from(parts.signing_input().len()).map_err(|_| length_overflow())?,
        ))
}

/// Authenticates an attached compact JWS using an injected verifier.
///
/// The callback receives the protected algorithm and exact received signing
/// input. It must bind that algorithm and the verification key under its own
/// trust policy. The returned content is released only after it succeeds.
/// The request's provider handle is used only by the operation dispatcher.
///
/// # Errors
/// Rejects invalid compact inputs and unsupported protected-header semantics.
/// Propagates the injected verifier's error without producing a receipt.
pub fn verify_compact_jws_with_provider<E: From<JoseWireError>, T>(
    request: &JoseJwsVerifyWithProviderRequest,
    verifier: impl FnOnce(JoseExternalJwsAlgorithm, &[u8], &JoseInspectedCompactJws) -> Result<T, E>,
) -> Result<(JoseVerifyResult, T), E> {
    let input = request.input.as_option().ok_or_else(invalid_compact)?;
    let mut parsed = inspect_compact_jws(input)?;
    let algorithm = validate_header(&parsed.protected_header_json, request.allow_embedded_jwk)?;
    if required_width(algorithm).is_some_and(|width| parsed.signature.len() != width) {
        return Err(primitive(Reason::JwsBadRawSignature).into());
    }
    let signing_input_len =
        usize::try_from(parsed.signing_input_len).map_err(|_| length_overflow())?;
    let signing_input = input
        .compact
        .as_str()
        .as_bytes()
        .get(..signing_input_len)
        .ok_or_else(invalid_compact)?;
    let outcome = verifier(algorithm.into(), signing_input, &parsed)?;
    let authenticated = JoseVerifyResult::default()
        .with_protected_header_json(core::mem::take(&mut parsed.protected_header_json))
        .with_payload(core::mem::take(&mut parsed.payload));
    Ok((authenticated, outcome))
}

fn validate_header(
    header: &[u8],
    allow_embedded_jwk: bool,
) -> JoseWireResult<ExternalJwsAlgorithm> {
    let mismatch = || primitive(Reason::JwsHeaderMismatch);
    let parsed = crate::jwt::strict_json::parse_sensitive_json(header).map_err(|_| mismatch())?;
    let fields = parsed.as_object().ok_or_else(mismatch)?;
    if fields
        .keys()
        .any(|name| forbidden_protected_member(name) && !(name == HEADER_JWK && allow_embedded_jwk))
    {
        return Err(mismatch());
    }
    let algorithm = fields
        .get(HEADER_ALG)
        .and_then(serde_json::Value::as_str)
        .and_then(ExternalJwsAlgorithm::from_jose_name)
        .ok_or_else(mismatch)?;
    if let Some(jwk) = fields.get(HEADER_JWK) {
        let jwk = jwk.as_object().ok_or_else(mismatch)?;
        if PRIVATE_JWK_MEMBER_NAMES
            .iter()
            .any(|field| jwk.contains_key(*field))
        {
            return Err(mismatch());
        }
        // An embedded AKP is public metadata and never selects a trusted key.
        if let Some(suite) = akp_suite(algorithm) {
            let JwkThumbprintMembers::Akp {
                alg,
                public_key: encoded,
            } = JwkThumbprintMembers::from_object(jwk).map_err(|_| mismatch())?
            else {
                return Err(mismatch());
            };
            let len = suite.akp_public_key_len().ok_or_else(mismatch)?;
            if alg != suite.as_str()
                || jwk
                    .get(KEY_USE)
                    .is_some_and(|value| value.as_str() != Some(crate::jwk::usage::SIG))
                || Some(encoded.len()) != base64url_len(len)
                || decode_segment(encoded, Reason::JwsHeaderMismatch)?.len() != len
            {
                return Err(mismatch());
            }
        } else if jwk.get(KEY_KTY).and_then(serde_json::Value::as_str) == Some(AKP) {
            return Err(mismatch());
        }
    }
    // A symmetric MAC has no public embedded verification key. Refuse this
    // combination even when an asymmetric caller enables embedded JWKs.
    if algorithm == ExternalJwsAlgorithm::Hs256 && fields.contains_key(HEADER_JWK) {
        return Err(mismatch());
    }
    Ok(algorithm)
}

fn decode_segment(encoded: &str, reason: Reason) -> JoseWireResult<Zeroizing<Vec<u8>>> {
    let bytes = Zeroizing::new(base64url_to_bytes(encoded).map_err(|_| primitive(reason))?);
    if bytes.is_empty() || Zeroizing::new(bytes_to_base64url(&bytes)).as_str() != encoded {
        return Err(primitive(reason));
    }
    Ok(bytes)
}

fn compact_limit(request_limit: Option<u32>) -> JoseWireResult<usize> {
    let limit = request_limit
        .map(usize::try_from)
        .transpose()
        .map_err(|_| limit_exceeded())?
        .unwrap_or(MAX_COMPACT_JWS_BYTES);
    if limit == 0 {
        return Err(limit_exceeded());
    }
    Ok(limit.min(MAX_COMPACT_JWS_BYTES))
}

fn check_signed_length(prefix: usize, signature: usize, limit: usize) -> JoseWireResult<usize> {
    let len = prefix
        .checked_add(1)
        .and_then(|len| len.checked_add(base64url_len(signature)?))
        .ok_or_else(length_overflow)?;
    if len > limit {
        return Err(limit_exceeded());
    }
    Ok(len)
}

const fn primitive(reason: Reason) -> JoseWireError {
    JoseWireError::primitive_internal(reason)
}

const fn invalid_compact() -> JoseWireError {
    primitive(Reason::CommonInvalidCompact)
}

const fn length_overflow() -> JoseWireError {
    primitive(Reason::CommonLengthOverflow)
}

const fn limit_exceeded() -> JoseWireError {
    primitive(Reason::CommonResourceLimitExceeded)
}
