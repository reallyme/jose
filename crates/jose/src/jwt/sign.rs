// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde::Serialize;

use reallyme_crypto::dispatch::{sign, verify};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use reallyme_codec::base64url::bytes_to_base64url;

use crate::jws::parse_compact::build_sig_structure;
use crate::measure_encoding::base64url_len;
use crate::{
    jws::suites::es256::{sign_p256_jose_prehash, verify_p256_jose_prehash},
    Jwk, Signer,
};

use super::strict_json::{parse_sensitive_json, reject_duplicate_object_members};
use super::{
    parse_compact::MAX_COMPACT_JWT_BYTES,
    validate_header::{select_jwk_algorithm, select_jwk_key_id, JwtHeader, JwtHeaderEncodeOptions},
    validate_public_key::jwt_public_key,
    validate_registered_claims::validate_claims_for_encoding,
    JwtError,
};
use crate::resolve_algorithm::JwtAlgorithm;

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct EncodedJwtSigningInput {
    pub(crate) signing_input: Zeroizing<Vec<u8>>,
    protected_header: String,
    payload: String,
}

/// Encode and sign a JWT.
///
/// - JWK supplies `alg`, `kid`
/// - Private key bytes are provided explicitly
///
/// # Errors
///
/// Returns [`JwtError`] when the JWK lacks a supported algorithm binding, claim
/// serialization fails, length arithmetic overflows, the private key/signature
/// is invalid for the selected algorithm, or the crypto backend fails.
pub fn encode_signed_jwt<C: Serialize>(
    claims: &C,
    jwk: &Jwk,
    private_key: &[u8],
) -> Result<String, JwtError> {
    encode_signed_jwt_with_header_options(claims, jwk, private_key, &JwtHeaderEncodeOptions::jwt())
}

/// Encode and sign a JWT with explicit JOSE header options.
///
/// # Errors
///
/// Returns [`JwtError`] for unsupported or mismatched JWK metadata, invalid
/// signing key material, serialization failure, length overflow, or crypto
/// backend failure.
pub fn encode_signed_jwt_with_header_options<C: Serialize>(
    claims: &C,
    jwk: &Jwk,
    private_key: &[u8],
    header_options: &JwtHeaderEncodeOptions,
) -> Result<String, JwtError> {
    let payload_json =
        Zeroizing::new(serde_json::to_vec(claims).map_err(|_| JwtError::Serialization)?);
    crate::operation_contract::jwt::sign_jwt(&payload_json, jwk, private_key, header_options)
}

/// Encode and sign a JWT using an abstract signer (HSM/QSCD/remote-sign friendly).
///
/// - JWK supplies `alg`, `kid`
/// - Signer supplies algorithm + signature bytes
///
/// # Errors
///
/// Returns [`JwtError`] if the signer algorithm does not match the JWK, if the
/// signer fails, if the returned signature is malformed for JOSE, or if compact
/// serialization fails.
pub fn encode_signed_jwt_with_signer<C: Serialize>(
    claims: &C,
    jwk: &Jwk,
    signer: &dyn Signer,
) -> Result<String, JwtError> {
    encode_signed_jwt_with_signer_and_header_options(
        claims,
        jwk,
        signer,
        &JwtHeaderEncodeOptions::jwt(),
    )
}

/// Encode and sign a JWT with explicit JOSE header options using an abstract signer.
///
/// # Errors
///
/// Returns [`JwtError`] for unsupported JWK metadata, signer/JWK algorithm
/// mismatch, signer failure, malformed signatures, serialization failure, or
/// length overflow.
pub fn encode_signed_jwt_with_signer_and_header_options<C: Serialize>(
    claims: &C,
    jwk: &Jwk,
    signer: &dyn Signer,
    header_options: &JwtHeaderEncodeOptions,
) -> Result<String, JwtError> {
    let payload_json =
        Zeroizing::new(serde_json::to_vec(claims).map_err(|_| JwtError::Serialization)?);
    crate::operation_contract::jwt::sign_jwt_with_signer(&payload_json, jwk, signer, header_options)
}

pub(crate) fn encode_signed_jwt_claims_json_core(
    claims_json: &[u8],
    jwk: &Jwk,
    private_key: &[u8],
    header_options: &JwtHeaderEncodeOptions,
) -> Result<String, JwtError> {
    let (algorithm, signing_input) = prepare_external_jwt(claims_json, jwk, header_options)?;
    let signature = sign_jwt_signature(algorithm, private_key, &signing_input.signing_input)?;
    validate_signature_key_binding(algorithm, jwk, &signing_input.signing_input, &signature)?;
    encode_signed_compact_jwt(signing_input, &signature)
}

pub(crate) fn encode_signed_jwt_claims_json_with_signer_core(
    claims_json: &[u8],
    jwk: &Jwk,
    signer: &dyn Signer,
    header_options: &JwtHeaderEncodeOptions,
) -> Result<String, JwtError> {
    let (algorithm, signing_input) = prepare_external_jwt(claims_json, jwk, header_options)?;
    if signer.alg() != algorithm.backend() {
        return Err(JwtError::AlgorithmMismatch);
    }

    let backend_signature = Zeroizing::new(
        signer
            .sign(&signing_input.signing_input)
            .map_err(|_| JwtError::Crypto)?,
    );
    let signature = encode_signature_for_jwt(algorithm, &backend_signature)?;
    validate_signature_key_binding(algorithm, jwk, &signing_input.signing_input, &signature)?;
    encode_signed_compact_jwt(signing_input, &signature)
}

pub(crate) fn prepare_external_jwt(
    claims_json: &[u8],
    jwk: &Jwk,
    header_options: &JwtHeaderEncodeOptions,
) -> Result<(JwtAlgorithm, EncodedJwtSigningInput), JwtError> {
    if claims_json.len() > MAX_COMPACT_JWT_BYTES {
        return Err(JwtError::InputTooLarge);
    }
    reject_duplicate_object_members(claims_json)?;
    let claims = parse_sensitive_json(claims_json).map_err(|_| JwtError::InvalidClaims)?;
    validate_claims_for_encoding(&claims)?;

    let algorithm = select_jwk_algorithm(jwk)?;
    let signing_input = encode_signing_input(
        claims_json,
        algorithm,
        select_jwk_key_id(jwk),
        header_options,
    )?;
    Ok((algorithm, signing_input))
}

pub(crate) fn complete_external_jwt(
    signing_input: EncodedJwtSigningInput,
    algorithm: JwtAlgorithm,
    jwk: &Jwk,
    signature: &[u8],
) -> Result<String, JwtError> {
    validate_signature_key_binding(algorithm, jwk, &signing_input.signing_input, signature)?;
    encode_signed_compact_jwt(signing_input, signature)
}

fn encode_signing_input(
    claims_json: &[u8],
    algorithm: JwtAlgorithm,
    kid: Option<String>,
    header_options: &JwtHeaderEncodeOptions,
) -> Result<EncodedJwtSigningInput, JwtError> {
    if kid
        .as_ref()
        .is_some_and(|value| value.len() > MAX_COMPACT_JWT_BYTES)
        || header_options
            .typ()
            .is_some_and(|value| value.len() > MAX_COMPACT_JWT_BYTES)
    {
        return Err(JwtError::InputTooLarge);
    }
    let header = JwtHeader {
        alg: algorithm.as_str().to_string(),
        typ: header_options.typ.clone(),
        kid,
        embedded_key_header: false,
    };

    let header_json =
        Zeroizing::new(serde_json::to_vec(&header).map_err(|_| JwtError::Serialization)?);
    // Reject before invoking local or remote signers: an oversized token can
    // never be consumed by our verifier, regardless of the signature bytes.
    let encoded_len = base64url_len(header_json.len())
        .and_then(|length| length.checked_add(base64url_len(claims_json.len())?))
        .and_then(|length| length.checked_add(base64url_len(algorithm.signature_len())?))
        .and_then(|length| length.checked_add(2))
        .ok_or(JwtError::LengthOverflow)?;
    if encoded_len > MAX_COMPACT_JWT_BYTES {
        return Err(JwtError::InputTooLarge);
    }
    let protected_header = bytes_to_base64url(&header_json);
    let payload = bytes_to_base64url(claims_json);
    let signing_input = build_sig_structure(&protected_header, &payload, JwtError::LengthOverflow)?;

    Ok(EncodedJwtSigningInput {
        signing_input,
        protected_header,
        payload,
    })
}

fn encode_signed_compact_jwt(
    signing_input: EncodedJwtSigningInput,
    signature: &[u8],
) -> Result<String, JwtError> {
    let signature = bytes_to_base64url(signature);
    let len = signing_input
        .protected_header
        .len()
        .checked_add(1)
        .and_then(|with_separator| with_separator.checked_add(signing_input.payload.len()))
        .and_then(|with_payload| with_payload.checked_add(1))
        .and_then(|with_separator| with_separator.checked_add(signature.len()))
        .ok_or(JwtError::LengthOverflow)?;
    if len > MAX_COMPACT_JWT_BYTES {
        return Err(JwtError::InputTooLarge);
    }

    let mut jwt = String::with_capacity(len);
    jwt.push_str(&signing_input.protected_header);
    jwt.push('.');
    jwt.push_str(&signing_input.payload);
    jwt.push('.');
    jwt.push_str(&signature);
    Ok(jwt)
}

fn validate_signature_key_binding(
    algorithm: JwtAlgorithm,
    jwk: &Jwk,
    signing_input: &[u8],
    signature: &[u8],
) -> Result<(), JwtError> {
    let public_key = jwt_public_key(algorithm, jwk, |_| JwtError::InvalidPublicKey)?;
    if algorithm == JwtAlgorithm::Es256 {
        return verify_p256_jose_prehash(signature, signing_input, &public_key)
            .map_err(|_| JwtError::SigningKeyMismatch);
    }
    verify(algorithm.backend(), &public_key, signing_input, signature)
        .map_err(|_| JwtError::SigningKeyMismatch)
}

fn encode_signature_for_jwt(
    algorithm: JwtAlgorithm,
    backend_sig: &[u8],
) -> Result<Zeroizing<Vec<u8>>, JwtError> {
    if algorithm == JwtAlgorithm::Es256 {
        // ES256 signers return DER while compact JWT encodes fixed-width r||s.
        let sig = reallyme_crypto::p256::p256_ecdsa_der_to_jose_signature(backend_sig)
            .map_err(|_| JwtError::InvalidSignature)?;
        return Ok(Zeroizing::new(sig.to_vec()));
    }
    // Keep malformed signer output distinct from a failure to bind the key.
    if backend_sig.len() != algorithm.signature_len() {
        return Err(JwtError::InvalidSignature);
    }
    Ok(Zeroizing::new(backend_sig.to_vec()))
}

fn sign_jwt_signature(
    algorithm: JwtAlgorithm,
    private_key: &[u8],
    signing_input: &[u8],
) -> Result<Zeroizing<Vec<u8>>, JwtError> {
    if algorithm == JwtAlgorithm::Es256 {
        return sign_p256_jose_prehash(private_key, signing_input)
            .map(|signature| Zeroizing::new(signature.to_vec()))
            .map_err(|_| JwtError::Crypto);
    }
    let signature = Zeroizing::new(
        sign(algorithm.backend(), private_key, signing_input).map_err(|_| JwtError::Crypto)?,
    );
    encode_signature_for_jwt(algorithm, &signature)
}
