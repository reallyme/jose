// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! External signing never delegates JOSE policy or accepts provider-prepared bytes.

use zeroize::Zeroizing;

use crate::api::contract::__buffa::oneof::jose_external_signature_input::Operation;
use crate::api::contract::{
    JoseCompactResult, JoseErrorReason as Reason, JoseExternalSignatureCompleteRequest,
    JoseExternalSignatureInput, JoseExternalSignaturePrepareRequest,
    JoseExternalSignaturePrepareResult, JoseSignatureAlgorithm, JoseSignatureEncoding,
};
use crate::generated_contract::{ExternalJwsAlgorithm, JwtAlgorithm};
use crate::jws::provider::{prepare_compact_jws, PreparedCompactJws};
use crate::jwt::sign::{complete_external_jwt, prepare_external_jwt, EncodedJwtSigningInput};
use crate::jwt::validate_public_key::jwt_public_key;
use crate::wire::{JoseWireError, JoseWireResult};

use super::jwt::header_options;
use super::jwt_jwk::{jwk_from_json, JwkOperation, SensitiveJwk};

enum PreparedInput {
    Jws(PreparedCompactJws),
    Jwt(EncodedJwtSigningInput, SensitiveJwk),
}

impl PreparedInput {
    fn signing_input(&self) -> &[u8] {
        match self {
            Self::Jws(input) => input.signing_input(),
            Self::Jwt(input, _) => &input.signing_input,
        }
    }
}

pub(crate) fn prepare(
    request: &JoseExternalSignaturePrepareRequest,
) -> JoseWireResult<JoseExternalSignaturePrepareResult> {
    let input = request.input.as_option().ok_or_else(malformed)?;
    let (algorithm, prepared) = prepare_input(input)?;
    Ok(JoseExternalSignaturePrepareResult::default()
        .with_algorithm(JoseSignatureAlgorithm::from(algorithm))
        .with_signing_input(prepared.signing_input().to_vec()))
}

pub(crate) fn complete(
    request: &JoseExternalSignatureCompleteRequest,
) -> JoseWireResult<JoseCompactResult> {
    let input = request.input.as_option().ok_or_else(malformed)?;
    let (algorithm, prepared) = prepare_input(input)?;
    let signature = signature_bytes(algorithm, request)?;
    match prepared {
        PreparedInput::Jws(prepared) => {
            verify_signature(
                algorithm,
                &input.public_key,
                prepared.signing_input(),
                &signature,
            )?;
            prepared.complete(&signature)
        }
        PreparedInput::Jwt(prepared, jwk) => {
            let mut compact = Zeroizing::new(
                complete_external_jwt(prepared, algorithm, &jwk, &signature)
                    .map_err(|error| crate::map_failure::jwt(&error))?,
            );
            Ok(JoseCompactResult::default().with_compact(core::mem::take(&mut *compact)))
        }
    }
}

fn prepare_input(
    input: &JoseExternalSignatureInput,
) -> JoseWireResult<(JwtAlgorithm, PreparedInput)> {
    let (algorithm, prepared) = match input.operation.as_ref().ok_or_else(malformed)? {
        Operation::Jws(request) => {
            if request.signer_handle.is_some() {
                return Err(malformed());
            }
            let external = ExternalJwsAlgorithm::try_from(request.algorithm)?;
            let algorithm =
                JwtAlgorithm::from_jose_name(external.as_str()).ok_or_else(unsupported)?;
            let prepared = prepare_compact_jws(request)?;
            // Reject impossible output budgets before prompting for a hardware key.
            prepared.validate_signature_length(algorithm.signature_len())?;
            (algorithm, PreparedInput::Jws(prepared))
        }
        Operation::Jwt(request) => {
            if request.signer_handle.is_some() {
                return Err(malformed());
            }
            let jwk = jwk_from_json(&request.jwk_json, JwkOperation::Sign)?;
            let options = header_options(request.header_options.as_option().cloned())?;
            let (algorithm, prepared) = prepare_external_jwt(&request.claims_json, &jwk, &options)
                .map_err(|error| crate::map_failure::jwt(&error))?;
            let public_key =
                jwt_public_key(algorithm, &jwk, |_| crate::jwt::JwtError::InvalidPublicKey)
                    .map_err(|_| JoseWireError::primitive_internal(Reason::JwtInvalidJwk))?;
            if public_key.as_slice() != input.public_key.as_slice() {
                return Err(JoseWireError::primitive_internal(
                    Reason::JwtSigningKeyMismatch,
                ));
            }
            (algorithm, PreparedInput::Jwt(prepared, jwk))
        }
    };
    validate_public_key(algorithm, &input.public_key)?;
    Ok((algorithm, prepared))
}

fn validate_public_key(algorithm: JwtAlgorithm, key: &[u8]) -> JoseWireResult<()> {
    let invalid = || JoseWireError::primitive_internal(Reason::JwtInvalidJwk);
    match algorithm {
        JwtAlgorithm::Eddsa => {
            reallyme_crypto::ed25519::assert_public_key(key).map_err(|_| invalid())?;
        }
        JwtAlgorithm::Es256 => {
            let _point = Zeroizing::new(
                reallyme_crypto::p256::decompress_public_key(key).map_err(|_| invalid())?,
            );
        }
        JwtAlgorithm::Es256k => {
            let (x, y) = reallyme_crypto::secp256k1::decompress_secp256k1_public_key(key)
                .map_err(|_| invalid())?;
            let _x = Zeroizing::new(x);
            let _y = Zeroizing::new(y);
        }
        _ if algorithm.akp_public_key_len() == Some(key.len()) => {}
        _ => return Err(invalid()),
    }
    Ok(())
}

fn signature_bytes(
    algorithm: JwtAlgorithm,
    request: &JoseExternalSignatureCompleteRequest,
) -> JoseWireResult<Zeroizing<Vec<u8>>> {
    match request.encoding.as_known() {
        Some(JoseSignatureEncoding::FixedWidth)
            if request.signature.len() == algorithm.signature_len() =>
        {
            Ok(Zeroizing::new(request.signature.to_vec()))
        }
        Some(JoseSignatureEncoding::Der) if algorithm == JwtAlgorithm::Es256 => {
            let signature = Zeroizing::new(
                reallyme_crypto::p256::p256_ecdsa_der_to_jose_signature(&request.signature)
                    .map_err(|_| JoseWireError::primitive_internal(Reason::JwsBadDerSignature))?,
            );
            Ok(Zeroizing::new(signature.to_vec()))
        }
        Some(JoseSignatureEncoding::FixedWidth) => Err(JoseWireError::primitive_internal(
            Reason::JwsBadRawSignature,
        )),
        _ => Err(unsupported()),
    }
}

fn verify_signature(
    algorithm: JwtAlgorithm,
    public_key: &[u8],
    signing_input: &[u8],
    signature: &[u8],
) -> JoseWireResult<()> {
    let invalid = || JoseWireError::primitive_internal(Reason::JwsInvalidSignature);
    match algorithm {
        JwtAlgorithm::Es256 => crate::jws::suites::es256::verify_p256_jose_prehash(
            signature,
            signing_input,
            public_key,
        )
        .map_err(|_| invalid()),
        JwtAlgorithm::Eddsa
        | JwtAlgorithm::Es256k
        | JwtAlgorithm::MlDsa44
        | JwtAlgorithm::MlDsa65
        | JwtAlgorithm::MlDsa87 => reallyme_crypto::dispatch::verify(
            algorithm.backend(),
            public_key,
            signing_input,
            signature,
        )
        .map_err(|_| invalid()),
        _ => Err(unsupported()),
    }
}

const fn malformed() -> JoseWireError {
    JoseWireError::primitive_internal(Reason::CommonMalformedProtobuf)
}

const fn unsupported() -> JoseWireError {
    JoseWireError::provider_internal(Reason::ProviderUnsupported)
}

#[cfg(test)]
#[path = "external_signature_tests.rs"]
mod tests;
