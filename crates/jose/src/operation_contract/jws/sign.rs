// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Canonical compact-JWS signing semantics.

use reallyme_crypto::dispatch::sign as dispatch_sign;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::jws::parse_header::JwsAlgorithm;
use crate::jws::sign::{encode_compact_jws, encode_jws_signing_input, JwsSigningInputError};
use crate::jws::sign_p256::{sign_p256_jose_signature, P256JoseSignErrorReason};

/// Owned compact-JWS signing result.
pub(crate) struct SignedCompactJws(String);

impl SignedCompactJws {
    /// Transfers the compact serialization to the caller.
    pub(crate) fn into_string(self) -> String {
        self.0
    }
}

/// Stable reasons for compact-JWS signing failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum JwsSignErrorReason {
    /// Checked signing-input or compact-output length arithmetic overflowed.
    LengthOverflow,
    /// The encoded compact JWS exceeded its public parser limit.
    InputTooLarge,
    /// The selected signature provider could not sign the input.
    SignFailed,
    /// A P-256 provider signature could not be converted from DER to JOSE form.
    BadDerSignature,
}

/// Typed compact-JWS signing error.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("JWS signing failed")]
pub(crate) struct JwsSignError {
    reason: JwsSignErrorReason,
}

impl JwsSignError {
    const fn new(reason: JwsSignErrorReason) -> Self {
        Self { reason }
    }

    /// Returns the fixed, non-sensitive failure reason.
    pub(crate) const fn reason(&self) -> JwsSignErrorReason {
        self.reason
    }
}

/// Signs one compact JWS with the selected typed algorithm.
pub(crate) fn sign_jws(
    algorithm: JwsAlgorithm,
    private_key: &[u8],
    payload: &str,
) -> Result<SignedCompactJws, JwsSignError> {
    let signing_input =
        encode_jws_signing_input(algorithm, payload.as_bytes()).map_err(map_signing_input_error)?;
    let signature = match algorithm {
        JwsAlgorithm::Es256 => Zeroizing::new(
            sign_p256_jose_signature(private_key, &signing_input.signing_input)
                .map_err(|error| match error.reason() {
                    P256JoseSignErrorReason::SignFailed => {
                        JwsSignError::new(JwsSignErrorReason::SignFailed)
                    }
                    P256JoseSignErrorReason::BadDerSignature => {
                        JwsSignError::new(JwsSignErrorReason::BadDerSignature)
                    }
                })?
                .to_vec(),
        ),
        JwsAlgorithm::Eddsa
        | JwsAlgorithm::MlDsa44
        | JwsAlgorithm::MlDsa65
        | JwsAlgorithm::MlDsa87 => Zeroizing::new(
            dispatch_sign(
                algorithm.suite().backend(),
                private_key,
                &signing_input.signing_input,
            )
            .map_err(|_| JwsSignError::new(JwsSignErrorReason::SignFailed))?,
        ),
    };
    if signature.len() != algorithm.suite().signature_len() {
        return Err(JwsSignError::new(JwsSignErrorReason::SignFailed));
    }
    let compact = encode_compact_jws(signing_input, &signature).map_err(map_signing_input_error)?;
    Ok(SignedCompactJws(compact))
}

const fn map_signing_input_error(error: JwsSigningInputError) -> JwsSignError {
    let reason = match error {
        JwsSigningInputError::LengthOverflow => JwsSignErrorReason::LengthOverflow,
        JwsSigningInputError::InputTooLarge => JwsSignErrorReason::InputTooLarge,
    };
    JwsSignError::new(reason)
}
