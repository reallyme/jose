// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::base64url::base64url_to_bytes;
use reallyme_crypto::core::CryptoError;
use zeroize::Zeroizing;

use crate::{measure_encoding::base64url_len, resolve_algorithm::JwtAlgorithm, Jwk};

use super::JwtError;

pub(crate) fn jwt_public_key(
    algorithm: JwtAlgorithm,
    jwk: &Jwk,
    classical_error: impl FnOnce(CryptoError) -> JwtError,
) -> Result<Zeroizing<Vec<u8>>, JwtError> {
    let Some(expected_len) = algorithm.akp_public_key_len() else {
        return jwk
            .public_key_bytes()
            .map(Zeroizing::new)
            .map_err(classical_error);
    };
    let Jwk::Akp(key) = jwk else {
        return Err(JwtError::UnsupportedAlgorithm);
    };
    if key.kty != "AKP"
        || !algorithm.matches_jwk(jwk)
        || key.use_.as_deref().is_some_and(|value| value != "sig")
    {
        return Err(JwtError::UnsupportedAlgorithm);
    }
    // The admitted suite bounds base64 decoding and binds equal-width keys to
    // their own algorithm before the backend parses the public key.
    let encoded_len = base64url_len(expected_len).ok_or(JwtError::LengthOverflow)?;
    if key.public_key.len() != encoded_len {
        return Err(JwtError::InvalidPublicKey);
    }
    let bytes = Zeroizing::new(
        base64url_to_bytes(&key.public_key).map_err(|_| JwtError::InvalidPublicKey)?,
    );
    if bytes.len() != expected_len {
        return Err(JwtError::InvalidPublicKey);
    }
    Ok(bytes)
}
