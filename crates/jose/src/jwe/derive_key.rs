// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

include!("derive_key.adapters.rs");

use reallyme_codec::base64url::base64url_to_bytes;

use reallyme_crypto::concat_kdf::{
    JwaAlgorithmId, JwaConcatKdfRequest, JwaPartyInfo, JwaSharedSecret,
};

use crate::Zeroizing;

use super::{CompactJweProtectedHeader, JweContentEncryptionAlgorithm, JweError};

/// Derives an ECDH-ES content-encryption key from a caller-computed shared
/// secret and the JOSE protected-header party-info parameters.
///
/// The ECDH operation itself is intentionally outside this helper: callers own
/// private-key lookup, `epk` validation, and curve-specific agreement. JOSE owns
/// the JWA Concat KDF profile and header parameter handling.
///
/// # Errors
///
/// Returns [`JweError`] when the shared secret or party-info values are invalid,
/// the content-encryption algorithm is unsupported by this profile, or the
/// Concat KDF backend fails.
pub fn derive_ecdh_es_content_encryption_key(
    shared_secret: &[u8],
    header: &CompactJweProtectedHeader,
) -> Result<Zeroizing<Vec<u8>>, JweError> {
    derive_cek(
        shared_secret,
        header.enc,
        PartyInfo::Encoded(header.apu.as_deref()),
        PartyInfo::Encoded(header.apv.as_deref()),
    )
}

pub(crate) enum PartyInfo<'a> {
    Raw(Option<&'a [u8]>),
    Encoded(Option<&'a str>),
}

impl PartyInfo<'_> {
    fn validated(self) -> Result<JwaPartyInfo, JweError> {
        let decoded;
        let bytes = match self {
            Self::Raw(Some(bytes)) => bytes,
            Self::Encoded(Some(value)) => {
                // Party identifiers can correlate messages even when public.
                decoded =
                    Zeroizing::new(base64url_to_bytes(value).map_err(|_| JweError::InvalidHeader)?);
                &decoded
            }
            Self::Raw(None) | Self::Encoded(None) => &[],
        };
        JwaPartyInfo::from_slice(bytes).map_err(|_| JweError::InvalidHeader)
    }
}

pub(crate) fn derive_cek(
    shared_secret: &[u8],
    enc: JweContentEncryptionAlgorithm,
    apu: PartyInfo<'_>,
    apv: PartyInfo<'_>,
) -> Result<Zeroizing<Vec<u8>>, JweError> {
    let shared_secret =
        JwaSharedSecret::from_slice(shared_secret).map_err(|_| JweError::InvalidSharedSecret)?;
    let algorithm_id =
        JwaAlgorithmId::from_slice(enc.as_str().as_bytes()).map_err(|_| JweError::InvalidHeader)?;
    let request = JwaConcatKdfRequest {
        shared_secret: &shared_secret,
        algorithm_id: &algorithm_id,
        party_u_info: &apu.validated()?,
        party_v_info: &apv.validated()?,
    };
    match enc {
        JweContentEncryptionAlgorithm::A128Gcm => {
            derive_for_len::<{ JweContentEncryptionAlgorithm::A128Gcm.key_len() }>(&request)
        }
        JweContentEncryptionAlgorithm::A192Gcm => {
            derive_for_len::<{ JweContentEncryptionAlgorithm::A192Gcm.key_len() }>(&request)
        }
        JweContentEncryptionAlgorithm::A256Gcm => {
            derive_for_len::<{ JweContentEncryptionAlgorithm::A256Gcm.key_len() }>(&request)
        }
    }
}

fn derive_for_len<const N: usize>(
    request: &JwaConcatKdfRequest<'_>,
) -> Result<Zeroizing<Vec<u8>>, JweError> {
    let derived = reallyme_crypto::concat_kdf::derive_jwa_concat_kdf_sha256::<N>(request)
        .map_err(|_| JweError::KeyDerivation)?;
    Ok(Zeroizing::new(derived.into_zeroizing().to_vec()))
}
