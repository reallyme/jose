// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde::Serialize;
use zeroize::Zeroize;

use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_crypto::core::RngOutputKind;

use super::parse_compact::{checked_compact_jwe_len, JWE_COMPACT_SEPARATOR_COUNT};
use super::validate_key_management::validate_content_encryption_key_length;
use crate::measure_encoding::base64url_len;
use crate::{JsonValue, SecureRandom, Zeroizing};

use super::{
    compression::compress_deflate, parse_compact::format_compact_jwe, JweCompressionAlgorithm,
    JweContentEncryptionAlgorithm, JweError, JweKeyManagementAlgorithm, MAX_DECOMPRESSED_JWE_BYTES,
};

// Array-length equality keeps the shared nonce-size invariant compile-time
// checked without introducing a terminating assertion into production code.
const _: [(); reallyme_crypto::aes::AES_128_GCM_NONCE_LENGTH] =
    [(); reallyme_crypto::aes::AES_192_GCM_NONCE_LENGTH];
const _: [(); reallyme_crypto::aes::AES_128_GCM_NONCE_LENGTH] =
    [(); reallyme_crypto::aes::AES_256_GCM_NONCE_LENGTH];

/// Compact JWE encryption request.
pub struct CompactJweEncryptRequest<'a> {
    /// Plaintext bytes to encrypt.
    plaintext: &'a [u8],
    /// Content-encryption algorithm.
    enc: JweContentEncryptionAlgorithm,
    /// Optional plaintext compression performed before content encryption.
    compression: Option<JweCompressionAlgorithm>,
    /// Optional key identifier copied into the protected header.
    kid: Option<&'a str>,
    /// Agreement PartyUInfo as raw bytes; JOSE encodes this as Base64URL.
    apu: Option<&'a [u8]>,
    /// Agreement PartyVInfo as raw bytes; JOSE encodes this as Base64URL.
    apv: Option<&'a [u8]>,
    /// Optional JOSE type.
    typ: Option<&'a str>,
    /// Optional JOSE content type.
    cty: Option<&'a str>,
}

impl<'a> CompactJweEncryptRequest<'a> {
    /// Builds a compact-JWE encryption request over caller-owned plaintext bytes.
    #[must_use]
    pub const fn new(plaintext: &'a [u8], enc: JweContentEncryptionAlgorithm) -> Self {
        Self {
            plaintext,
            enc,
            compression: None,
            kid: None,
            apu: None,
            apv: None,
            typ: None,
            cty: None,
        }
    }

    /// Compresses plaintext before encryption and writes the algorithm to `zip`.
    #[must_use]
    pub const fn with_compression(mut self, compression: JweCompressionAlgorithm) -> Self {
        self.compression = Some(compression);
        self
    }

    /// Sets the protected-header `kid` value.
    #[must_use]
    pub const fn with_kid(mut self, kid: &'a str) -> Self {
        self.kid = Some(kid);
        self
    }

    /// Sets raw Agreement PartyUInfo bytes.
    #[must_use]
    pub const fn with_apu(mut self, apu: &'a [u8]) -> Self {
        self.apu = Some(apu);
        self
    }

    /// Sets raw Agreement PartyVInfo bytes.
    #[must_use]
    pub const fn with_apv(mut self, apv: &'a [u8]) -> Self {
        self.apv = Some(apv);
        self
    }

    /// Sets the protected-header `typ` value.
    #[must_use]
    pub const fn with_typ(mut self, typ: &'a str) -> Self {
        self.typ = Some(typ);
        self
    }

    /// Sets the protected-header `cty` value.
    #[must_use]
    pub const fn with_cty(mut self, cty: &'a str) -> Self {
        self.cty = Some(cty);
        self
    }

    /// Returns plaintext bytes to encrypt.
    #[must_use]
    pub const fn plaintext(&self) -> &'a [u8] {
        self.plaintext
    }

    /// Returns the content-encryption algorithm.
    #[must_use]
    pub const fn enc(&self) -> JweContentEncryptionAlgorithm {
        self.enc
    }

    /// Returns the selected plaintext compression algorithm.
    #[must_use]
    pub const fn compression(&self) -> Option<JweCompressionAlgorithm> {
        self.compression
    }

    pub(crate) const fn kid(&self) -> Option<&'a str> {
        self.kid
    }

    pub(crate) const fn apu(&self) -> Option<&'a [u8]> {
        self.apu
    }

    pub(crate) const fn apv(&self) -> Option<&'a [u8]> {
        self.apv
    }

    pub(crate) const fn typ(&self) -> Option<&'a str> {
        self.typ
    }

    pub(crate) const fn cty(&self) -> Option<&'a str> {
        self.cty
    }
}

mod ec_keys;
mod key_management;

pub use key_management::{
    DirectJweKeyEncryptor, JweContentEncryptionKeyEncryptor, P256EcdhEsJweKeyEncryptor,
    P256EcdhEsJweKeyResolver, PreparedJweEncryptionKey,
};
#[cfg(feature = "native")]
pub use key_management::{
    P384EcdhEsJweKeyEncryptor, P384EcdhEsJweKeyResolver, P521EcdhEsJweKeyEncryptor,
    P521EcdhEsJweKeyResolver,
};

/// Encrypts plaintext bytes as a compact JWE.
///
/// The protected header is authenticated as JWE AAD. For `ECDH-ES`, this
/// function relies on the supplied encryptor to produce fresh key agreement
/// material.
///
/// `rng` supplies the fresh AES-GCM IV. ECDH-ES encryptors generate their
/// ephemeral keypairs independently through the cryptographic backend's
/// CSPRNG, so injecting a deterministic IV source does not make ECDH key
/// generation deterministic.
/// Use [`crate::OsSecureRandom`] in production. Reusing an IV with the same
/// direct CEK repeats an AES-GCM nonce and compromises confidentiality and
/// integrity; deterministic sources belong only in isolated tests.
///
/// # Errors
///
/// Returns [`JweError`] when key-management output is invalid, randomness is
/// unavailable, header serialization fails, content-encryption input lengths
/// are invalid, encryption fails, the compact exceeds the size limit, or length
/// arithmetic overflows.
pub fn encrypt_compact_jwe_bytes<R: SecureRandom + ?Sized>(
    request: &CompactJweEncryptRequest<'_>,
    key_encryptor: &mut dyn JweContentEncryptionKeyEncryptor,
    rng: &mut R,
) -> Result<String, JweError> {
    crate::operation_contract::jwe::encrypt_jwe(request, key_encryptor, rng)
}

pub(crate) fn encrypt_compact_jwe_bytes_core<R: SecureRandom + ?Sized>(
    request: &CompactJweEncryptRequest<'_>,
    key_encryptor: &mut dyn JweContentEncryptionKeyEncryptor,
    rng: &mut R,
) -> Result<String, JweError> {
    if request.apu().is_some() && request.apu() == request.apv() {
        return Err(JweError::InvalidHeader);
    }
    // Bound caller-controlled input before key agreement or encoding. Each
    // component must fit even before JSON and Base64URL expansion.
    let input_lengths = [
        request.plaintext().len(),
        request.kid().map_or(0, str::len),
        request.typ().map_or(0, str::len),
        request.cty().map_or(0, str::len),
        request.apu().map_or(0, <[u8]>::len),
        request.apv().map_or(0, <[u8]>::len),
    ];
    let input_len = input_lengths
        .into_iter()
        .try_fold(0_usize, |total, length| {
            total.checked_add(length).ok_or(JweError::LengthOverflow)
        })?;
    if input_len > MAX_DECOMPRESSED_JWE_BYTES {
        return Err(JweError::InputTooLarge);
    }
    let compressed_plaintext = match request.compression() {
        Some(JweCompressionAlgorithm::Deflate) => Some(compress_deflate(request.plaintext())?),
        None => None,
    };
    let encryption_plaintext = compressed_plaintext
        .as_ref()
        .map(|plaintext| plaintext.as_slice())
        .unwrap_or_else(|| request.plaintext());
    let prepared = key_encryptor.prepare_content_encryption_key(request)?;
    let header = SerializableCompactJweProtectedHeader {
        alg: prepared.alg,
        enc: request.enc(),
        zip: request.compression(),
        kid: request.kid(),
        apu: encode_optional_base64url(request.apu()),
        apv: encode_optional_base64url(request.apv()),
        epk: prepared.epk.as_ref(),
        typ: request.typ(),
        cty: request.cty(),
    };
    super::validate_header::validate_jwe_header_structure(
        prepared.alg,
        prepared.epk.is_some(),
        request.apu().is_some(),
        request.apv().is_some(),
    )?;
    let protected_header_json = crate::serialize_bounded::encode(
        &header,
        super::MAX_COMPACT_JWE_BYTES,
        JweError::InputTooLarge,
        JweError::InvalidHeader,
    )?;
    // The serialized owner is sufficient from here. Do not retain the separate
    // party-information copies while sizing or encrypting the message.
    drop(header);
    let expected_len = measure_compact_jwe(
        protected_header_json.len(),
        prepared.encrypted_key.len(),
        encryption_plaintext.len(),
        request.enc(),
    )?;
    validate_content_encryption_key_length(request.enc(), prepared.cek.len())?;
    let protected_header = Zeroizing::new(encode_jwe_base64url(&protected_header_json));

    let mut nonce = [0u8; reallyme_crypto::aes::AES_128_GCM_NONCE_LENGTH];
    rng.fill_secure(&mut nonce, RngOutputKind::AeadNonce12)
        .map_err(|_| JweError::Randomness)?;
    let ciphertext_with_tag = encrypt_content(
        request.enc(),
        &prepared.cek,
        &nonce,
        protected_header.as_bytes(),
        encryption_plaintext,
    )?;
    let ciphertext_and_tag = ciphertext_with_tag.as_bytes();
    let tag_len = request.enc().tag_len();
    let split_at = validate_gcm_output_len(
        encryption_plaintext.len(),
        tag_len,
        ciphertext_and_tag.len(),
    )?;
    let encrypted_key = encode_jwe_base64url(&prepared.encrypted_key);
    let iv = encode_jwe_base64url(&nonce);
    let ciphertext_bytes = ciphertext_and_tag
        .get(..split_at)
        .ok_or(JweError::LengthOverflow)?;
    let tag_bytes = ciphertext_and_tag
        .get(split_at..)
        .ok_or(JweError::LengthOverflow)?;
    let ciphertext = encode_jwe_base64url(ciphertext_bytes);
    let tag = encode_jwe_base64url(tag_bytes);

    let compact = format_compact_jwe(&protected_header, &encrypted_key, &iv, &ciphertext, &tag)?;
    if compact.len() != expected_len {
        return Err(JweError::InvalidEncoding);
    }
    Ok(compact)
}

fn measure_compact_jwe(
    header_len: usize,
    encrypted_key_len: usize,
    plaintext_len: usize,
    enc: JweContentEncryptionAlgorithm,
) -> Result<usize, JweError> {
    let segments = [
        header_len,
        encrypted_key_len,
        enc.nonce_len(),
        plaintext_len,
        enc.tag_len(),
    ];
    let total = segments
        .into_iter()
        .try_fold(JWE_COMPACT_SEPARATOR_COUNT, |sum, len| {
            let encoded = base64url_len(len).ok_or(JweError::LengthOverflow)?;
            sum.checked_add(encoded).ok_or(JweError::LengthOverflow)
        })?;
    checked_compact_jwe_len(total)
}

fn validate_gcm_output_len(
    plaintext_len: usize,
    tag_len: usize,
    combined_len: usize,
) -> Result<usize, JweError> {
    let expected = plaintext_len
        .checked_add(tag_len)
        .ok_or(JweError::LengthOverflow)?;
    // The compact size was calculated before encryption. A successful backend
    // result must preserve plaintext width and append exactly one GCM tag.
    if combined_len != expected {
        return Err(JweError::Encrypt);
    }
    Ok(plaintext_len)
}

#[cfg(kani)]
#[path = "encrypt_width_proofs.rs"]
mod width_proofs;

/// Encrypts a JSON-serializable payload as a compact JWE.
///
/// # Errors
///
/// Returns [`JweError`] when payload JSON serialization fails or when
/// [`encrypt_compact_jwe_bytes`] fails.
pub fn encrypt_compact_jwe_json<T: Serialize, R: SecureRandom + ?Sized>(
    payload: &T,
    enc: JweContentEncryptionAlgorithm,
    key_encryptor: &mut dyn JweContentEncryptionKeyEncryptor,
    rng: &mut R,
) -> Result<String, JweError> {
    let plaintext = crate::serialize_bounded::encode(
        payload,
        MAX_DECOMPRESSED_JWE_BYTES,
        JweError::InputTooLarge,
        JweError::InvalidPayloadJson,
    )?;
    // Custom serializers can emit duplicate keys that the receiver rejects.
    crate::reject_duplicate_json_members::reject_duplicate_json_members(&plaintext)
        .map_err(|_| JweError::InvalidPayloadJson)?;
    crate::operation_contract::jwe::encrypt_jwe(
        &CompactJweEncryptRequest::new(&plaintext, enc),
        key_encryptor,
        rng,
    )
}

#[derive(Serialize)]
struct SerializableCompactJweProtectedHeader<'a> {
    alg: JweKeyManagementAlgorithm,
    enc: JweContentEncryptionAlgorithm,
    #[serde(skip_serializing_if = "Option::is_none")]
    zip: Option<JweCompressionAlgorithm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kid: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    apu: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    apv: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    epk: Option<&'a JsonValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    typ: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cty: Option<&'a str>,
}

impl Drop for SerializableCompactJweProtectedHeader<'_> {
    fn drop(&mut self) {
        // Party information can identify a person. Wipe encoded copies even
        // when structural validation or serialization fails.
        self.apu.zeroize();
        self.apv.zeroize();
    }
}

fn encrypt_content(
    enc: JweContentEncryptionAlgorithm,
    cek: &[u8],
    iv: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<reallyme_crypto::aes::CiphertextWithTag, JweError> {
    match enc {
        JweContentEncryptionAlgorithm::A128Gcm => {
            let key = reallyme_crypto::aes::Aes128GcmKey::from_slice(cek)
                .map_err(|_| JweError::InvalidContentEncryptionKey)?;
            let nonce = reallyme_crypto::aes::Aes128GcmNonce::from_slice(iv)
                .map_err(|_| JweError::InvalidContentCipherInput)?;
            reallyme_crypto::aes::encrypt_aes128_gcm(
                &reallyme_crypto::aes::Aes128GcmEncryptRequest {
                    key: &key,
                    nonce,
                    aad,
                    plaintext,
                },
            )
            .map_err(|_| JweError::Encrypt)
        }
        JweContentEncryptionAlgorithm::A192Gcm => {
            let key = reallyme_crypto::aes::Aes192GcmKey::from_slice(cek)
                .map_err(|_| JweError::InvalidContentEncryptionKey)?;
            let nonce = reallyme_crypto::aes::Aes192GcmNonce::from_slice(iv)
                .map_err(|_| JweError::InvalidContentCipherInput)?;
            reallyme_crypto::aes::encrypt_aes192_gcm(
                &reallyme_crypto::aes::Aes192GcmEncryptRequest {
                    key: &key,
                    nonce,
                    aad,
                    plaintext,
                },
            )
            .map_err(|_| JweError::Encrypt)
        }
        JweContentEncryptionAlgorithm::A256Gcm => {
            let key = reallyme_crypto::aes::Aes256GcmKey::from_slice(cek)
                .map_err(|_| JweError::InvalidContentEncryptionKey)?;
            let nonce = reallyme_crypto::aes::Aes256GcmNonce::from_slice(iv)
                .map_err(|_| JweError::InvalidContentCipherInput)?;
            reallyme_crypto::aes::encrypt(&reallyme_crypto::aes::EncryptRequest {
                key: &key,
                nonce,
                aad,
                plaintext,
            })
            .map_err(|_| JweError::Encrypt)
        }
    }
}

fn encode_optional_base64url(value: Option<&[u8]>) -> Option<String> {
    value.map(encode_jwe_base64url)
}

fn encode_jwe_base64url(bytes: &[u8]) -> String {
    bytes_to_base64url(bytes)
}
