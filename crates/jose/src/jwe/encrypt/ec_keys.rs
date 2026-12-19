// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde_json::Map;

use reallyme_codec::base64url::base64url_to_bytes;

use crate::jwe::validate_ephemeral_key::{EphemeralCurve, PublicEphemeralJwk};
use crate::measure_encoding::base64url_len;
use crate::JsonValue;

use super::encode_jwe_base64url;
use crate::jwe::JweError;

pub(super) fn p256_epk_from_sec1_public_key(public_key_sec1: &[u8]) -> Result<JsonValue, JweError> {
    ec_epk_from_sec1_public_key(
        public_key_sec1,
        EphemeralCurve::P256,
        reallyme_crypto::p256::compress_public_key,
        reallyme_crypto::p256::decompress_public_key,
    )
}

pub(super) fn p256_public_key_from_jwk(jwk: &JsonValue) -> Result<Vec<u8>, JweError> {
    ec_public_key_from_jwk(
        jwk,
        EphemeralCurve::P256,
        reallyme_crypto::p256::decompress_public_key,
        reallyme_crypto::p256::compress_public_key,
    )
}

#[cfg(feature = "native")]
pub(super) fn p384_epk_from_sec1_public_key(public_key_sec1: &[u8]) -> Result<JsonValue, JweError> {
    ec_epk_from_sec1_public_key(
        public_key_sec1,
        EphemeralCurve::P384,
        reallyme_crypto::p384::compress_p384,
        reallyme_crypto::p384::decompress_p384,
    )
}

#[cfg(feature = "native")]
pub(super) fn p384_public_key_from_jwk(jwk: &JsonValue) -> Result<Vec<u8>, JweError> {
    ec_public_key_from_jwk(
        jwk,
        EphemeralCurve::P384,
        reallyme_crypto::p384::decompress_p384,
        reallyme_crypto::p384::compress_p384,
    )
}

#[cfg(feature = "native")]
pub(super) fn p521_epk_from_sec1_public_key(public_key_sec1: &[u8]) -> Result<JsonValue, JweError> {
    ec_epk_from_sec1_public_key(
        public_key_sec1,
        EphemeralCurve::P521,
        reallyme_crypto::p521::compress_p521,
        reallyme_crypto::p521::decompress_p521,
    )
}

#[cfg(feature = "native")]
pub(super) fn p521_public_key_from_jwk(jwk: &JsonValue) -> Result<Vec<u8>, JweError> {
    ec_public_key_from_jwk(
        jwk,
        EphemeralCurve::P521,
        reallyme_crypto::p521::decompress_p521,
        reallyme_crypto::p521::compress_p521,
    )
}

fn ec_epk_from_sec1_public_key(
    public_key_sec1: &[u8],
    curve: EphemeralCurve,
    compress: fn(&[u8]) -> Result<Vec<u8>, reallyme_crypto::core::CryptoError>,
    decompress: fn(&[u8]) -> Result<Vec<u8>, reallyme_crypto::core::CryptoError>,
) -> Result<JsonValue, JweError> {
    let uncompressed = ec_uncompressed_public_key(public_key_sec1, curve, compress, decompress)?;
    let (x, y) = ephemeral_coordinates(&uncompressed, curve)?;

    let mut epk = Map::new();
    epk.insert("kty".to_owned(), JsonValue::String("EC".to_owned()));
    epk.insert("crv".to_owned(), JsonValue::String(curve.name().to_owned()));
    epk.insert("x".to_owned(), JsonValue::String(encode_coordinate(x)?));
    epk.insert("y".to_owned(), JsonValue::String(encode_coordinate(y)?));
    Ok(JsonValue::Object(epk))
}

fn encode_coordinate(coordinate: &[u8]) -> Result<String, JweError> {
    let encoded = encode_jwe_base64url(coordinate);
    check_coordinate_encoding(coordinate.len(), &encoded)?;
    Ok(encoded)
}

pub(super) fn check_coordinate_encoding(width: usize, encoded: &str) -> Result<(), JweError> {
    let expected = base64url_len(width).ok_or(JweError::LengthOverflow)?;
    // Only fixed-width Base64URL text may enter the JSON header. These
    // characters take one byte each and require no JSON escaping.
    if encoded.len() != expected || !encoded.bytes().all(is_unescaped_base64url) {
        return Err(JweError::InvalidEncoding);
    }
    Ok(())
}

pub(super) const fn is_unescaped_base64url(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
}

// Keep the full SEC1 width, including leading zeros. The Base64URL
// coordinates then have a fixed JSON width for each curve.
pub(super) fn ephemeral_coordinates(
    sec1: &[u8],
    curve: EphemeralCurve,
) -> Result<(&[u8], &[u8]), JweError> {
    let x_start = SEC1_TAG_BYTES;
    let x_end = compressed_width(curve)?;
    let y_end = uncompressed_width(curve)?;
    if sec1.len() != y_end || sec1.first() != Some(&SEC1_UNCOMPRESSED) {
        return Err(JweError::InvalidKeyAgreementKey);
    }
    let x = sec1
        .get(x_start..x_end)
        .ok_or(JweError::InvalidKeyAgreementKey)?;
    let y = sec1
        .get(x_end..y_end)
        .ok_or(JweError::InvalidKeyAgreementKey)?;

    Ok((x, y))
}

const SEC1_COMPRESSED_EVEN: u8 = 0x02;
const SEC1_COMPRESSED_ODD: u8 = 0x03;
const SEC1_UNCOMPRESSED: u8 = 0x04;
const SEC1_TAG_BYTES: usize = 1;

fn compressed_width(curve: EphemeralCurve) -> Result<usize, JweError> {
    SEC1_TAG_BYTES
        .checked_add(curve.coordinate_len())
        .ok_or(JweError::LengthOverflow)
}

fn uncompressed_width(curve: EphemeralCurve) -> Result<usize, JweError> {
    compressed_width(curve)?
        .checked_add(curve.coordinate_len())
        .ok_or(JweError::LengthOverflow)
}

fn has_compressed_framing(point: &[u8], curve: EphemeralCurve) -> Result<bool, JweError> {
    Ok(point.len() == compressed_width(curve)?
        && matches!(
            point.first(),
            Some(&SEC1_COMPRESSED_EVEN | &SEC1_COMPRESSED_ODD)
        ))
}

fn ec_uncompressed_public_key(
    public_key_sec1: &[u8],
    curve: EphemeralCurve,
    compress: fn(&[u8]) -> Result<Vec<u8>, reallyme_crypto::core::CryptoError>,
    decompress: fn(&[u8]) -> Result<Vec<u8>, reallyme_crypto::core::CryptoError>,
) -> Result<Vec<u8>, JweError> {
    if has_compressed_framing(public_key_sec1, curve)? {
        return decompress(public_key_sec1).map_err(|_| JweError::InvalidKeyAgreementKey);
    }
    if public_key_sec1.len() == uncompressed_width(curve)?
        && public_key_sec1.first() == Some(&SEC1_UNCOMPRESSED)
    {
        compress(public_key_sec1).map_err(|_| JweError::InvalidKeyAgreementKey)?;
        return Ok(public_key_sec1.to_vec());
    }
    Err(JweError::InvalidKeyAgreementKey)
}

fn ec_public_key_from_jwk(
    jwk: &JsonValue,
    curve: EphemeralCurve,
    decompress: fn(&[u8]) -> Result<Vec<u8>, reallyme_crypto::core::CryptoError>,
    compress: fn(&[u8]) -> Result<Vec<u8>, reallyme_crypto::core::CryptoError>,
) -> Result<Vec<u8>, JweError> {
    let jwk = PublicEphemeralJwk::try_from(jwk)?;
    curve.validate_identity(jwk.key_type.as_bytes(), jwk.curve.as_bytes())?;
    // Bound both allocations before decoding even when the caller supplied
    // a JSON object directly and bypassed the compact-token size limit.
    for coordinate in [jwk.x, jwk.y] {
        check_coordinate_encoding(curve.coordinate_len(), coordinate)
            .map_err(|_| JweError::InvalidKeyAgreementKey)?;
    }
    let x = base64url_to_bytes(jwk.x).map_err(|_| JweError::InvalidKeyAgreementKey)?;
    let y = base64url_to_bytes(jwk.y).map_err(|_| JweError::InvalidKeyAgreementKey)?;
    curve.validate_coordinate_lengths(x.len(), y.len())?;

    let uncompressed_coordinate_len = uncompressed_width(curve)?;
    let mut uncompressed = Vec::with_capacity(uncompressed_coordinate_len);
    uncompressed.push(SEC1_UNCOMPRESSED);
    uncompressed.extend_from_slice(&x);
    uncompressed.extend_from_slice(&y);
    if uncompressed.len() != uncompressed_coordinate_len {
        return Err(JweError::InvalidKeyAgreementKey);
    }
    let compressed = compress(&uncompressed).map_err(|_| JweError::InvalidKeyAgreementKey)?;
    if !has_compressed_framing(&compressed, curve)? {
        return Err(JweError::InvalidKeyAgreementKey);
    }
    let decoded = decompress(&compressed).map_err(|_| JweError::InvalidKeyAgreementKey)?;
    if decoded != uncompressed {
        return Err(JweError::InvalidKeyAgreementKey);
    }
    Ok(compressed)
}

#[cfg(test)]
mod tests {
    use super::{
        compressed_width, ephemeral_coordinates, has_compressed_framing, uncompressed_width,
        EphemeralCurve, JweError,
    };

    #[test]
    fn coordinates_require_exact_uncompressed_framing() -> Result<(), JweError> {
        for (curve, compressed, uncompressed) in [
            (EphemeralCurve::P256, 33, 65),
            #[cfg(feature = "native")]
            (EphemeralCurve::P384, 49, 97),
            #[cfg(feature = "native")]
            (EphemeralCurve::P521, 67, 133),
        ] {
            assert_eq!(compressed_width(curve)?, compressed);
            assert_eq!(uncompressed_width(curve)?, uncompressed);
            let mut point = vec![0; uncompressed];
            for tag in [0x00, 0x02, 0x03, 0x06, 0x07] {
                *point.first_mut().ok_or(JweError::InvalidKeyAgreementKey)? = tag;
                assert!(matches!(
                    ephemeral_coordinates(&point, curve),
                    Err(JweError::InvalidKeyAgreementKey)
                ));
            }
            *point.first_mut().ok_or(JweError::InvalidKeyAgreementKey)? = 0x04;
            let (x, y) = ephemeral_coordinates(&point, curve)?;
            assert_eq!(x.len(), curve.coordinate_len());
            assert_eq!(y.len(), curve.coordinate_len());
            point.push(0);
            assert!(matches!(
                ephemeral_coordinates(&point, curve),
                Err(JweError::InvalidKeyAgreementKey)
            ));
            point.truncate(compressed);
            assert!(!has_compressed_framing(&point, curve)?);
            for tag in [0x02, 0x03] {
                *point.first_mut().ok_or(JweError::InvalidKeyAgreementKey)? = tag;
                assert!(has_compressed_framing(&point, curve)?);
            }
            assert!(matches!(
                ephemeral_coordinates(&point, curve),
                Err(JweError::InvalidKeyAgreementKey)
            ));
        }
        Ok(())
    }
}
