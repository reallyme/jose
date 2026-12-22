// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

fn decrypt_direct_jwe(case: &JweCase, compact: &CompactJwe) -> AuditResult<Vec<u8>> {
    ensure(
        compact.encrypted_key.is_empty(),
        AuditReason::DirectEncryptedKey,
    )?;
    let cek_hex = case
        .cek_hex
        .as_deref()
        .ok_or_else(|| general(AuditReason::MissingField))?;
    let cek = decode_hex(cek_hex)?;
    decrypt_jwe_with_cek(case, compact, &cek)
}

fn decrypt_jwe_with_cek(case: &JweCase, compact: &CompactJwe, cek: &[u8]) -> AuditResult<Vec<u8>> {
    let iv = decode_base64url(&compact.iv)?;
    let ciphertext = decode_base64url(&compact.ciphertext)?;
    let tag = decode_base64url(&compact.tag)?;
    ensure(iv.len() == 12, AuditReason::InvalidIvLength)?;
    ensure(tag.len() == 16, AuditReason::InvalidTagLength)?;

    let mut ciphertext_and_tag = Vec::with_capacity(
        ciphertext
            .len()
            .checked_add(tag.len())
            .ok_or_else(|| general(AuditReason::JweDecrypt))?,
    );
    ciphertext_and_tag.extend_from_slice(&ciphertext);
    ciphertext_and_tag.extend_from_slice(&tag);

    let nonce = <&Nonce<U12>>::try_from(iv.as_slice())
        .map_err(|_| general(AuditReason::InvalidIvLength))?;

    let plaintext = match case.enc.as_str() {
        "A128GCM" => {
            ensure(cek.len() == 16, AuditReason::InvalidCekLength)?;
            let cipher = Aes128Gcm::new_from_slice(cek)
                .map_err(|_| general(AuditReason::InvalidCekLength))?;
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &ciphertext_and_tag,
                        aad: compact.protected.as_bytes(),
                    },
                )
                .map_err(|_| general(AuditReason::JweDecrypt))
        }
        "A192GCM" => {
            ensure(cek.len() == 24, AuditReason::InvalidCekLength)?;
            let cipher = AesGcm::<Aes192, U12>::new_from_slice(cek)
                .map_err(|_| general(AuditReason::InvalidCekLength))?;
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &ciphertext_and_tag,
                        aad: compact.protected.as_bytes(),
                    },
                )
                .map_err(|_| general(AuditReason::JweDecrypt))
        }
        "A256GCM" => {
            ensure(cek.len() == 32, AuditReason::InvalidCekLength)?;
            let cipher = Aes256Gcm::new_from_slice(cek)
                .map_err(|_| general(AuditReason::InvalidCekLength))?;
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &ciphertext_and_tag,
                        aad: compact.protected.as_bytes(),
                    },
                )
                .map_err(|_| general(AuditReason::JweDecrypt))
        }
        _ => return Err(general(AuditReason::UnsupportedContentEncryptionAlgorithm)),
    }?;

    match case.zip.as_deref() {
        Some("DEF") => decompress_jwe_plaintext(&plaintext),
        Some(_) => Err(general(AuditReason::UnsupportedAlgorithm)),
        None => Ok(plaintext),
    }
}

fn decompress_jwe_plaintext(compressed: &[u8]) -> AuditResult<Vec<u8>> {
    const MAX_PLAINTEXT_BYTES: usize = 1024 * 1024;
    let limit = MAX_PLAINTEXT_BYTES
        .checked_add(1)
        .ok_or_else(|| general(AuditReason::JweDecompression))?;
    let limit = u64::try_from(limit).map_err(|_| general(AuditReason::JweDecompression))?;
    let mut decoder = flate2::bufread::DeflateDecoder::new(Cursor::new(compressed));
    let mut plaintext = Vec::new();
    decoder
        .by_ref()
        .take(limit)
        .read_to_end(&mut plaintext)
        .map_err(|_| general(AuditReason::JweDecompression))?;
    if plaintext.len() > MAX_PLAINTEXT_BYTES {
        return Err(general(AuditReason::JweDecompressedPlaintextTooLarge));
    }
    Ok(plaintext)
}

fn valid_cek_len(enc: &str, len: usize) -> bool {
    matches!(
        (enc, len),
        ("A128GCM", 16) | ("A192GCM", 24) | ("A256GCM", 32)
    )
}

fn parse_jws(input: &str) -> AuditResult<CompactJws> {
    let parts: Vec<&str> = input.split('.').collect();
    ensure(parts.len() == 3, AuditReason::CompactPartCount)?;
    ensure(!parts[0].is_empty(), AuditReason::CompactEmptyPart)?;
    ensure(!parts[1].is_empty(), AuditReason::CompactEmptyPart)?;
    Ok(CompactJws {
        protected: parts[0].to_owned(),
        payload: parts[1].to_owned(),
        signature: parts[2].to_owned(),
    })
}

fn parse_jwe(input: &str) -> AuditResult<CompactJwe> {
    let parts: Vec<&str> = input.split('.').collect();
    ensure(parts.len() == 5, AuditReason::CompactPartCount)?;
    ensure(!parts[0].is_empty(), AuditReason::CompactEmptyPart)?;
    ensure(!parts[2].is_empty(), AuditReason::CompactEmptyPart)?;
    ensure(!parts[4].is_empty(), AuditReason::CompactEmptyPart)?;
    Ok(CompactJwe {
        protected: parts[0].to_owned(),
        encrypted_key: parts[1].to_owned(),
        iv: parts[2].to_owned(),
        ciphertext: parts[3].to_owned(),
        tag: parts[4].to_owned(),
    })
}

fn decode_json_segment(segment: &str) -> AuditResult<EmbeddedDocument> {
    let bytes = decode_base64url(segment)?;
    EmbeddedDocument::decode(&bytes).map_err(|_| general(AuditReason::HeaderJson))
}

fn jws_signing_input(protected: &str, payload: &str) -> String {
    let mut out = String::with_capacity(protected.len() + payload.len() + 1);
    out.push_str(protected);
    out.push('.');
    out.push_str(payload);
    out
}

fn verify_signature(
    alg: SignatureAlgorithm,
    public_key: &[u8],
    signing_input: &[u8],
    signature: &[u8],
) -> AuditResult<bool> {
    if signature.len() != alg.signature_len() {
        return Ok(false);
    }

    match alg {
        SignatureAlgorithm::Es256 => {
            let key = P256VerifyingKey::from_sec1_bytes(public_key)
                .map_err(|_| general(AuditReason::PublicKeyRejected))?;
            let signature = P256Signature::from_slice(signature)
                .map_err(|_| general(AuditReason::SignatureLength))?;
            Ok(key.verify(signing_input, &signature).is_ok())
        }
        SignatureAlgorithm::Es256K => {
            let key = K256VerifyingKey::from_sec1_bytes(public_key)
                .map_err(|_| general(AuditReason::PublicKeyRejected))?;
            let signature = K256Signature::from_slice(signature)
                .map_err(|_| general(AuditReason::SignatureLength))?;
            Ok(key.verify(signing_input, &signature).is_ok())
        }
        SignatureAlgorithm::EdDsa => {
            let bytes: [u8; 32] = public_key
                .try_into()
                .map_err(|_| general(AuditReason::PublicKeyLength))?;
            let key = VerifyingKey::from_bytes(&bytes)
                .map_err(|_| general(AuditReason::PublicKeyRejected))?;
            let signature = Ed25519Signature::from_slice(signature)
                .map_err(|_| general(AuditReason::SignatureLength))?;
            Ok(key.verify(signing_input, &signature).is_ok())
        }
    }
}

fn decode_hex(input: &str) -> AuditResult<Vec<u8>> {
    hex::decode(input).map_err(|_| general(AuditReason::Hex))
}

fn decode_base64url(input: &str) -> AuditResult<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|_| general(AuditReason::Base64Url))
}

fn ensure(condition: bool, reason: AuditReason) -> AuditResult<()> {
    if condition {
        Ok(())
    } else {
        Err(general(reason))
    }
}

fn general(reason: AuditReason) -> AuditError {
    AuditError {
        context: AuditContext::General,
        reason,
    }
}

fn manifest_error(reason: AuditReason) -> AuditError {
    AuditError {
        context: AuditContext::Manifest,
        reason,
    }
}

fn attach_case(error: AuditError, id: &str) -> AuditError {
    AuditError {
        context: AuditContext::Case(CaseId::from_str(id)),
        reason: error.reason,
    }
}

fn audit_alg_header(protected: &EmbeddedDocument, expected_alg: &str) -> AuditResult<()> {
    ensure(
        protected.value.get("alg").and_then(|item| item.as_str()) == Some(expected_alg),
        AuditReason::HeaderMismatch,
    )
}

fn audit_jwk_binding(case: &SignedJwtCase, protected: &EmbeddedDocument) -> AuditResult<()> {
    let jwk_alg = case
        .verification_jwk
        .value
        .get("alg")
        .and_then(|item| item.as_str())
        .ok_or_else(|| general(AuditReason::MissingField))?;
    let header_alg = protected
        .value
        .get("alg")
        .and_then(|item| item.as_str())
        .ok_or_else(|| general(AuditReason::HeaderMismatch))?;
    if case.expected_error.as_deref() == Some("AlgorithmMismatch") {
        ensure(
            header_alg != jwk_alg,
            AuditReason::UnsupportedAlgorithmVectorInvalid,
        )
    } else if case.expected_error.as_deref() == Some("KeyIdMismatch") {
        let header_kid = protected
            .value
            .get("kid")
            .and_then(|item| item.as_str())
            .ok_or_else(|| general(AuditReason::HeaderMismatch))?;
        let jwk_kid = case
            .verification_jwk
            .value
            .get("kid")
            .and_then(|item| item.as_str())
            .ok_or_else(|| general(AuditReason::MissingField))?;
        ensure(header_kid != jwk_kid, AuditReason::HeaderMismatch)
    } else {
        Ok(())
    }
}

fn has_duplicate_json_member(protected_segment: &str) -> AuditResult<bool> {
    use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};

    struct DuplicateState {
        found: bool,
    }
    struct DuplicateSeed<'a>(&'a mut DuplicateState);
    impl<'de> DeserializeSeed<'de> for DuplicateSeed<'_> {
        type Value = ();
        fn deserialize<D: serde::Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            deserializer.deserialize_any(DuplicateVisitor(self.0))
        }
    }
    struct DuplicateVisitor<'a>(&'a mut DuplicateState);
    impl<'de> Visitor<'de> for DuplicateVisitor<'_> {
        type Value = ();
        fn expecting(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("any JSON value")
        }
        fn visit_bool<E>(self, _: bool) -> Result<(), E> {
            Ok(())
        }
        fn visit_i64<E>(self, _: i64) -> Result<(), E> {
            Ok(())
        }
        fn visit_u64<E>(self, _: u64) -> Result<(), E> {
            Ok(())
        }
        fn visit_f64<E>(self, _: f64) -> Result<(), E> {
            Ok(())
        }
        fn visit_str<E>(self, _: &str) -> Result<(), E> {
            Ok(())
        }
        fn visit_unit<E>(self) -> Result<(), E> {
            Ok(())
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
            while seq.next_element_seed(DuplicateSeed(self.0))?.is_some() {}
            Ok(())
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            let mut seen = HashSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if !seen.insert(key) {
                    self.0.found = true;
                }
                map.next_value_seed(DuplicateSeed(self.0))?;
            }
            Ok(())
        }
    }

    let bytes = decode_base64url(protected_segment)?;
    let mut state = DuplicateState { found: false };
    let mut deserializer = serde_json::Deserializer::from_slice(&bytes);
    DuplicateSeed(&mut state)
        .deserialize(&mut deserializer)
        .map_err(|_| general(AuditReason::HeaderJson))?;
    Ok(state.found)
}

fn is_valid_p256_epk(protected: &EmbeddedDocument) -> AuditResult<bool> {
    let epk = protected
        .value
        .get("epk")
        .and_then(|item| item.as_object())
        .ok_or_else(|| general(AuditReason::NegativeHeaderShape))?;
    Ok(epk.get("kty").and_then(|item| item.as_str()) == Some("EC")
        && epk.get("crv").and_then(|item| item.as_str()) == Some("P-256")
        && epk.get("d").is_none()
        && epk
            .get("x")
            .and_then(|item| item.as_str())
            .and_then(|value| decode_base64url(value).ok())
            .zip(
                epk.get("y")
                    .and_then(|item| item.as_str())
                    .and_then(|value| decode_base64url(value).ok()),
            )
            .is_some_and(|(x, y)| {
                if x.len() != 32 || y.len() != 32 {
                    return false;
                }
                let mut sec1 = [0_u8; 65];
                sec1[0] = 0x04;
                sec1[1..33].copy_from_slice(&x);
                sec1[33..65].copy_from_slice(&y);
                P256VerifyingKey::from_sec1_bytes(&sec1).is_ok()
            }))
}

fn audit_rfc9964_vectors(repo_root: &Path) -> AuditResult<()> {
    for (file, expected_alg, expected_sig_len) in [
        ("vectors/rfc9964-44.jws", "ML-DSA-44", 2420_usize),
        ("vectors/rfc9964-65.jws", "ML-DSA-65", 3309_usize),
        ("vectors/rfc9964-87.jws", "ML-DSA-87", 4627_usize),
    ] {
        let content = std::fs::read_to_string(repo_root.join(file))
            .map_err(|_| general(AuditReason::ReadFile))?;
        let compact = parse_jws(content.trim())?;
        let protected = decode_json_segment(&compact.protected)?;
        ensure(
            !has_duplicate_json_member(&compact.protected)?,
            AuditReason::NegativeHeaderShape,
        )?;
        audit_alg_header(&protected, expected_alg)?;
        let signature = decode_base64url(&compact.signature)?;
        ensure(
            signature.len() == expected_sig_len,
            AuditReason::SignatureLength,
        )?;
    }
    Ok(())
}
