// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

fn audit_jws_case(case: &JwsCase) -> AuditResult<()> {
    let compact = match parse_jws(&case.compact) {
        Ok(compact) => compact,
        Err(error) => {
            if case.expected_error.as_deref() == Some("InvalidCompactEncoding") {
                return Ok(());
            }
            return Err(error);
        }
    };
    ensure(
        case.expected_error.as_deref() != Some("InvalidCompactEncoding"),
        AuditReason::NegativeCompactShape,
    )?;
    let public_key = decode_hex(&case.public_key_hex)?;
    let protected = decode_json_segment(&compact.protected)?;
    let signing_input = jws_signing_input(&compact.protected, &compact.payload);
    let signature = match decode_base64url(&compact.signature) {
        Ok(signature) => signature,
        Err(error) => {
            if case.expected_error.as_deref() == Some("BadSignatureBase64") {
                return Ok(());
            }
            return Err(error);
        }
    };
    ensure(
        case.expected_error.as_deref() != Some("BadSignatureBase64"),
        AuditReason::NegativeCompactShape,
    )?;
    let payload = decode_base64url(&compact.payload)?;
    let signature_ok = verify_signature(
        SignatureAlgorithm::parse(&case.alg)?,
        &public_key,
        signing_input.as_bytes(),
        &signature,
    )?;

    match (case.expected_valid, case.expected_error.as_deref()) {
        (Some(true), None) => {
            audit_alg_header(&protected, &case.alg)?;
            ensure(signature_ok, AuditReason::SignatureDidNotVerify)?;
            if let Some(expected_payload) = &case.payload_utf8 {
                ensure(
                    payload == expected_payload.as_bytes(),
                    AuditReason::ClaimsMismatch,
                )?;
            }
            ensure(
                signature.len() == SignatureAlgorithm::parse(&case.alg)?.signature_len(),
                AuditReason::SignatureLength,
            )
        }
        (_, Some(expected_error)) => {
            if expected_error != "HeaderMismatch" {
                audit_alg_header(&protected, &case.alg)?;
            }
            audit_jws_negative(
                expected_error,
                &protected,
                has_duplicate_json_member(&compact.protected)?,
                Some(case.alg.as_str()),
                signature_ok,
            )
        }
        _ => Err(general(AuditReason::MissingField)),
    }
}
fn audit_signed_jwt_case(case: &SignedJwtCase) -> AuditResult<()> {
    let compact = match parse_jws(&case.compact) {
        Ok(compact) => compact,
        Err(error) => {
            if case.expected_error.as_deref() == Some("InvalidJwtFormat") {
                return Ok(());
            }
            return Err(error);
        }
    };
    ensure(
        case.expected_error.as_deref() != Some("InvalidJwtFormat"),
        AuditReason::NegativeCompactShape,
    )?;
    let protected = decode_json_segment(&compact.protected)?;
    audit_jwk_binding(case, &protected)?;
    if case.expected_error.as_deref() == Some("AlgorithmMismatch") {
        return Ok(());
    }

    let signature = decode_base64url(&compact.signature)?;
    let public_key = decode_hex(&case.public_key_hex)?;
    let signing_input = jws_signing_input(&compact.protected, &compact.payload);
    let signature_ok = verify_signature(
        SignatureAlgorithm::parse(&case.alg)?,
        &public_key,
        signing_input.as_bytes(),
        &signature,
    )?;

    match (
        case.expected_claims_json.as_ref(),
        case.expected_error.as_deref(),
    ) {
        (Some(expected_claims), None) => {
            let payload = decode_json_segment(&compact.payload)?;
            ensure(signature_ok, AuditReason::SignatureDidNotVerify)?;
            ensure(&payload == expected_claims, AuditReason::ClaimsMismatch)
        }
        (None, Some(expected_error)) => {
            let payload = decode_json_segment(&compact.payload).ok();
            audit_signed_jwt_negative(
                expected_error,
                &protected,
                payload.as_ref(),
                case.now_unix,
                has_duplicate_json_member(&compact.protected)?,
                Some(case.alg.as_str()),
                signature_ok,
            )
        }
        _ => Err(general(AuditReason::MissingField)),
    }
}

fn audit_unsigned_jwt_case(case: &UnsignedJwtCase) -> AuditResult<()> {
    let compact = match parse_jws(&case.compact) {
        Ok(compact) => compact,
        Err(error) => {
            if case.expected_error.as_deref() == Some("InvalidJwtFormat") {
                return Ok(());
            }
            return Err(error);
        }
    };
    let protected = decode_json_segment(&compact.protected)?;
    let payload = decode_json_segment(&compact.payload)?;

    match (
        case.expected_claims_json.as_ref(),
        case.expected_error.as_deref(),
    ) {
        (Some(expected_claims), None) => {
            ensure(
                protected.value.get("alg").and_then(|item| item.as_str()) == Some("none"),
                AuditReason::HeaderMismatch,
            )?;
            ensure(
                compact.signature.is_empty(),
                AuditReason::NegativeCompactShape,
            )?;
            ensure(&payload == expected_claims, AuditReason::ClaimsMismatch)
        }
        (None, Some("InvalidJwtFormat")) => {
            let invalid_alg =
                protected.value.get("alg").and_then(|item| item.as_str()) != Some("none");
            let invalid_typ = protected
                .value
                .get("typ")
                .and_then(|item| item.as_str())
                .is_some_and(|typ| typ != "JWT");
            let non_empty_signature = !compact.signature.is_empty();
            ensure(
                invalid_alg || invalid_typ || non_empty_signature,
                AuditReason::NegativeCompactShape,
            )
        }
        (None, Some(_)) => Err(general(AuditReason::UnsupportedExpectedError)),
        _ => Err(general(AuditReason::MissingField)),
    }
}

fn audit_jwe_case(case: &JweCase) -> AuditResult<()> {
    let compact = match parse_jwe(&case.compact) {
        Ok(compact) => compact,
        Err(error) => {
            if case.expected_error.as_deref() == Some("InvalidCompact") {
                return Ok(());
            }
            return Err(error);
        }
    };
    let protected = decode_json_segment(&compact.protected)?;
    ensure(
        protected == case.protected_header,
        AuditReason::HeaderMismatch,
    )?;

    match (
        case.expected_plaintext_json.as_ref(),
        case.expected_error.as_deref(),
    ) {
        (Some(_), None) => {
            if case.alg == "dir" {
                let plaintext = decrypt_direct_jwe(case, &compact)?;
                assert_expected_plaintext(case, &plaintext)
            } else if case.alg == "ECDH-ES" {
                audit_ecdh_es_positive(case, &compact, &protected)
            } else {
                Err(general(AuditReason::UnsupportedAlgorithm))
            }
        }
        (None, Some(expected_error)) => {
            audit_jwe_negative(case, &compact, &protected, expected_error)
        }
        _ => Err(general(AuditReason::MissingField)),
    }
}

fn audit_ecdh_es_positive(
    case: &JweCase,
    compact: &CompactJwe,
    protected: &EmbeddedDocument,
) -> AuditResult<()> {
    ensure(
        compact.encrypted_key.is_empty(),
        AuditReason::DirectEncryptedKey,
    )?;
    ensure(
        protected.value.get("epk").is_some(),
        AuditReason::NegativeHeaderShape,
    )?;
    let iv = decode_base64url(&compact.iv)?;
    let tag = decode_base64url(&compact.tag)?;
    ensure(iv.len() == 12, AuditReason::InvalidIvLength)?;
    ensure(tag.len() == 16, AuditReason::InvalidTagLength)?;
    let derived_cek_hex = case
        .derived_cek_hex
        .as_deref()
        .ok_or_else(|| general(AuditReason::MissingField))?;
    let derived_cek = decode_hex(derived_cek_hex)?;
    ensure(
        valid_cek_len(&case.enc, derived_cek.len()),
        AuditReason::InvalidCekLength,
    )?;
    let plaintext = decrypt_jwe_with_cek(case, compact, &derived_cek)?;
    assert_expected_plaintext(case, &plaintext)
}

fn assert_expected_plaintext(case: &JweCase, plaintext: &[u8]) -> AuditResult<()> {
    let expected_plaintext = case
        .expected_plaintext_json
        .as_ref()
        .ok_or_else(|| general(AuditReason::MissingField))?;
    let decoded =
        EmbeddedDocument::decode(plaintext).map_err(|_| general(AuditReason::PayloadJson))?;
    ensure(
        &decoded == expected_plaintext,
        AuditReason::JwePlaintextMismatch,
    )
}

fn audit_jws_negative(
    expected_error: &str,
    protected: &EmbeddedDocument,
    has_duplicate_header: bool,
    expected_alg: Option<&str>,
    signature_ok: bool,
) -> AuditResult<()> {
    match expected_error {
        "InvalidSignature" => ensure(!signature_ok, AuditReason::InvalidSignatureVerified),
        "HeaderMismatch" => {
            audit_unsafe_or_mismatched_header(protected, has_duplicate_header, expected_alg)
        }
        "BadSignatureBase64" | "InvalidCompactEncoding" => {
            Err(general(AuditReason::NegativeCompactShape))
        }
        _ => Err(general(AuditReason::UnsupportedExpectedError)),
    }
}

fn audit_signed_jwt_negative(
    expected_error: &str,
    protected: &EmbeddedDocument,
    payload: Option<&EmbeddedDocument>,
    now_unix: Option<i64>,
    has_duplicate_header: bool,
    expected_alg: Option<&str>,
    signature_ok: bool,
) -> AuditResult<()> {
    match expected_error {
        "InvalidSignature" => ensure(!signature_ok, AuditReason::InvalidSignatureVerified),
        "InvalidHeader" => {
            audit_unsafe_or_mismatched_header(protected, has_duplicate_header, expected_alg)
        }
        "UnsupportedAlgorithm" => audit_unsupported_algorithm_header(protected),
        "AlgorithmMismatch" => Ok(()),
        "KeyIdMismatch" => Ok(()),
        // These reasons need an independent JWK/point parser before they can
        // be certified here. Failing closed prevents a relabeled valid token
        // from being counted as a negative vector.
        "PublicKeyMismatch" | "InvalidPublicKey" => {
            Err(general(AuditReason::UnsupportedExpectedError))
        }
        "Expired" => {
            ensure(signature_ok, AuditReason::SignatureDidNotVerify)?;
            let now = now_unix.ok_or_else(|| general(AuditReason::MissingField))?;
            let exp = payload
                .and_then(|claims| claims.value.get("exp"))
                .and_then(|item| item.as_i64())
                .ok_or_else(|| general(AuditReason::PayloadJson))?;
            ensure(exp < now, AuditReason::ClaimsMismatch)
        }
        "NotYetValid" => {
            ensure(signature_ok, AuditReason::SignatureDidNotVerify)?;
            let now = now_unix.ok_or_else(|| general(AuditReason::MissingField))?;
            let nbf = payload
                .and_then(|claims| claims.value.get("nbf"))
                .and_then(|item| item.as_i64())
                .ok_or_else(|| general(AuditReason::PayloadJson))?;
            ensure(nbf > now, AuditReason::ClaimsMismatch)
        }
        "IssuedAtInFuture" => {
            ensure(signature_ok, AuditReason::SignatureDidNotVerify)?;
            let now = now_unix.ok_or_else(|| general(AuditReason::MissingField))?;
            let iat = payload
                .and_then(|claims| claims.value.get("iat"))
                .and_then(|item| item.as_i64())
                .ok_or_else(|| general(AuditReason::PayloadJson))?;
            ensure(iat > now, AuditReason::ClaimsMismatch)
        }
        "MissingRequiredTemporalClaim:Exp" => {
            ensure(signature_ok, AuditReason::SignatureDidNotVerify)?;
            let claims = payload.ok_or_else(|| general(AuditReason::PayloadJson))?;
            ensure(
                claims.value.get("exp").is_none(),
                AuditReason::ClaimsMismatch,
            )
        }
        "InvalidTemporalClaimValue:Exp" => {
            ensure(signature_ok, AuditReason::SignatureDidNotVerify)?;
            let claims = payload.ok_or_else(|| general(AuditReason::PayloadJson))?;
            let exp = claims
                .value
                .get("exp")
                .ok_or_else(|| general(AuditReason::PayloadJson))?;
            ensure(
                exp.as_i64().is_none_or(|timestamp| timestamp <= 0),
                AuditReason::ClaimsMismatch,
            )
        }
        "InvalidJwtFormat" => Err(general(AuditReason::NegativeCompactShape)),
        _ => Err(general(AuditReason::UnsupportedExpectedError)),
    }
}

fn audit_unsafe_or_mismatched_header(
    protected: &EmbeddedDocument,
    has_duplicate_header: bool,
    expected_alg: Option<&str>,
) -> AuditResult<()> {
    let alg = protected.value.get("alg").and_then(|item| item.as_str());
    let typ = protected.value.get("typ").and_then(|item| item.as_str());
    let alg_mismatch = expected_alg.is_some_and(|expected| alg != Some(expected));
    let has_unsafe = ["crit", "b64", "jku", "jwk", "x5u", "x5c", "zip"]
        .iter()
        .any(|name| protected.value.get(*name).is_some());
    ensure(
        has_unsafe
            || has_duplicate_header
            || alg_mismatch
            || alg.is_none()
            || alg == Some("none")
            || typ.is_some_and(|value| value != "JWT"),
        AuditReason::NegativeHeaderShape,
    )
}

fn audit_unsupported_algorithm_header(protected: &EmbeddedDocument) -> AuditResult<()> {
    let alg = protected
        .value
        .get("alg")
        .and_then(|item| item.as_str())
        .ok_or_else(|| general(AuditReason::HeaderMismatch))?;
    ensure(
        !matches!(alg, "ES256" | "ES256K" | "EdDSA" | "none"),
        AuditReason::UnsupportedAlgorithmVectorInvalid,
    )
}

fn audit_jwe_negative(
    case: &JweCase,
    compact: &CompactJwe,
    protected: &EmbeddedDocument,
    expected_error: &str,
) -> AuditResult<()> {
    match expected_error {
        "Decrypt" => {
            let plaintext = if case.alg == "ECDH-ES" {
                let cek_hex = case
                    .derived_cek_hex
                    .as_deref()
                    .ok_or_else(|| general(AuditReason::MissingField))?;
                let cek = decode_hex(cek_hex)?;
                decrypt_jwe_with_cek(case, compact, &cek)
            } else {
                decrypt_direct_jwe(case, compact)
            };
            ensure(plaintext.is_err(), AuditReason::JweDecrypt)
        }
        "UnsupportedKeyManagementAlgorithm" => ensure(
            !matches!(case.alg.as_str(), "dir" | "ECDH-ES"),
            AuditReason::UnsupportedAlgorithmVectorInvalid,
        ),
        "UnsupportedContentEncryptionAlgorithm" => ensure(
            !matches!(case.enc.as_str(), "A128GCM" | "A192GCM" | "A256GCM"),
            AuditReason::UnsupportedContentEncryptionAlgorithm,
        ),
        "UnsupportedCompressionAlgorithm" => ensure(
            !matches!(case.zip.as_deref(), None | Some("DEF")),
            AuditReason::UnsupportedAlgorithmVectorInvalid,
        ),
        "DecompressedPlaintextTooLarge" => {
            let derived_cek_hex = case
                .derived_cek_hex
                .as_deref()
                .ok_or_else(|| general(AuditReason::MissingField))?;
            let cek = decode_hex(derived_cek_hex)?;
            let result = decrypt_jwe_with_cek(case, compact, &cek);
            ensure(
                matches!(
                    result,
                    Err(AuditError {
                        reason: AuditReason::JweDecompressedPlaintextTooLarge,
                        ..
                    })
                ),
                AuditReason::JweDecompressedPlaintextTooLarge,
            )
        }
        "MissingRequiredHeaderParameter" => ensure(
            case.alg == "ECDH-ES" && protected.value.get("epk").is_none(),
            AuditReason::NegativeHeaderShape,
        ),
        "InvalidKeyAgreementKey" => ensure(
            !is_valid_p256_epk(protected)?,
            AuditReason::NegativeHeaderShape,
        ),
        "InvalidContentCipherInput" => {
            let tag = decode_base64url(&compact.tag)?;
            let iv = decode_base64url(&compact.iv)?;
            ensure(
                tag.len() != 16 || iv.len() != 12,
                AuditReason::NegativeCompactShape,
            )
        }
        "InvalidContentEncryptionKey" => {
            let cek_hex = case
                .cek_hex
                .as_deref()
                .ok_or_else(|| general(AuditReason::MissingField))?;
            let cek = decode_hex(cek_hex)?;
            ensure(
                !valid_cek_len(&case.enc, cek.len()),
                AuditReason::InvalidCekLength,
            )
        }
        "InvalidHeader" => audit_unsafe_or_mismatched_header(
            protected,
            has_duplicate_json_member(&compact.protected)?,
            Some(case.alg.as_str()),
        ),
        "InvalidCompact" => Ok(()),
        _ => Err(general(AuditReason::UnsupportedExpectedError)),
    }
}
