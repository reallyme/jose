// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

fn repo_root() -> AuditResult<PathBuf> {
    if let Some(path) = std::env::args_os().nth(1) {
        Ok(PathBuf::from(path))
    } else {
        std::env::current_dir().map_err(|_| general(AuditReason::CurrentDirectory))
    }
}
fn read_json<T: VectorFile>(repo_root: &Path, path: &str, context: AuditContext) -> AuditResult<T> {
    let bytes = std::fs::read(repo_root.join(path)).map_err(|_| AuditError {
        context,
        reason: AuditReason::ReadFile,
    })?;
    T::decode(&bytes).map_err(|_| AuditError {
        context,
        reason: AuditReason::Json,
    })
}

fn audit_suite_header(schema: &str, suite: &str, expected_suite: &str) -> AuditResult<()> {
    ensure(
        schema == "reallyme.identity.conformance.vectors.v1",
        AuditReason::SuiteName,
    )?;
    ensure(suite == expected_suite, AuditReason::SuiteName)
}

fn audit_manifest(
    manifest: &Manifest,
    jws: &JwsSuite,
    signed_jwt: &SignedJwtSuite,
    unsigned_jwt: &UnsignedJwtSuite,
    jwe: &JweSuite,
    panva: &PanvaSuite,
) -> AuditResult<()> {
    ensure(
        manifest.schema == "reallyme.jose.conformance.vector_manifest.v1",
        AuditReason::SuiteName,
    )
    .map_err(|error| AuditError {
        context: AuditContext::Manifest,
        reason: error.reason,
    })?;

    // The manifest is an inventory, not merely a list of optional checks.
    // Requiring every suite and its previous minimum count prevents an empty
    // manifest from certifying a repository with missing vectors.
    ensure(
        !panva.source.is_empty()
            && !panva.note.is_empty()
            && panva.cases.iter().all(|case| case.source == panva.source),
        AuditReason::MissingField,
    )?;
    let expected = [
        ("jws-compact", "jws-compact.json", 26_usize, jws.cases.len()),
        ("signed-jwt", "signed-jwt.json", 32, signed_jwt.cases.len()),
        (
            "unsigned-jwt",
            "unsigned-jwt.json",
            6,
            unsigned_jwt.cases.len(),
        ),
        ("jwe-compact", "jwe-compact.json", 36, jwe.cases.len()),
        ("panva-jose", "panva-jose.json", 4, panva.cases.len()),
    ];
    ensure(
        manifest.suites.len() == expected.len(),
        AuditReason::ManifestCaseCount,
    )
    .map_err(|error| manifest_error(error.reason))?;

    for ((id, path, minimum_count, actual_count), suite) in expected.iter().zip(&manifest.suites) {
        ensure(suite.id == *id, AuditReason::UnknownManifestSuite)
            .map_err(|error| manifest_error(error.reason))?;
        ensure(suite.path == *path, AuditReason::ManifestPath).map_err(|error| AuditError {
            context: AuditContext::Manifest,
            reason: error.reason,
        })?;
        ensure(
            usize::try_from(suite.case_count) == Ok(*actual_count) && actual_count >= minimum_count,
            AuditReason::ManifestCaseCount,
        )
        .map_err(|error| AuditError {
            context: AuditContext::Manifest,
            reason: error.reason,
        })?;
        ensure(!suite.source.is_empty(), AuditReason::MissingField)
            .map_err(|error| manifest_error(error.reason))?;
    }
    Ok(())
}

fn audit_panva_case(case: &PanvaCase) -> AuditResult<()> {
    // These are positive fixtures. An explicit failure expectation cannot
    // silently turn into a successful verification during projection.
    let expected = (case.format == "jws-compact").then_some(true);
    ensure(case.expected_valid == expected, AuditReason::MissingField)?;
    if case.format == "jwe-compact" {
        let text = case
            .plaintext_json_utf8
            .as_deref()
            .ok_or_else(|| general(AuditReason::MissingField))?;
        let document = EmbeddedDocument::decode(text.as_bytes())
            .map_err(|_| general(AuditReason::PayloadJson))?;
        ensure(
            Some(&document) == case.expected_plaintext_json.as_ref(),
            AuditReason::JwePlaintextMismatch,
        )?;
        // The independent auditor uses the published CEK. Recipient metadata
        // must still be present and well-formed in the public P-256 fixture.
        for (value, bytes) in [
            (case.recipient_private_key_hex.as_deref(), 32_usize),
            (case.recipient_public_key_sec1_hex.as_deref(), 33_usize),
        ] {
            ensure(
                value.is_some_and(|hex| {
                    bytes.checked_mul(2) == Some(hex.len())
                        && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
                }),
                AuditReason::Hex,
            )?;
        }
    } else {
        ensure(
            case.recipient_private_key_hex.is_none()
                && case.recipient_public_key_sec1_hex.is_none()
                && case.plaintext_json_utf8.is_none(),
            AuditReason::MissingField,
        )?;
    }
    match case.format.as_str() {
        "jws-compact" => audit_jws_case(&JwsCase {
            id: case.id.clone(),
            alg: case.alg.clone(),
            compact: case.compact.clone(),
            public_key_hex: case
                .public_key_hex
                .clone()
                .ok_or_else(|| general(AuditReason::MissingField))?,
            payload_utf8: case.payload_utf8.clone(),
            expected_valid: case.expected_valid,
            expected_error: None,
        }),
        "jwt-compact" => audit_signed_jwt_case(&SignedJwtCase {
            id: case.id.clone(),
            alg: case.alg.clone(),
            compact: case.compact.clone(),
            public_key_hex: case
                .public_key_hex
                .clone()
                .ok_or_else(|| general(AuditReason::MissingField))?,
            verification_jwk: case
                .verification_jwk
                .clone()
                .ok_or_else(|| general(AuditReason::MissingField))?,
            now_unix: None,
            expected_claims_json: case.expected_claims_json.clone(),
            expected_error: None,
        }),
        "jwe-compact" => audit_jwe_case(&JweCase {
            id: case.id.clone(),
            alg: case.alg.clone(),
            enc: case
                .enc
                .clone()
                .ok_or_else(|| general(AuditReason::MissingField))?,
            zip: None,
            cek_hex: None,
            protected_header: case
                .protected_header
                .clone()
                .ok_or_else(|| general(AuditReason::MissingField))?,
            compact: case.compact.clone(),
            expected_plaintext_json: case.expected_plaintext_json.clone(),
            expected_error: None,
            derived_cek_hex: case.derived_cek_hex.clone(),
        }),
        _ => Err(general(AuditReason::UnsupportedAlgorithm)),
    }
}

fn audit_unique_id(ids: &mut HashSet<String>, id: &str) -> AuditResult<()> {
    if ids.insert(id.to_owned()) {
        Ok(())
    } else {
        Err(AuditError {
            context: AuditContext::Case(CaseId::from_str(id)),
            reason: AuditReason::DuplicateCaseId,
        })
    }
}
