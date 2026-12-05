// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used, clippy::panic)]

use super::{complete, prepare, Operation};
use crate::api::contract::{
    JoseErrorReason as Reason, JoseExternalJwsAlgorithm, JoseExternalSignatureCompleteRequest,
    JoseExternalSignatureInput, JoseExternalSignaturePrepareRequest, JoseJwsInspectRequest,
    JoseJwsSignWithProviderRequest, JoseJwtSignWithProviderRequest, JoseSignatureEncoding,
};
use crate::generated_contract::JwtAlgorithm;
use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_crypto::jwk::JwkOptions;
use zeroize::{Zeroize, Zeroizing};

const CLAIMS: &[u8] = br#"{ "sub":"synthetic", "aud":"test" }"#;
const SECRET: [u8; 32] = [23; 32];
const ML_DSA_SUITES: [JwtAlgorithm; 3] = [
    JwtAlgorithm::MlDsa44,
    JwtAlgorithm::MlDsa65,
    JwtAlgorithm::MlDsa87,
];

fn fixture(algorithm: JwtAlgorithm, jwt: bool) -> JoseExternalSignatureInput {
    let options = JwkOptions {
        alg: true,
        use_sig: true,
        use_enc: false,
        kid: None,
    };
    let (key, jwk) = match algorithm {
        JwtAlgorithm::Eddsa => {
            let (key, _secret) =
                reallyme_crypto::ed25519::generate_ed25519_keypair_from_seed(&SECRET)
                    .expect("fixture key");
            let jwk = reallyme_crypto::jwk::ed25519_public_key_to_jwk(&key, options)
                .expect("fixture JWK");
            (key, serde_json::to_vec(&jwk).expect("fixture JSON"))
        }
        JwtAlgorithm::Es256 => {
            let (key, _secret) =
                reallyme_crypto::p256::generate_p256_keypair_from_secret_key(&SECRET)
                    .expect("fixture key");
            let jwk =
                reallyme_crypto::jwk::p256_public_key_to_jwk(&key, options).expect("fixture JWK");
            (key, serde_json::to_vec(&jwk).expect("fixture JSON"))
        }
        JwtAlgorithm::Es256k => {
            let (key, _secret) =
                reallyme_crypto::secp256k1::generate_secp256k1_keypair_from_secret_key(&SECRET)
                    .expect("fixture key");
            let jwk = reallyme_crypto::jwk::secp256k1_public_key_to_jwk(&key, options)
                .expect("fixture JWK");
            (key, serde_json::to_vec(&jwk).expect("fixture JSON"))
        }
        _ => {
            let (key, _secret) =
                reallyme_crypto::dispatch::derive_keypair(algorithm.backend(), &SECRET)
                    .expect("fixture key");
            let jwk = serde_json::json!({"kty": "AKP", "alg": algorithm.as_str(), "pub": bytes_to_base64url(&key)});
            (key, serde_json::to_vec(&jwk).expect("fixture JSON"))
        }
    };
    let operation = if jwt {
        Operation::Jwt(Box::new(
            JoseJwtSignWithProviderRequest::default()
                .with_claims_json(CLAIMS)
                .with_jwk_json(jwk),
        ))
    } else {
        let header = format!(
            r#"{{ "typ":"custom+jwt", "alg":"{}" }}"#,
            algorithm.as_str()
        );
        let algorithm = match algorithm {
            JwtAlgorithm::Eddsa => JoseExternalJwsAlgorithm::Eddsa,
            JwtAlgorithm::Es256 => JoseExternalJwsAlgorithm::Es256,
            JwtAlgorithm::Es256k => JoseExternalJwsAlgorithm::Es256k,
            _ => {
                panic!("JWT fixture required for ML-DSA")
            }
        };
        Operation::Jws(Box::new(
            JoseJwsSignWithProviderRequest::default()
                .with_algorithm(algorithm)
                .with_protected_header_json(header.into_bytes())
                .with_payload(CLAIMS),
        ))
    };
    JoseExternalSignatureInput::default()
        .with_operation(operation)
        .with_public_key(key)
}

fn prepared(
    input: &JoseExternalSignatureInput,
) -> crate::api::contract::JoseExternalSignaturePrepareResult {
    prepare(&JoseExternalSignaturePrepareRequest::default().with_input(input.clone()))
        .expect("valid preparation")
}

fn signed(
    input: &JoseExternalSignatureInput,
    algorithm: JwtAlgorithm,
) -> JoseExternalSignatureCompleteRequest {
    let prepared = prepared(input);
    let signature = Zeroizing::new(
        reallyme_crypto::dispatch::sign(algorithm.backend(), &SECRET, &prepared.signing_input)
            .expect("fixture signature"),
    );
    JoseExternalSignatureCompleteRequest::default()
        .with_input(input.clone())
        .with_signature(signature.as_slice())
        .with_encoding(if algorithm == JwtAlgorithm::Es256 {
            JoseSignatureEncoding::Der
        } else {
            JoseSignatureEncoding::FixedWidth
        })
}

#[test]
fn all_algorithms_and_both_operations_preserve_exact_bytes_and_verify() {
    for algorithm in [
        JwtAlgorithm::Eddsa,
        JwtAlgorithm::Es256,
        JwtAlgorithm::Es256k,
    ] {
        for jwt in [false, true] {
            let input = fixture(algorithm, jwt);
            let preparation = prepared(&input);
            assert_eq!(
                preparation.algorithm,
                crate::api::contract::JoseSignatureAlgorithm::from(algorithm)
            );
            let completion = signed(&input, algorithm);
            let compact = complete(&completion).expect("valid completion");
            let inspected = crate::jws::inspect_compact_jws(
                &JoseJwsInspectRequest::default().with_compact(compact.compact.as_str()),
            )
            .expect("strict inspection");
            assert_eq!(inspected.payload.as_slice(), CLAIMS);
            if let Some(Operation::Jws(request)) = &input.operation {
                assert_eq!(
                    inspected.protected_header_json,
                    request.protected_header_json
                );
                let exact = format!(
                    "{}.{}",
                    bytes_to_base64url(&request.protected_header_json),
                    bytes_to_base64url(CLAIMS)
                );
                assert_eq!(preparation.signing_input.as_slice(), exact.as_bytes());
            }
            super::verify_signature(
                algorithm,
                &input.public_key,
                &preparation.signing_input,
                &inspected.signature,
            )
            .expect("strict signature");
            assert_eq!(inspected.signature.len(), algorithm.signature_len());
            if algorithm == JwtAlgorithm::Es256 {
                let fixed =
                    reallyme_crypto::p256::p256_ecdsa_der_to_jose_signature(&completion.signature)
                        .expect("DER fixture");
                let fixed = completion
                    .clone()
                    .with_signature(fixed.as_slice())
                    .with_encoding(JoseSignatureEncoding::FixedWidth);
                assert_eq!(complete(&fixed).expect("fixed completion"), compact);
            }
        }
    }
}

#[test]
fn external_ml_dsa_jwt_verifies_the_provider_signature() {
    for algorithm in ML_DSA_SUITES {
        let input = fixture(algorithm, true);
        let completion = signed(&input, algorithm);
        let compact = complete(&completion).expect("externally signed JWT");
        let inspected = crate::jws::inspect_compact_jws(
            &JoseJwsInspectRequest::default().with_compact(compact.compact.as_str()),
        )
        .expect("strict inspection");
        assert_eq!(inspected.payload.as_slice(), CLAIMS);
        assert_eq!(inspected.signature.len(), algorithm.signature_len());
        let mut signature = Zeroizing::new(completion.signature.to_vec());
        *signature.first_mut().expect("nonempty provider signature") ^= 1;
        let altered = completion.with_signature(signature.as_slice());
        assert_eq!(
            complete(&altered)
                .expect_err("wrong signature must fail")
                .reason(),
            Reason::JwtSigningKeyMismatch
        );
    }
}

#[test]
fn external_jwt_preparation_accounts_for_the_selected_signature_width() {
    // Leave about 1 KiB of compact capacity for the header and signature.
    const CLAIM_BYTES: usize = (crate::jwt::MAX_COMPACT_JWT_BYTES / 4 - 256) * 3;
    let claims = serde_json::to_vec(&serde_json::json!({"padding": "a".repeat(CLAIM_BYTES)}))
        .expect("fixture claims");
    for algorithm in ML_DSA_SUITES {
        let mut input = fixture(algorithm, true);
        let Some(Operation::Jwt(request)) = input.operation.as_mut() else {
            panic!("JWT fixture required");
        };
        request.claims_json = claims.clone().into();
        let result = prepare(&JoseExternalSignaturePrepareRequest::default().with_input(input));
        assert_eq!(
            result
                .expect_err("compact JWT would exceed the size limit")
                .reason(),
            Reason::CommonResourceLimitExceeded,
        );
    }
}

#[test]
fn completion_reconstructs_input_and_binds_signature_to_key() {
    for jwt in [false, true] {
        let input = fixture(JwtAlgorithm::Es256, jwt);
        let original = signed(&input, JwtAlgorithm::Es256);
        let mut signature = original.signature.to_vec();
        *signature.first_mut().expect("nonempty signature") ^= 1;
        let changed = original.clone().with_signature(signature);
        assert!(complete(&changed).is_err());
        let mut changed_input = input.clone();
        match changed_input.operation.as_mut().expect("operation") {
            Operation::Jws(request) => request.payload = br#"{"sub":"changed"}"#.to_vec().into(),
            Operation::Jwt(request) => {
                request.claims_json = br#"{"sub":"changed"}"#.to_vec().into()
            }
        }
        let changed = original.clone().with_input(changed_input);
        let expected = if jwt {
            Reason::JwtSigningKeyMismatch
        } else {
            Reason::JwsInvalidSignature
        };
        assert_eq!(
            complete(&changed).err().map(|error| error.reason()),
            Some(expected)
        );
        let (other_key, _secret) =
            reallyme_crypto::p256::generate_p256_keypair_from_secret_key(&[24; 32])
                .expect("other key");
        let changed = original
            .clone()
            .with_input(input.clone().with_public_key(other_key));
        assert_eq!(
            complete(&changed).err().map(|error| error.reason()),
            Some(expected)
        );
    }
}

#[test]
fn missing_selectors_handles_keys_and_private_jwks_are_rejected() {
    assert_eq!(
        prepare(&JoseExternalSignaturePrepareRequest::default())
            .err()
            .map(|error| error.reason()),
        Some(Reason::CommonMalformedProtobuf)
    );
    let empty = JoseExternalSignatureInput::default();
    assert_eq!(
        prepare(&JoseExternalSignaturePrepareRequest::default().with_input(empty))
            .err()
            .map(|error| error.reason()),
        Some(Reason::CommonMalformedProtobuf)
    );
    for jwt in [false, true] {
        for handle in [Some(0), Some(1)] {
            let mut input = fixture(JwtAlgorithm::Es256, jwt);
            match input.operation.as_mut().expect("operation") {
                Operation::Jws(request) => request.signer_handle = handle,
                Operation::Jwt(request) => request.signer_handle = handle,
            }
            assert_eq!(
                prepare(&JoseExternalSignaturePrepareRequest::default().with_input(input))
                    .err()
                    .map(|error| error.reason()),
                Some(Reason::CommonMalformedProtobuf)
            );
        }
        let input = fixture(JwtAlgorithm::Es256, jwt).with_public_key(Vec::new());
        assert!(
            prepare(&JoseExternalSignaturePrepareRequest::default().with_input(input)).is_err()
        );
    }
    let mut input = fixture(JwtAlgorithm::Es256, true);
    if let Some(Operation::Jwt(request)) = input.operation.as_mut() {
        request.jwk_json = br#"{"kty":"EC","crv":"P-256","x":"x","y":"y","d":"secret"}"#
            .to_vec()
            .into();
    }
    assert_eq!(
        prepare(&JoseExternalSignaturePrepareRequest::default().with_input(input))
            .err()
            .map(|error| error.reason()),
        Some(Reason::JwtInvalidJwk)
    );
}

#[test]
fn unsupported_algorithms_encodings_lengths_and_noncanonical_der_fail_closed() {
    let input = fixture(JwtAlgorithm::Es256, false);
    let completion = signed(&input, JwtAlgorithm::Es256);
    for encoding in [
        buffa::EnumValue::from(JoseSignatureEncoding::Unspecified),
        buffa::EnumValue::from(999),
    ] {
        assert_eq!(
            complete(&completion.clone().with_encoding(encoding))
                .err()
                .map(|error| error.reason()),
            Some(Reason::ProviderUnsupported)
        );
    }
    for len in [0, 63, 65] {
        assert_eq!(
            complete(
                &completion
                    .clone()
                    .with_signature(vec![0; len])
                    .with_encoding(JoseSignatureEncoding::FixedWidth)
            )
            .err()
            .map(|error| error.reason()),
            Some(Reason::JwsBadRawSignature)
        );
    }
    let mut der = completion.signature.to_vec();
    der.push(0);
    assert_eq!(
        complete(&completion.clone().with_signature(der))
            .err()
            .map(|error| error.reason()),
        Some(Reason::JwsBadDerSignature)
    );
    let input = fixture(JwtAlgorithm::Eddsa, false);
    assert_eq!(
        complete(&signed(&input, JwtAlgorithm::Eddsa).with_encoding(JoseSignatureEncoding::Der))
            .err()
            .map(|error| error.reason()),
        Some(Reason::ProviderUnsupported)
    );
    for algorithm in [
        buffa::EnumValue::from(JoseExternalJwsAlgorithm::Hs256),
        buffa::EnumValue::from(JoseExternalJwsAlgorithm::Es384),
        buffa::EnumValue::from(999),
    ] {
        let mut input = fixture(JwtAlgorithm::Es256, false);
        if let Some(Operation::Jws(request)) = input.operation.as_mut() {
            request.algorithm = algorithm;
        }
        assert_eq!(
            prepare(&JoseExternalSignaturePrepareRequest::default().with_input(input))
                .err()
                .map(|error| error.reason()),
            Some(if algorithm.as_known().is_some() {
                Reason::ProviderUnsupported
            } else {
                Reason::JwsHeaderMismatch
            })
        );
    }
}

#[test]
fn budgets_admit_exact_output_and_reject_before_provider_work() {
    let input = fixture(JwtAlgorithm::Es256, false);
    let completion = signed(&input, JwtAlgorithm::Es256);
    let len = complete(&completion).expect("compact").compact.len();
    for (limit, accepted) in [(len, true), (len - 1, false), (1, false)] {
        let mut bounded = input.clone();
        if let Some(Operation::Jws(request)) = bounded.operation.as_mut() {
            request.max_compact_bytes = Some(u32::try_from(limit).expect("small limit"));
        }
        assert_eq!(
            prepare(&JoseExternalSignaturePrepareRequest::default().with_input(bounded)).is_ok(),
            accepted
        );
    }
    let mut large = input;
    if let Some(Operation::Jws(request)) = large.operation.as_mut() {
        request.payload = vec![1; crate::wire::MAX_JOSE_PROTO_MESSAGE_BYTES].into();
    }
    assert_eq!(
        prepare(&JoseExternalSignaturePrepareRequest::default().with_input(large))
            .err()
            .map(|error| error.reason()),
        Some(Reason::CommonResourceLimitExceeded)
    );
}

#[test]
fn generated_owners_redact_and_clear_preparation_and_partial_completion() {
    fn requires_wiping_owner<T: zeroize::ZeroizeOnDrop>() {}
    requires_wiping_owner::<JoseExternalSignatureInput>();
    requires_wiping_owner::<JoseExternalSignaturePrepareRequest>();
    requires_wiping_owner::<crate::api::contract::JoseExternalSignaturePrepareResult>();
    requires_wiping_owner::<JoseExternalSignatureCompleteRequest>();
    let input = fixture(JwtAlgorithm::Es256, false);
    let mut preparation = prepared(&input);
    assert!(!format!("{preparation:?}").contains("synthetic"));
    preparation.zeroize();
    assert!(preparation.signing_input.iter().all(|byte| *byte == 0));
    let mut completion = signed(&input, JwtAlgorithm::Es256);
    completion.zeroize();
    assert!(completion.signature.iter().all(|byte| *byte == 0));
    assert!(completion.input.public_key.iter().all(|byte| *byte == 0));
}

#[test]
fn wire_responses_are_operation_bound_and_reject_invalid_preparation_shapes() {
    use crate::api::contract::{
        jose_external_signature_prepare_response::Outcome, jose_operation_response::Response,
        JoseExternalSignaturePrepareResponse, JoseExternalSignaturePrepareResult,
        JoseOperationContractVersion, JoseOperationResponse, JoseSignatureAlgorithm,
    };
    use crate::wire::{decode_operation_response_v1, encode_protobuf, JoseOperationKind};
    for result in [
        JoseExternalSignaturePrepareResult::default().with_signing_input(vec![1]),
        JoseExternalSignaturePrepareResult::default().with_algorithm(JoseSignatureAlgorithm::Es256),
        JoseExternalSignaturePrepareResult::default()
            .with_algorithm(buffa::EnumValue::from(999))
            .with_signing_input(vec![1]),
    ] {
        let response = JoseOperationResponse::default()
            .with_contract_version(JoseOperationContractVersion::V2)
            .with_response(Response::ExternalSignaturePrepare(Box::new(
                JoseExternalSignaturePrepareResponse::default()
                    .with_outcome(Outcome::Result(Box::new(result))),
            )));
        let bytes = encode_protobuf(&response);
        assert_eq!(
            decode_operation_response_v1(&bytes, JoseOperationKind::ExternalSignaturePrepare)
                .err()
                .map(|error| error.reason()),
            Some(Reason::BackendInternal)
        );
    }
    let request = crate::api::contract::JoseOperationRequest::default().with_operation(
        crate::api::contract::jose_operation_request::Operation::ExternalSignaturePrepare(
            Box::new(
                JoseExternalSignaturePrepareRequest::default()
                    .with_input(fixture(JwtAlgorithm::Es256, false)),
            ),
        ),
    );
    let response = crate::api::execute(request);
    let bytes = encode_protobuf(&response);
    assert!(
        decode_operation_response_v1(&bytes, JoseOperationKind::ExternalSignaturePrepare).is_ok()
    );
    assert_eq!(
        decode_operation_response_v1(&bytes, JoseOperationKind::ExternalSignatureComplete)
            .err()
            .map(|error| error.reason()),
        Some(Reason::BackendInternal)
    );
    assert_eq!(
        decode_operation_response_v1(&bytes, JoseOperationKind::JwsSign)
            .err()
            .map(|error| error.reason()),
        Some(Reason::BackendInternal)
    );
}

#[test]
fn provider_public_keys_require_canonical_curve_identities() {
    for algorithm in [JwtAlgorithm::Es256, JwtAlgorithm::Es256k] {
        let input = fixture(algorithm, false);
        for prefix in [0x00, 0x04, 0x05, 0x06, 0x07] {
            let mut key = input.public_key.to_vec();
            *key.first_mut().expect("fixture point") = prefix;
            let request = JoseExternalSignaturePrepareRequest::default()
                .with_input(input.clone().with_public_key(key));
            assert_eq!(
                prepare(&request).err().map(|error| error.reason()),
                Some(Reason::JwtInvalidJwk)
            );
        }
    }
    let input = fixture(JwtAlgorithm::Eddsa, false).with_public_key(vec![0; 32]);
    assert_eq!(
        prepare(&JoseExternalSignaturePrepareRequest::default().with_input(input))
            .err()
            .map(|error| error.reason()),
        Some(Reason::JwtInvalidJwk)
    );
}
