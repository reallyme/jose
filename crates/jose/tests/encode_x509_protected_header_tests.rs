// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact X.509 protected-header encoding, admission limits, and provider signing.

use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_jose::api::contract::{
    jose_jws_encode_x509protected_header_response::Outcome, jose_operation_request::Operation,
    jose_operation_response::Response, JoseErrorReason, JoseExternalJwsAlgorithm,
    JoseJwsEncodeX509ProtectedHeaderRequest, JoseJwsEncodeX509ProtectedHeaderResponse,
    JoseJwsSignWithProviderRequest, JoseOperationRequest,
};
use reallyme_jose::jws::{
    encode_x509_protected_header, sign_compact_jws_with_provider,
    suites::es256::{sign_p256_jose_prehash, verify_es256_jws_and_decode_authenticated_parts},
};
use reallyme_jose::wire::{
    decode_operation_response_v1, encode_protobuf, JoseOperationKind, JoseWireError,
    JoseWireErrorBranch,
};
use reallyme_jose_proto::generated::contract_values::{
    X509_HEADER_CERTIFICATES, X509_HEADER_CERTIFICATE_BYTES, X509_HEADER_CHAIN_BYTES,
    X509_HEADER_TEXT_BYTES,
};
use zeroize::Zeroizing;

const REQUEST_OBJECT_TYPE: &str = "oauth-authz-req+jwt";
// Opaque encoder fixtures exercise both standard Base64 punctuation characters
// and padding. Certificate parsing is covered by callers' trust policy tests.
const LEAF: &[u8] = &[0xfb];
const INTERMEDIATE: &[u8] = &[0xff, 0xff];
const EXPECTED: &[u8] = br#"{"alg":"ES256","typ":"oauth-authz-req+jwt","x5c":["+w==","//8="]}"#;

fn request() -> JoseJwsEncodeX509ProtectedHeaderRequest {
    JoseJwsEncodeX509ProtectedHeaderRequest::default()
        .with_algorithm(JoseExternalJwsAlgorithm::Es256)
        .with_typ(REQUEST_OBJECT_TYPE)
        .with_certificate_chain_der(vec![LEAF.into(), INTERMEDIATE.into()])
}

#[test]
fn keeps_leaf_first_order_and_literal_utf8_json() -> Result<(), JoseWireError> {
    let without_kid = encode_x509_protected_header(&request())?;
    assert_eq!(without_kid.protected_header_json.as_slice(), EXPECTED);

    let with_kid = encode_x509_protected_header(&request().with_kid("a\"\\\nb☃"))?;
    let expected =
        r#"{"alg":"ES256","typ":"oauth-authz-req+jwt","kid":"a\"\\\nb☃","x5c":["+w==","//8="]}"#;
    assert_eq!(
        with_kid.protected_header_json.as_slice(),
        expected.as_bytes()
    );

    let empty_kid = encode_x509_protected_header(&request().with_kid(""))?;
    assert_eq!(
        empty_kid.protected_header_json.as_slice(),
        br#"{"alg":"ES256","typ":"oauth-authz-req+jwt","kid":"","x5c":["+w==","//8="]}"#
    );
    Ok(())
}

#[test]
fn executable_contract_validates_operation_and_requires_result_bytes() -> Result<(), JoseWireError>
{
    let mut response = reallyme_jose::api::execute(
        JoseOperationRequest::default()
            .with_operation(Operation::JwsEncodeX509ProtectedHeader(Box::new(request()))),
    );
    let bytes = encode_protobuf(&response);
    let kind = JoseOperationKind::JwsEncodeX509ProtectedHeader;
    let decoded = decode_operation_response_v1(&bytes, kind)?;
    assert_eq!(decoded, response);
    assert!(decode_operation_response_v1(&bytes, JoseOperationKind::JwsInspect).is_err());

    response.response = Some(Response::JwsEncodeX509ProtectedHeader(Box::new(
        JoseJwsEncodeX509ProtectedHeaderResponse::default()
            .with_outcome(Outcome::Result(Box::default())),
    )));
    assert_eq!(
        decode_operation_response_v1(&encode_protobuf(&response), kind)
            .err()
            .map(JoseWireError::reason),
        Some(JoseErrorReason::BackendInternal)
    );
    Ok(())
}

#[test]
fn provider_signs_exact_generated_header() -> Result<(), Box<dyn std::error::Error>> {
    let (public_key, private_key) =
        reallyme_crypto::dispatch::generate_keypair(reallyme_crypto::core::Algorithm::P256)?;
    let header = encode_x509_protected_header(&request())?;
    let payload = br#"{"response_type":"vp_token"}"#;
    let expected_input = format!(
        "{}.{}",
        bytes_to_base64url(EXPECTED),
        bytes_to_base64url(payload)
    );
    let signing_request = JoseJwsSignWithProviderRequest::default()
        .with_algorithm(JoseExternalJwsAlgorithm::Es256)
        .with_protected_header_json(header.protected_header_json.as_slice())
        .with_payload(payload.as_slice());
    let signed = sign_compact_jws_with_provider(
        &signing_request,
        |algorithm, signing_input| -> Result<_, Box<dyn std::error::Error>> {
            assert_eq!(algorithm, JoseExternalJwsAlgorithm::Es256);
            assert_eq!(signing_input, expected_input.as_bytes());
            let signature = sign_p256_jose_prehash(&private_key, signing_input)?;
            Ok(Zeroizing::new(signature.as_slice().to_vec()))
        },
    )?;
    let authenticated =
        verify_es256_jws_and_decode_authenticated_parts(signed.compact.as_str(), &public_key)?;
    assert_eq!(authenticated.protected_header(), EXPECTED);
    assert_eq!(authenticated.payload(), payload);
    Ok(())
}

fn assert_rejected(request: &JoseJwsEncodeX509ProtectedHeaderRequest, reason: JoseErrorReason) {
    assert_eq!(
        encode_x509_protected_header(request)
            .err()
            .map(|error| (error.branch(), error.reason())),
        Some((JoseWireErrorBranch::Primitive, reason))
    );
}

#[test]
fn rejects_missing_input_and_incompatible_algorithms() {
    for invalid in [
        request().with_algorithm(JoseExternalJwsAlgorithm::Unspecified),
        request().with_algorithm(buffa::EnumValue::<JoseExternalJwsAlgorithm>::from(999)),
        request().with_algorithm(JoseExternalJwsAlgorithm::Hs256),
        request().with_typ(""),
        request().with_certificate_chain_der(Vec::new()),
        request().with_certificate_chain_der(vec![LEAF.into(), b"".as_slice().into()]),
    ] {
        assert_rejected(&invalid, JoseErrorReason::JwsHeaderMismatch);
    }
}

#[test]
fn admits_exact_limits_and_rejects_each_excess() {
    let certificate = vec![0; X509_HEADER_CERTIFICATE_BYTES];
    let aggregate_count = X509_HEADER_CHAIN_BYTES / X509_HEADER_CERTIFICATE_BYTES;
    assert!(encode_x509_protected_header(
        &request()
            .with_typ("\0".repeat(X509_HEADER_TEXT_BYTES))
            .with_kid("k".repeat(X509_HEADER_TEXT_BYTES))
            .with_certificate_chain_der(vec![certificate.as_slice().into(); aggregate_count])
    )
    .is_ok());
    assert!(encode_x509_protected_header(
        &request().with_certificate_chain_der(vec![LEAF.into(); X509_HEADER_CERTIFICATES])
    )
    .is_ok());

    let mut excessive_chain = vec![certificate.as_slice().into(); aggregate_count];
    excessive_chain.push(LEAF.into());
    for invalid in [
        request().with_certificate_chain_der(vec![LEAF.into(); X509_HEADER_CERTIFICATES + 1]),
        request()
            .with_certificate_chain_der(vec![vec![0; X509_HEADER_CERTIFICATE_BYTES + 1].into()]),
        request().with_certificate_chain_der(excessive_chain),
        request().with_typ("é".repeat(X509_HEADER_TEXT_BYTES)),
        request().with_kid("k".repeat(X509_HEADER_TEXT_BYTES + 1)),
    ] {
        assert_rejected(&invalid, JoseErrorReason::CommonResourceLimitExceeded);
    }
}
