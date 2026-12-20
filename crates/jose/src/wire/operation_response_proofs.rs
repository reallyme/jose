// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Kani references the replacement functions through stub attributes.
#![allow(dead_code)]

#[path = "operation_response_proofs_stubs.rs"]
mod stubs;

use core::mem::ManuallyDrop;

use reallyme_crypto::core::{CryptoError, RngOutputKind};
use reallyme_jose_proto::generated::proto::reallyme::jose::v1::{
    JoseJweDecryptRequest, JoseJweEncryptRequest, JoseJwsSignRequest, JoseJwsVerifyRequest,
    JoseJwtDecodeUnsignedRequest, JoseJwtEncodeUnsignedRequest, JoseJwtSignRequest,
    JoseJwtVerifyRequest,
};

use crate::api::contract::{
    __buffa::oneof::{
        jose_external_signature_prepare_response::Outcome as ExternalSignaturePrepareOutcome,
        jose_jws_encode_x509protected_header_response::Outcome as JwsEncodeX509Outcome,
        jose_jws_inspect_response::Outcome as JwsInspectOutcome,
        jose_jws_transport_compose_response::Outcome as JwsComposeOutcome,
        jose_jws_transport_frame_response::Outcome as JwsFrameOutcome,
    },
    JoseContractInfoRequest, JoseExternalSignatureCompleteRequest,
    JoseExternalSignaturePrepareRequest, JoseJweDecryptWithProviderRequest,
    JoseJweDeriveKeyRequest, JoseJweEncryptWithProviderRequest, JoseJwkThumbprintSha256Request,
    JoseJwsEncodeX509ProtectedHeaderRequest, JoseJwsInspectRequest, JoseJwsSignWithProviderRequest,
    JoseJwsTransportComposeRequest, JoseJwsTransportFrameRequest, JoseJwsVerifyWithProviderRequest,
    JoseJwtClaimsParseRequest, JoseJwtSignWithProviderRequest, JoseSignatureSignRequest,
    JoseSignatureSuiteInfoRequest, JoseSignatureVerifyRequest,
};

use super::{
    backend_output_error, execute_operation_request, validate_contract_version, validate_response,
    EnumValue, JoseOperationKind, JoseOperationRequest, JoseWireResult, RequestOperation, Response,
    SecureRandom,
};

fn operation_kind() -> JoseOperationKind {
    match kani::any::<u8>() {
        0 => JoseOperationKind::JwsSign,
        1 => JoseOperationKind::JwsVerify,
        2 => JoseOperationKind::JwtEncodeUnsigned,
        3 => JoseOperationKind::JwtDecodeUnsigned,
        4 => JoseOperationKind::JwtSign,
        5 => JoseOperationKind::JwtVerify,
        6 => JoseOperationKind::JweEncrypt,
        7 => JoseOperationKind::JweDecrypt,
        8 => JoseOperationKind::SignatureSign,
        9 => JoseOperationKind::SignatureVerify,
        10 => JoseOperationKind::SignatureSuiteInfo,
        11 => JoseOperationKind::JwtSignWithProvider,
        12 => JoseOperationKind::JweDeriveKey,
        13 => JoseOperationKind::JweEncryptWithProvider,
        14 => JoseOperationKind::JweDecryptWithProvider,
        15 => JoseOperationKind::ContractInfo,
        16 => JoseOperationKind::JwkThumbprintSha256,
        17 => JoseOperationKind::JwsSignWithProvider,
        18 => JoseOperationKind::JwsVerifyWithProvider,
        19 => JoseOperationKind::JwsInspect,
        20 => JoseOperationKind::JwsFrameUnauthenticated,
        21 => JoseOperationKind::JwsComposeUnauthenticated,
        22 => JoseOperationKind::JwsEncodeX509ProtectedHeader,
        23 => JoseOperationKind::ExternalSignaturePrepare,
        24 => JoseOperationKind::ExternalSignatureComplete,
        _ => JoseOperationKind::JwtClaimsParse,
    }
}

struct NoRandom;

impl SecureRandom for NoRandom {
    fn fill_secure(
        &mut self,
        _buffer: &mut [u8],
        _output: RngOutputKind,
    ) -> Result<(), CryptoError> {
        Err(CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE)
    }
}

fn bounded_request_size(_request: &JoseOperationRequest, _cache: &mut buffa::SizeCache) -> u32 {
    0
}

fn omit_request_fixture_zeroization(_request: &mut JoseOperationRequest) {}

fn omit_operation_fixture_zeroization(_operation: &mut RequestOperation) {}

macro_rules! omit_fixture_drops {
    ($( $name:ident: $fixture:ty ),+ $(,)?) => {
        $(fn $name(_fixture: &mut $fixture) {})+
    };
}

omit_fixture_drops!(
    omit_contract_info_request: JoseContractInfoRequest,
    omit_external_signature_complete_request: JoseExternalSignatureCompleteRequest,
    omit_external_signature_prepare_request: JoseExternalSignaturePrepareRequest,
    omit_jwe_decrypt_request: JoseJweDecryptRequest,
    omit_jwe_decrypt_with_provider_request: JoseJweDecryptWithProviderRequest,
    omit_jwe_derive_key_request: JoseJweDeriveKeyRequest,
    omit_jwe_encrypt_request: JoseJweEncryptRequest,
    omit_jwe_encrypt_with_provider_request: JoseJweEncryptWithProviderRequest,
    omit_jwk_thumbprint_request: JoseJwkThumbprintSha256Request,
    omit_jws_compose_request: JoseJwsTransportComposeRequest,
    omit_jws_encode_x509_request: JoseJwsEncodeX509ProtectedHeaderRequest,
    omit_jws_frame_request: JoseJwsTransportFrameRequest,
    omit_jws_inspect_request: JoseJwsInspectRequest,
    omit_jws_sign_request: JoseJwsSignRequest,
    omit_jws_sign_with_provider_request: JoseJwsSignWithProviderRequest,
    omit_jws_verify_request: JoseJwsVerifyRequest,
    omit_jws_verify_with_provider_request: JoseJwsVerifyWithProviderRequest,
    omit_jwt_claims_parse_request: JoseJwtClaimsParseRequest,
    omit_jwt_decode_unsigned_request: JoseJwtDecodeUnsignedRequest,
    omit_jwt_encode_unsigned_request: JoseJwtEncodeUnsignedRequest,
    omit_jwt_sign_request: JoseJwtSignRequest,
    omit_jwt_sign_with_provider_request: JoseJwtSignWithProviderRequest,
    omit_jwt_verify_request: JoseJwtVerifyRequest,
    omit_signature_sign_request: JoseSignatureSignRequest,
    omit_signature_suite_info_request: JoseSignatureSuiteInfoRequest,
    omit_signature_verify_request: JoseSignatureVerifyRequest,
);

kani::stub_set!(
    operation_adapters,
    stub(
        zeroize::optimization_barrier,
        crate::model_compiler_barrier::observe
    ),
    stub(
        <JoseOperationRequest as buffa::Message>::compute_size,
        bounded_request_size
    ),
    stub(
        <JoseOperationRequest as core::ops::Drop>::drop,
        omit_request_fixture_zeroization
    ),
    stub(
        <RequestOperation as core::ops::Drop>::drop,
        omit_operation_fixture_zeroization
    ),
    stub(
        <JoseContractInfoRequest as core::ops::Drop>::drop,
        omit_contract_info_request
    ),
    stub(
        <JoseExternalSignatureCompleteRequest as core::ops::Drop>::drop,
        omit_external_signature_complete_request
    ),
    stub(
        <JoseExternalSignaturePrepareRequest as core::ops::Drop>::drop,
        omit_external_signature_prepare_request
    ),
    stub(
        <JoseJweDecryptRequest as core::ops::Drop>::drop,
        omit_jwe_decrypt_request
    ),
    stub(
        <JoseJweDecryptWithProviderRequest as core::ops::Drop>::drop,
        omit_jwe_decrypt_with_provider_request
    ),
    stub(
        <JoseJweDeriveKeyRequest as core::ops::Drop>::drop,
        omit_jwe_derive_key_request
    ),
    stub(
        <JoseJweEncryptRequest as core::ops::Drop>::drop,
        omit_jwe_encrypt_request
    ),
    stub(
        <JoseJweEncryptWithProviderRequest as core::ops::Drop>::drop,
        omit_jwe_encrypt_with_provider_request
    ),
    stub(
        <JoseJwkThumbprintSha256Request as core::ops::Drop>::drop,
        omit_jwk_thumbprint_request
    ),
    stub(
        <JoseJwsTransportComposeRequest as core::ops::Drop>::drop,
        omit_jws_compose_request
    ),
    stub(
        <JoseJwsEncodeX509ProtectedHeaderRequest as core::ops::Drop>::drop,
        omit_jws_encode_x509_request
    ),
    stub(
        <JoseJwsTransportFrameRequest as core::ops::Drop>::drop,
        omit_jws_frame_request
    ),
    stub(
        <JoseJwsInspectRequest as core::ops::Drop>::drop,
        omit_jws_inspect_request
    ),
    stub(
        <JoseJwsSignRequest as core::ops::Drop>::drop,
        omit_jws_sign_request
    ),
    stub(
        <JoseJwsSignWithProviderRequest as core::ops::Drop>::drop,
        omit_jws_sign_with_provider_request
    ),
    stub(
        <JoseJwsVerifyRequest as core::ops::Drop>::drop,
        omit_jws_verify_request
    ),
    stub(
        <JoseJwsVerifyWithProviderRequest as core::ops::Drop>::drop,
        omit_jws_verify_with_provider_request
    ),
    stub(
        <JoseJwtClaimsParseRequest as core::ops::Drop>::drop,
        omit_jwt_claims_parse_request
    ),
    stub(
        <JoseJwtDecodeUnsignedRequest as core::ops::Drop>::drop,
        omit_jwt_decode_unsigned_request
    ),
    stub(
        <JoseJwtEncodeUnsignedRequest as core::ops::Drop>::drop,
        omit_jwt_encode_unsigned_request
    ),
    stub(
        <JoseJwtSignRequest as core::ops::Drop>::drop,
        omit_jwt_sign_request
    ),
    stub(
        <JoseJwtSignWithProviderRequest as core::ops::Drop>::drop,
        omit_jwt_sign_with_provider_request
    ),
    stub(
        <JoseJwtVerifyRequest as core::ops::Drop>::drop,
        omit_jwt_verify_request
    ),
    stub(
        <JoseSignatureSignRequest as core::ops::Drop>::drop,
        omit_signature_sign_request
    ),
    stub(
        <JoseSignatureSuiteInfoRequest as core::ops::Drop>::drop,
        omit_signature_suite_info_request
    ),
    stub(
        <JoseSignatureVerifyRequest as core::ops::Drop>::drop,
        omit_signature_verify_request
    ),
    stub(super::sign_jws_request, stubs::stub_sign),
    stub(super::verify_jws_request, stubs::stub_verify),
    stub(
        super::jws_provider::sign,
        stubs::stub_jws_sign_with_provider
    ),
    stub(
        super::jws_provider::verify,
        stubs::stub_jws_verify_with_provider
    ),
    stub(crate::jws::inspect_compact_jws, stubs::stub_jws_inspect),
    stub(
        crate::jws::encode_x509_protected_header,
        stubs::stub_jws_encode_x509_protected_header
    ),
    stub(
        crate::jws::transport::execute::frame,
        stubs::stub_jws_frame_unauthenticated
    ),
    stub(
        crate::jws::transport::execute::compose,
        stubs::stub_jws_compose_unauthenticated
    ),
    stub(
        super::external_signature::prepare,
        stubs::stub_external_signature_prepare
    ),
    stub(
        super::external_signature::complete,
        stubs::stub_external_signature_complete
    ),
    stub(super::jwk::thumbprint, stubs::stub_jwk_thumbprint_sha256),
    stub(super::encode_unsigned_jwt_request, stubs::stub_encode),
    stub(super::decode_unsigned_jwt_request, stubs::stub_decode),
    stub(super::sign_jwt_request, stubs::stub_jwt_sign),
    stub(super::verify_jwt_request, stubs::stub_jwt_verify),
    stub(super::encrypt_jwe_request, stubs::stub_encrypt),
    stub(super::decrypt_jwe_request, stubs::stub_decrypt),
    stub(
        super::extended::signature_sign,
        stubs::stub_v2_signature_sign
    ),
    stub(
        super::extended::signature_verify,
        stubs::stub_v2_signature_verify
    ),
    stub(
        super::extended::signature_suite_info,
        stubs::stub_v2_signature_suite_info
    ),
    stub(super::capabilities::sign_jwt, stubs::stub_v2_sign_jwt),
    stub(super::extended::derive_key, stubs::stub_v2_derive_key),
    stub(super::capabilities::encrypt_jwe, stubs::stub_v2_encrypt_jwe),
    stub(
        super::capabilities::decrypt_with_provider,
        stubs::stub_v2_decrypt_with_provider
    ),
    stub(super::extended::contract_info, stubs::stub_v2_contract_info),
    stub(super::extended::parse_claims, stubs::stub_v2_parse_claims),
);

macro_rules! prove_dispatch_arm {
    ($proof:ident, $operation:ident, $outcome:path) => {
        #[kani::proof]
        #[kani::unwind(2)]
        #[kani::use_stub_set(operation_adapters)]
        fn $proof() {
            type Outcome = $outcome;
            let request = JoseOperationRequest {
                operation: Some(RequestOperation::$operation(Box::default())),
            };
            let response = ManuallyDrop::new(execute_operation_request(request, &mut NoRandom));
            let result = matches!(response.response.as_ref(), Some(Response::$operation(value))
                if matches!(value.outcome, Some(Outcome::Result(_))));
            let error = matches!(response.response.as_ref(), Some(Response::$operation(value))
                if matches!(value.outcome, Some(Outcome::Error(_))));
            kani::assert(result || error, "the selected operation owns the outcome");

            let expected = operation_kind();
            let validation = validate_response(&response, expected);
            let matches_request = expected == JoseOperationKind::$operation;
            kani::assert(
                validation == if matches_request { Ok(()) } else { Err(backend_output_error()) },
                "only a consumer expecting the selected operation accepts its response",
            );
            kani::cover!(validation.is_ok() && result, "matching result accepted");
            kani::cover!(validation.is_ok() && error, "matching operation error accepted");
            kani::cover!(validation.is_err() && result, "mismatched result rejected");
            kani::cover!(validation.is_err() && error, "mismatched operation error rejected");
        }
    };
}

prove_dispatch_arm!(jws_sign_dispatch, JwsSign, super::JwsSignOutcome);
prove_dispatch_arm!(jws_verify_dispatch, JwsVerify, super::JwsVerifyOutcome);
prove_dispatch_arm!(
    jws_sign_with_provider_dispatch,
    JwsSignWithProvider,
    super::JwsSignOutcome
);
prove_dispatch_arm!(
    jws_verify_with_provider_dispatch,
    JwsVerifyWithProvider,
    super::JwsVerifyOutcome
);
prove_dispatch_arm!(jws_inspect_dispatch, JwsInspect, JwsInspectOutcome);
prove_dispatch_arm!(
    jws_frame_unauthenticated_dispatch,
    JwsFrameUnauthenticated,
    JwsFrameOutcome
);
prove_dispatch_arm!(
    jws_compose_unauthenticated_dispatch,
    JwsComposeUnauthenticated,
    JwsComposeOutcome
);
prove_dispatch_arm!(
    jws_encode_x509_protected_header_dispatch,
    JwsEncodeX509ProtectedHeader,
    JwsEncodeX509Outcome
);
prove_dispatch_arm!(
    external_signature_prepare_dispatch,
    ExternalSignaturePrepare,
    ExternalSignaturePrepareOutcome
);
prove_dispatch_arm!(
    external_signature_complete_dispatch,
    ExternalSignatureComplete,
    super::JwsSignOutcome
);
prove_dispatch_arm!(
    jwk_thumbprint_sha256_dispatch,
    JwkThumbprintSha256,
    super::JwkThumbprintSha256Outcome
);
prove_dispatch_arm!(
    jwt_encode_unsigned_dispatch,
    JwtEncodeUnsigned,
    super::JwtEncodeUnsignedOutcome
);
prove_dispatch_arm!(
    jwt_decode_unsigned_dispatch,
    JwtDecodeUnsigned,
    super::JwtDecodeUnsignedOutcome
);
prove_dispatch_arm!(jwt_sign_dispatch, JwtSign, super::JwtSignOutcome);
prove_dispatch_arm!(jwt_verify_dispatch, JwtVerify, super::JwtVerifyOutcome);
prove_dispatch_arm!(jwe_encrypt_dispatch, JweEncrypt, super::JweEncryptOutcome);
prove_dispatch_arm!(jwe_decrypt_dispatch, JweDecrypt, super::JweDecryptOutcome);
prove_dispatch_arm!(
    signature_sign_dispatch,
    SignatureSign,
    super::SignatureSignOutcome
);
prove_dispatch_arm!(
    signature_verify_dispatch,
    SignatureVerify,
    super::SignatureVerifyOutcome
);
prove_dispatch_arm!(
    signature_suite_info_dispatch,
    SignatureSuiteInfo,
    super::SignatureSuiteInfoOutcome
);
prove_dispatch_arm!(
    sign_jwt_dispatch,
    JwtSignWithProvider,
    super::JwtSignWithProviderOutcome
);
prove_dispatch_arm!(
    derive_key_dispatch,
    JweDeriveKey,
    super::JweDeriveKeyOutcome
);
prove_dispatch_arm!(
    encrypt_jwe_dispatch,
    JweEncryptWithProvider,
    super::JweEncryptWithProviderOutcome
);
prove_dispatch_arm!(
    decrypt_with_provider_dispatch,
    JweDecryptWithProvider,
    super::JweDecryptWithProviderOutcome
);
prove_dispatch_arm!(
    contract_info_dispatch,
    ContractInfo,
    super::ContractInfoOutcome
);
prove_dispatch_arm!(
    parse_claims_dispatch,
    JwtClaimsParse,
    super::JwtClaimsParseOutcome
);

#[kani::proof]
#[kani::unwind(2)]
#[kani::use_stub_set(operation_adapters)]
fn missing_request_operation_produces_only_a_boundary_error() {
    let response = ManuallyDrop::new(execute_operation_request(
        JoseOperationRequest::default(),
        &mut NoRandom,
    ));
    kani::assert(
        matches!(response.response.as_ref(), Some(Response::BoundaryError(_))),
        "a missing selector produces only a boundary error",
    );
    kani::cover!(
        validate_response(&response, operation_kind()).is_ok(),
        "valid boundary error"
    );
}

#[kani::proof]
fn canonical_response_requires_the_exact_supported_version() {
    let version = kani::any::<i32>();
    let result = validate_contract_version(EnumValue::from(version));
    if version == 2 {
        kani::assert(
            result.is_ok(),
            "the version defined for this response contract is accepted",
        );
    } else {
        kani::assert(
            result == Err(backend_output_error()),
            "all other version numbers are rejected",
        );
    }
    kani::cover!(
        version == 0 && result.is_err(),
        "unspecified version rejected"
    );
    kani::cover!(
        version > 2 && result.is_err(),
        "unknown future version rejected"
    );
    kani::cover!(version == 1 && result.is_err(), "retired V1 rejected");
    kani::cover!(result.is_ok(), "supported V2 accepted");
}
