// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::mem::forget;

use reallyme_jose_proto::generated::proto::reallyme::jose::v1::{
    JoseCompactResult, JoseJweDecryptRequest, JoseJweEncryptRequest, JoseJwePlaintextResult,
    JoseJwsSignRequest, JoseJwsVerifyRequest, JoseJwtClaimsResult, JoseJwtDecodeUnsignedRequest,
    JoseJwtEncodeUnsignedRequest, JoseJwtSignRequest, JoseJwtVerifyRequest, JoseVerifyResult,
};

use crate::api::contract::{
    JoseContractInfoRequest, JoseContractInfoResult, JoseExternalSignatureCompleteRequest,
    JoseExternalSignaturePrepareRequest, JoseExternalSignaturePrepareResult,
    JoseInspectedCompactJws, JoseJweDecryptWithProviderRequest, JoseJweDeriveKeyRequest,
    JoseJweEncryptWithProviderRequest, JoseJwkThumbprintSha256Request,
    JoseJwkThumbprintSha256Result, JoseJwsEncodeX509ProtectedHeaderRequest,
    JoseJwsEncodeX509ProtectedHeaderResult, JoseJwsInspectRequest, JoseJwsSignWithProviderRequest,
    JoseJwsTransportCompactResult, JoseJwsTransportComposeRequest, JoseJwsTransportFrameRequest,
    JoseJwsTransportFrameResult, JoseJwsVerifyWithProviderRequest, JoseJwtClaimsParseRequest,
    JoseJwtClaimsParseResult, JoseJwtSignWithProviderRequest, JoseSecretBytes,
    JoseSignatureAlgorithm, JoseSignatureResult, JoseSignatureSignRequest,
    JoseSignatureSuiteInfoRequest, JoseSignatureSuiteInfoResult, JoseSignatureVerifyRequest,
    JoseValidationResult,
};
use crate::jws::transport::JwsTransportErrorReason;
use crate::operation_contract::providers::OperationProviders;

use super::{backend_output_error, JoseWireResult, SecureRandom};

fn adapter_result<T: Default>() -> JoseWireResult<T> {
    if kani::any::<bool>() {
        Ok(T::default())
    } else {
        Err(backend_output_error())
    }
}

fn adapter_result_with<T>(build: impl FnOnce() -> T) -> JoseWireResult<T> {
    if kani::any::<bool>() {
        Ok(build())
    } else {
        Err(backend_output_error())
    }
}

pub(super) fn stub_sign(request: JoseJwsSignRequest) -> JoseWireResult<JoseCompactResult> {
    forget(request);
    adapter_result()
}

pub(super) fn stub_verify(_request: &JoseJwsVerifyRequest) -> JoseWireResult<JoseVerifyResult> {
    adapter_result()
}

pub(super) fn stub_jws_sign_with_provider(
    _request: &JoseJwsSignWithProviderRequest,
    _providers: &dyn OperationProviders,
) -> JoseWireResult<JoseCompactResult> {
    adapter_result()
}

pub(super) fn stub_jws_verify_with_provider(
    _request: &JoseJwsVerifyWithProviderRequest,
    _providers: &dyn OperationProviders,
) -> JoseWireResult<JoseVerifyResult> {
    adapter_result()
}

pub(super) fn stub_jws_inspect(
    _request: &JoseJwsInspectRequest,
) -> JoseWireResult<JoseInspectedCompactJws> {
    adapter_result()
}

pub(super) fn stub_jws_encode_x509_protected_header(
    _request: &JoseJwsEncodeX509ProtectedHeaderRequest,
) -> JoseWireResult<JoseJwsEncodeX509ProtectedHeaderResult> {
    adapter_result_with(|| {
        JoseJwsEncodeX509ProtectedHeaderResult::default()
            .with_protected_header_json(b"{}".as_slice())
    })
}

pub(super) fn stub_jws_frame_unauthenticated(
    _request: &JoseJwsTransportFrameRequest,
) -> Result<JoseJwsTransportFrameResult, JwsTransportErrorReason> {
    if kani::any::<bool>() {
        Ok(JoseJwsTransportFrameResult::default()
            .with_protected_header_end(1)
            .with_payload_end(3)
            .with_signature_start(4))
    } else {
        Err(JwsTransportErrorReason::InvalidStructure)
    }
}

pub(super) fn stub_jws_compose_unauthenticated(
    _request: &JoseJwsTransportComposeRequest,
) -> Result<JoseJwsTransportCompactResult, JwsTransportErrorReason> {
    if kani::any::<bool>() {
        Ok(JoseJwsTransportCompactResult::default())
    } else {
        Err(JwsTransportErrorReason::InvalidStructure)
    }
}

pub(super) fn stub_external_signature_prepare(
    _request: &JoseExternalSignaturePrepareRequest,
) -> JoseWireResult<JoseExternalSignaturePrepareResult> {
    adapter_result_with(|| {
        JoseExternalSignaturePrepareResult::default()
            .with_algorithm(JoseSignatureAlgorithm::Eddsa)
            .with_signing_input(b"a.b".as_slice())
    })
}

pub(super) fn stub_external_signature_complete(
    _request: &JoseExternalSignatureCompleteRequest,
) -> JoseWireResult<JoseCompactResult> {
    adapter_result_with(|| JoseCompactResult::default().with_compact("a.b.c"))
}

pub(super) fn stub_jwk_thumbprint_sha256(
    _request: &JoseJwkThumbprintSha256Request,
) -> JoseWireResult<JoseJwkThumbprintSha256Result> {
    adapter_result_with(|| {
        JoseJwkThumbprintSha256Result::default().with_digest([0_u8; 32].as_slice())
    })
}

pub(super) fn stub_encode(
    request: JoseJwtEncodeUnsignedRequest,
) -> JoseWireResult<JoseCompactResult> {
    forget(request);
    adapter_result()
}

pub(super) fn stub_decode(
    request: JoseJwtDecodeUnsignedRequest,
) -> JoseWireResult<JoseJwtClaimsResult> {
    forget(request);
    adapter_result()
}

pub(super) fn stub_jwt_sign(request: JoseJwtSignRequest) -> JoseWireResult<JoseCompactResult> {
    forget(request);
    adapter_result()
}

pub(super) fn stub_jwt_verify(
    request: JoseJwtVerifyRequest,
) -> JoseWireResult<JoseJwtClaimsResult> {
    forget(request);
    adapter_result()
}

pub(super) fn stub_encrypt<R: SecureRandom + ?Sized>(
    request: JoseJweEncryptRequest,
    _rng: &mut R,
) -> JoseWireResult<JoseCompactResult> {
    forget(request);
    adapter_result()
}

pub(super) fn stub_decrypt(
    request: JoseJweDecryptRequest,
) -> JoseWireResult<JoseJwePlaintextResult> {
    forget(request);
    adapter_result()
}

pub(super) fn stub_v2_signature_sign(
    request: JoseSignatureSignRequest,
) -> JoseWireResult<JoseSignatureResult> {
    forget(request);
    adapter_result()
}

pub(super) fn stub_v2_signature_verify(
    request: JoseSignatureVerifyRequest,
) -> JoseWireResult<JoseValidationResult> {
    forget(request);
    adapter_result()
}

pub(super) fn stub_v2_signature_suite_info(
    request: JoseSignatureSuiteInfoRequest,
) -> JoseWireResult<JoseSignatureSuiteInfoResult> {
    forget(request);
    adapter_result()
}

pub(super) fn stub_v2_sign_jwt(
    request: JoseJwtSignWithProviderRequest,
    _providers: &dyn OperationProviders,
) -> JoseWireResult<JoseCompactResult> {
    forget(request);
    adapter_result()
}

pub(super) fn stub_v2_derive_key(
    request: JoseJweDeriveKeyRequest,
) -> JoseWireResult<JoseSecretBytes> {
    forget(request);
    adapter_result()
}

pub(super) fn stub_v2_encrypt_jwe<R: SecureRandom + ?Sized>(
    request: JoseJweEncryptWithProviderRequest,
    _providers: &mut dyn OperationProviders,
    _rng: &mut R,
) -> JoseWireResult<JoseCompactResult> {
    forget(request);
    adapter_result()
}

pub(super) fn stub_v2_decrypt_with_provider(
    request: JoseJweDecryptWithProviderRequest,
    _providers: &dyn OperationProviders,
) -> JoseWireResult<JoseJwePlaintextResult> {
    forget(request);
    adapter_result()
}

pub(super) fn stub_v2_contract_info(
    request: JoseContractInfoRequest,
) -> JoseWireResult<JoseContractInfoResult> {
    forget(request);
    adapter_result()
}

pub(super) fn stub_v2_parse_claims(
    request: JoseJwtClaimsParseRequest,
) -> JoseWireResult<JoseJwtClaimsParseResult> {
    forget(request);
    adapter_result()
}
