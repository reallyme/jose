// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pair generated operation results with their exact response branch.

use super::{
    backend_output_error, boundary_response, canonical_response, jose_error, JoseWireResult,
};
use crate::api::contract::__buffa::oneof::{
    jose_contract_info_response::Outcome as ContractInfoOutcome,
    jose_jwe_decrypt_response::Outcome as JweDecryptOutcome,
    jose_jwe_decrypt_with_provider_response::Outcome as JweDecryptWithProviderOutcome,
    jose_jwe_derive_key_response::Outcome as JweDeriveKeyOutcome,
    jose_jwe_encrypt_response::Outcome as JweEncryptOutcome,
    jose_jwe_encrypt_with_provider_response::Outcome as JweEncryptWithProviderOutcome,
    jose_jwk_thumbprint_sha256response::Outcome as JwkThumbprintSha256Outcome,
    jose_jws_encode_x509protected_header_response::Outcome as JwsEncodeX509ProtectedHeaderOutcome,
    jose_jws_inspect_response::Outcome as JwsInspectOutcome,
    jose_jws_sign_response::Outcome as JwsSignOutcome,
    jose_jws_verify_response::Outcome as JwsVerifyOutcome,
    jose_jwt_decode_unsigned_response::Outcome as JwtDecodeUnsignedOutcome,
    jose_jwt_encode_unsigned_response::Outcome as JwtEncodeUnsignedOutcome,
    jose_jwt_sign_response::Outcome as JwtSignOutcome,
    jose_jwt_sign_with_provider_response::Outcome as JwtSignWithProviderOutcome,
    jose_jwt_verify_response::Outcome as JwtVerifyOutcome, jose_operation_response::Response,
    jose_signature_sign_response::Outcome as SignatureSignOutcome,
    jose_signature_suite_info_response::Outcome as SignatureSuiteInfoOutcome,
    jose_signature_verify_response::Outcome as SignatureVerifyOutcome,
};
use crate::api::contract::{
    JoseCompactResult, JoseContractInfoResponse, JoseContractInfoResult, JoseInspectedCompactJws,
    JoseJweDecryptResponse, JoseJweDecryptWithProviderResponse, JoseJweDeriveKeyResponse,
    JoseJweEncryptResponse, JoseJweEncryptWithProviderResponse, JoseJwePlaintextResult,
    JoseJwkThumbprintSha256Response, JoseJwkThumbprintSha256Result,
    JoseJwsEncodeX509ProtectedHeaderResponse, JoseJwsInspectResponse, JoseJwsSignResponse,
    JoseJwsVerifyResponse, JoseJwsX509ProtectedHeaderResult, JoseJwtClaimsResult,
    JoseJwtDecodeUnsignedResponse, JoseJwtEncodeUnsignedResponse, JoseJwtSignResponse,
    JoseJwtSignWithProviderResponse, JoseJwtVerifyResponse, JoseOperationResponse, JoseSecretBytes,
    JoseSignatureResult, JoseSignatureSignResponse, JoseSignatureSuiteInfoResponse,
    JoseSignatureSuiteInfoResult, JoseSignatureVerifyResponse, JoseValidationResult,
    JoseVerifyResult,
};

pub(super) fn jws_frame_unauthenticated_response(
    result: Result<
        crate::api::contract::JoseJwsTransportFrameResult,
        crate::jws::transport::JwsTransportErrorReason,
    >,
) -> JoseOperationResponse {
    use crate::api::contract::__buffa::oneof::jose_jws_transport_frame_response::Outcome;
    let (result, transport_reason) = transport_result(result);
    let outcome = match result {
        Ok(result) => Outcome::Result(Box::new(result)),
        Err(error) => Outcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::JwsFrameUnauthenticated(Box::new(
        crate::api::contract::JoseJwsTransportFrameResponse::default()
            .with_outcome(outcome)
            .with_transport_reason(transport_reason),
    )))
}

pub(super) fn jws_compose_unauthenticated_response(
    result: Result<
        crate::api::contract::JoseJwsTransportCompactResult,
        crate::jws::transport::JwsTransportErrorReason,
    >,
) -> JoseOperationResponse {
    use crate::api::contract::__buffa::oneof::jose_jws_transport_compose_response::Outcome;
    let (result, transport_reason) = transport_result(result);
    let outcome = match result {
        Ok(result) => Outcome::Result(Box::new(result)),
        Err(error) => Outcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::JwsComposeUnauthenticated(Box::new(
        crate::api::contract::JoseJwsTransportComposeResponse::default()
            .with_outcome(outcome)
            .with_transport_reason(transport_reason),
    )))
}

fn transport_result<T>(
    result: Result<T, crate::jws::transport::JwsTransportErrorReason>,
) -> (
    JoseWireResult<T>,
    crate::api::contract::JoseJwsTransportErrorReason,
) {
    match result {
        Ok(result) => (
            Ok(result),
            crate::api::contract::JoseJwsTransportErrorReason::Unspecified,
        ),
        Err(error) => (
            Err(crate::map_failure::jws_transport(&error)),
            error.reason(),
        ),
    }
}

pub(super) fn jwk_thumbprint_sha256_response(
    result: JoseWireResult<JoseJwkThumbprintSha256Result>,
) -> JoseOperationResponse {
    let outcome = match result {
        Ok(result) => JwkThumbprintSha256Outcome::Result(Box::new(result)),
        Err(error) => JwkThumbprintSha256Outcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::JwkThumbprintSha256(Box::new(
        JoseJwkThumbprintSha256Response {
            outcome: Some(outcome),
        },
    )))
}

pub(super) fn jws_sign_response(
    result: JoseWireResult<JoseCompactResult>,
) -> JoseOperationResponse {
    let outcome = match result {
        Ok(result) => JwsSignOutcome::Result(Box::new(result)),
        Err(error) => JwsSignOutcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::JwsSign(Box::new(JoseJwsSignResponse {
        outcome: Some(outcome),
    })))
}

pub(super) fn external_signature_prepare_response(
    result: JoseWireResult<crate::api::contract::JoseExternalSignaturePrepareResult>,
) -> JoseOperationResponse {
    use crate::api::contract::__buffa::oneof::jose_external_signature_prepare_response::Outcome;
    let outcome = match result {
        Ok(result) => Outcome::Result(Box::new(result)),
        Err(error) => Outcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::ExternalSignaturePrepare(Box::new(
        crate::api::contract::JoseExternalSignaturePrepareResponse::default().with_outcome(outcome),
    )))
}

pub(super) fn external_signature_complete_response(
    result: JoseWireResult<JoseCompactResult>,
) -> JoseOperationResponse {
    let outcome = match result {
        Ok(result) => JwsSignOutcome::Result(Box::new(result)),
        Err(error) => JwsSignOutcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::ExternalSignatureComplete(Box::new(
        JoseJwsSignResponse::default().with_outcome(outcome),
    )))
}

pub(super) fn jws_verify_response(
    result: JoseWireResult<JoseVerifyResult>,
) -> JoseOperationResponse {
    let outcome = match result {
        Ok(result) => JwsVerifyOutcome::Result(Box::new(result)),
        Err(error) => JwsVerifyOutcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::JwsVerify(Box::new(JoseJwsVerifyResponse {
        outcome: Some(outcome),
    })))
}

pub(super) fn jws_sign_with_provider_response(
    result: JoseWireResult<JoseCompactResult>,
) -> JoseOperationResponse {
    let outcome = match result {
        Ok(result) => JwsSignOutcome::Result(Box::new(result)),
        Err(error) => JwsSignOutcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::JwsSignWithProvider(Box::new(
        JoseJwsSignResponse {
            outcome: Some(outcome),
        },
    )))
}

pub(super) fn jws_verify_with_provider_response(
    result: JoseWireResult<JoseVerifyResult>,
) -> JoseOperationResponse {
    let outcome = match result {
        Ok(result) => JwsVerifyOutcome::Result(Box::new(result)),
        Err(error) => JwsVerifyOutcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::JwsVerifyWithProvider(Box::new(
        JoseJwsVerifyResponse {
            outcome: Some(outcome),
        },
    )))
}

pub(super) fn jws_inspect_response(
    result: JoseWireResult<JoseInspectedCompactJws>,
) -> JoseOperationResponse {
    let outcome = match result {
        Ok(result) => JwsInspectOutcome::Result(Box::new(result)),
        Err(error) => JwsInspectOutcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::JwsInspect(Box::new(JoseJwsInspectResponse {
        outcome: Some(outcome),
    })))
}

pub(super) fn jws_encode_x509_protected_header_response(
    result: JoseWireResult<JoseJwsX509ProtectedHeaderResult>,
) -> JoseOperationResponse {
    let outcome = match result {
        Ok(result) => JwsEncodeX509ProtectedHeaderOutcome::Result(Box::new(result)),
        Err(error) => JwsEncodeX509ProtectedHeaderOutcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::JwsEncodeX509ProtectedHeader(Box::new(
        JoseJwsEncodeX509ProtectedHeaderResponse {
            outcome: Some(outcome),
        },
    )))
}

pub(super) fn jwt_encode_unsigned_response(
    result: JoseWireResult<JoseCompactResult>,
) -> JoseOperationResponse {
    let outcome = match result {
        Ok(result) => JwtEncodeUnsignedOutcome::Result(Box::new(result)),
        Err(error) => JwtEncodeUnsignedOutcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::JwtEncodeUnsigned(Box::new(
        JoseJwtEncodeUnsignedResponse {
            outcome: Some(outcome),
        },
    )))
}

pub(super) fn jwt_decode_unsigned_response(
    result: JoseWireResult<JoseJwtClaimsResult>,
) -> JoseOperationResponse {
    let outcome = match result {
        Ok(result) => JwtDecodeUnsignedOutcome::Result(Box::new(result)),
        Err(error) => JwtDecodeUnsignedOutcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::JwtDecodeUnsigned(Box::new(
        JoseJwtDecodeUnsignedResponse {
            outcome: Some(outcome),
        },
    )))
}

pub(super) fn jwt_sign_response(
    result: JoseWireResult<JoseCompactResult>,
) -> JoseOperationResponse {
    let outcome = match result {
        Ok(result) => JwtSignOutcome::Result(Box::new(result)),
        Err(error) => JwtSignOutcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::JwtSign(Box::new(JoseJwtSignResponse {
        outcome: Some(outcome),
    })))
}

pub(super) fn jwt_verify_response(
    result: JoseWireResult<JoseJwtClaimsResult>,
) -> JoseOperationResponse {
    let outcome = match result {
        Ok(result) => JwtVerifyOutcome::Result(Box::new(result)),
        Err(error) => JwtVerifyOutcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::JwtVerify(Box::new(JoseJwtVerifyResponse {
        outcome: Some(outcome),
    })))
}

pub(super) fn jwe_encrypt_response(
    result: JoseWireResult<JoseCompactResult>,
) -> JoseOperationResponse {
    let outcome = match result {
        Ok(result) => JweEncryptOutcome::Result(Box::new(result)),
        Err(error) => JweEncryptOutcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::JweEncrypt(Box::new(JoseJweEncryptResponse {
        outcome: Some(outcome),
    })))
}

pub(super) fn jwe_decrypt_response(
    result: JoseWireResult<JoseJwePlaintextResult>,
) -> JoseOperationResponse {
    let outcome = match result {
        Ok(result) => JweDecryptOutcome::Result(Box::new(result)),
        Err(error) => JweDecryptOutcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::JweDecrypt(Box::new(JoseJweDecryptResponse {
        outcome: Some(outcome),
    })))
}

pub(super) fn signature_sign_response(
    result: JoseWireResult<JoseSignatureResult>,
) -> JoseOperationResponse {
    let outcome = match result {
        Ok(result) => SignatureSignOutcome::Result(Box::new(result)),
        Err(error) => SignatureSignOutcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::SignatureSign(Box::new(
        JoseSignatureSignResponse {
            outcome: Some(outcome),
        },
    )))
}

pub(super) fn signature_verify_response(
    result: JoseWireResult<JoseValidationResult>,
) -> JoseOperationResponse {
    let outcome = match result {
        Ok(result) => SignatureVerifyOutcome::Result(Box::new(result)),
        Err(error) => SignatureVerifyOutcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::SignatureVerify(Box::new(
        JoseSignatureVerifyResponse {
            outcome: Some(outcome),
        },
    )))
}

pub(super) fn signature_suite_info_response(
    result: JoseWireResult<JoseSignatureSuiteInfoResult>,
) -> JoseOperationResponse {
    let outcome = match result {
        Ok(result) => SignatureSuiteInfoOutcome::Result(Box::new(result)),
        Err(error) => SignatureSuiteInfoOutcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::SignatureSuiteInfo(Box::new(
        JoseSignatureSuiteInfoResponse {
            outcome: Some(outcome),
        },
    )))
}

pub(super) fn jwt_sign_with_provider_response(
    result: JoseWireResult<JoseCompactResult>,
) -> JoseOperationResponse {
    let outcome = match result {
        Ok(result) => JwtSignWithProviderOutcome::Result(Box::new(result)),
        Err(error) => JwtSignWithProviderOutcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::JwtSignWithProvider(Box::new(
        JoseJwtSignWithProviderResponse {
            outcome: Some(outcome),
        },
    )))
}

pub(super) fn jwe_derive_key_response(
    result: JoseWireResult<JoseSecretBytes>,
) -> JoseOperationResponse {
    let outcome = match result {
        Ok(result) => JweDeriveKeyOutcome::Result(Box::new(result)),
        Err(error) => JweDeriveKeyOutcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::JweDeriveKey(Box::new(JoseJweDeriveKeyResponse {
        outcome: Some(outcome),
    })))
}

pub(super) fn jwe_encrypt_with_provider_response(
    result: JoseWireResult<JoseCompactResult>,
) -> JoseOperationResponse {
    let outcome = match result {
        Ok(result) => JweEncryptWithProviderOutcome::Result(Box::new(result)),
        Err(error) => JweEncryptWithProviderOutcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::JweEncryptWithProvider(Box::new(
        JoseJweEncryptWithProviderResponse {
            outcome: Some(outcome),
        },
    )))
}

pub(super) fn jwe_decrypt_with_provider_response(
    result: JoseWireResult<JoseJwePlaintextResult>,
) -> JoseOperationResponse {
    let outcome = match result {
        Ok(result) => JweDecryptWithProviderOutcome::Result(Box::new(result)),
        Err(error) => JweDecryptWithProviderOutcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::JweDecryptWithProvider(Box::new(
        JoseJweDecryptWithProviderResponse {
            outcome: Some(outcome),
        },
    )))
}

pub(super) fn contract_info_response(
    result: JoseWireResult<JoseContractInfoResult>,
) -> JoseOperationResponse {
    let outcome = match result {
        Ok(result) => ContractInfoOutcome::Result(Box::new(result)),
        Err(error) => ContractInfoOutcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::ContractInfo(Box::new(JoseContractInfoResponse {
        outcome: Some(outcome),
    })))
}

pub(super) fn jwt_claims_parse_response(
    result: JoseWireResult<crate::api::contract::JoseJwtClaimsParseResult>,
) -> JoseOperationResponse {
    use crate::api::contract::__buffa::oneof::jose_jwt_claims_parse_response::Outcome;
    let outcome = match result {
        Ok(result) => Outcome::Result(Box::new(result)),
        Err(error) => Outcome::Error(Box::new(jose_error(error))),
    };
    canonical_response(Response::JwtClaimsParse(Box::new(
        crate::api::contract::JoseJwtClaimsParseResponse {
            outcome: Some(outcome),
        },
    )))
}

pub(super) fn jws_frame_backend_response() -> JoseOperationResponse {
    use crate::api::contract::__buffa::oneof::jose_jws_transport_frame_response::Outcome;
    canonical_response(Response::JwsFrameUnauthenticated(Box::new(
        crate::api::contract::JoseJwsTransportFrameResponse::default().with_outcome(
            Outcome::Error(Box::new(jose_error(super::backend_output_error()))),
        ),
    )))
}

pub(super) fn jws_compose_backend_response() -> JoseOperationResponse {
    use crate::api::contract::__buffa::oneof::jose_jws_transport_compose_response::Outcome;
    canonical_response(Response::JwsComposeUnauthenticated(Box::new(
        crate::api::contract::JoseJwsTransportComposeResponse::default().with_outcome(
            Outcome::Error(Box::new(jose_error(super::backend_output_error()))),
        ),
    )))
}

pub(super) fn operation_scoped_backend_error(
    mut response: JoseOperationResponse,
) -> JoseOperationResponse {
    let error = backend_output_error();
    match response.response.take() {
        Some(Response::ExternalSignaturePrepare(_)) => {
            external_signature_prepare_response(Err(error))
        }
        Some(Response::ExternalSignatureComplete(_)) => {
            external_signature_complete_response(Err(error))
        }
        Some(Response::JwsFrameUnauthenticated(_)) => jws_frame_backend_response(),
        Some(Response::JwsComposeUnauthenticated(_)) => jws_compose_backend_response(),
        Some(Response::JwkThumbprintSha256(_)) => jwk_thumbprint_sha256_response(Err(error)),
        Some(Response::JwsSign(_)) => jws_sign_response(Err(error)),
        Some(Response::JwsVerify(_)) => jws_verify_response(Err(error)),
        Some(Response::JwsSignWithProvider(_)) => jws_sign_with_provider_response(Err(error)),
        Some(Response::JwsVerifyWithProvider(_)) => jws_verify_with_provider_response(Err(error)),
        Some(Response::JwsInspect(_)) => jws_inspect_response(Err(error)),
        Some(Response::JwsEncodeX509ProtectedHeader(_)) => {
            jws_encode_x509_protected_header_response(Err(error))
        }
        Some(Response::JwtEncodeUnsigned(_)) => jwt_encode_unsigned_response(Err(error)),
        Some(Response::JwtDecodeUnsigned(_)) => jwt_decode_unsigned_response(Err(error)),
        Some(Response::JwtSign(_)) => jwt_sign_response(Err(error)),
        Some(Response::JwtVerify(_)) => jwt_verify_response(Err(error)),
        Some(Response::JweEncrypt(_)) => jwe_encrypt_response(Err(error)),
        Some(Response::JweDecrypt(_)) => jwe_decrypt_response(Err(error)),
        Some(Response::BoundaryError(_)) | None => boundary_response(error),
        Some(Response::SignatureSign(_)) => signature_sign_response(Err(error)),
        Some(Response::SignatureVerify(_)) => signature_verify_response(Err(error)),
        Some(Response::SignatureSuiteInfo(_)) => signature_suite_info_response(Err(error)),
        Some(Response::JwtSignWithProvider(_)) => jwt_sign_with_provider_response(Err(error)),
        Some(Response::JweDeriveKey(_)) => jwe_derive_key_response(Err(error)),
        Some(Response::JweEncryptWithProvider(_)) => jwe_encrypt_with_provider_response(Err(error)),
        Some(Response::JweDecryptWithProvider(_)) => jwe_decrypt_with_provider_response(Err(error)),
        Some(Response::ContractInfo(_)) => contract_info_response(Err(error)),
        Some(Response::JwtClaimsParse(_)) => jwt_claims_parse_response(Err(error)),
    }
}
