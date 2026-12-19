// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

use super::proto::reallyme::jose::v1::{JoseErrorBranch, JoseErrorReason};

mod sealed {
    use super::super::proto::reallyme::jose::v1;
    pub trait Sealed:
        buffa::Message + serde::Serialize + serde::de::DeserializeOwned + zeroize::ZeroizeOnDrop
    {
    }
    impl Sealed for v1::JoseJwsTransportMemberPolicy {}
    impl Sealed for v1::JoseJwsTransportPolicy {}
    impl Sealed for v1::JoseJwsTransportFrameBudgets {}
    impl Sealed for v1::JoseJwsTransportComposeBudgets {}
    impl Sealed for v1::JoseJwsTransportFrameRequest {}
    impl Sealed for v1::JoseJwsTransportFrameResult {}
    impl Sealed for v1::JoseJwsTransportComposeRequest {}
    impl Sealed for v1::JoseJwsTransportCompactResult {}
    impl Sealed for v1::JoseJwsTransportFrameResponse {}
    impl Sealed for v1::JoseJwsTransportComposeResponse {}
    impl Sealed for v1::JoseError {}
    impl Sealed for v1::JosePrimitiveError {}
    impl Sealed for v1::JoseProviderError {}
    impl Sealed for v1::JoseBackendError {}
    impl Sealed for v1::JoseOperationResponse {}
    impl Sealed for v1::JoseOperationRequest {}
    impl Sealed for v1::JoseJwsSignWithProviderRequest {}
    impl Sealed for v1::JoseJwsEncodeX509ProtectedHeaderRequest {}
    impl Sealed for v1::JoseJwsX509ProtectedHeaderResult {}
    impl Sealed for v1::JoseJwsEncodeX509ProtectedHeaderResponse {}
    impl Sealed for v1::JoseJwsInspectRequest {}
    impl Sealed for v1::JoseInspectedCompactJws {}
    impl Sealed for v1::JoseJwsInspectResponse {}
    impl Sealed for v1::JoseJwsVerifyWithProviderRequest {}
    impl Sealed for v1::JoseJwsSignRequest {}
    impl Sealed for v1::JoseCompactResult {}
    impl Sealed for v1::JoseJwsVerifyRequest {}
    impl Sealed for v1::JoseVerifyResult {}
    impl Sealed for v1::JoseJwtEncodeUnsignedRequest {}
    impl Sealed for v1::JoseJwtDecodeUnsignedRequest {}
    impl Sealed for v1::JoseJwtClaimsResult {}
    impl Sealed for v1::JoseJwtSignRequest {}
    impl Sealed for v1::JoseJwtHeaderEncodeOptions {}
    impl Sealed for v1::JoseJwtVerifyRequest {}
    impl Sealed for v1::JoseJwtVerificationPolicy {}
    impl Sealed for v1::JoseJwtSignatureOnlyPolicy {}
    impl Sealed for v1::JoseJwtTemporalOnlyPolicy {}
    impl Sealed for v1::JoseJwtTemporalOptions {}
    impl Sealed for v1::JoseJwtHeaderValidationPolicy {}
    impl Sealed for v1::JoseJwtTemporalValidationPolicy {}
    impl Sealed for v1::JoseJweEncryptRequest {}
    impl Sealed for v1::JoseJweDecryptRequest {}
    impl Sealed for v1::JoseExpectedString {}
    impl Sealed for v1::JoseExpectedBytes {}
    impl Sealed for v1::JoseJweHeaderValidationPolicy {}
    impl Sealed for v1::JoseJwePlaintextResult {}
    impl Sealed for v1::JoseJwsSignResponse {}
    impl Sealed for v1::JoseJwsVerifyResponse {}
    impl Sealed for v1::JoseJwtEncodeUnsignedResponse {}
    impl Sealed for v1::JoseJwtDecodeUnsignedResponse {}
    impl Sealed for v1::JoseJwtSignResponse {}
    impl Sealed for v1::JoseJwtVerifyResponse {}
    impl Sealed for v1::JoseJweEncryptResponse {}
    impl Sealed for v1::JoseJweDecryptResponse {}
    impl Sealed for v1::JoseSignatureSignRequest {}
    impl Sealed for v1::JoseSignatureVerifyRequest {}
    impl Sealed for v1::JoseSignatureResult {}
    impl Sealed for v1::JoseValidationResult {}
    impl Sealed for v1::JoseSignatureSuiteInfoRequest {}
    impl Sealed for v1::JoseSignatureSuiteInfoResult {}
    impl Sealed for v1::JoseJwtSignWithProviderRequest {}
    impl Sealed for v1::JoseExternalSignatureInput {}
    impl Sealed for v1::JoseExternalSignaturePrepareRequest {}
    impl Sealed for v1::JoseExternalSignaturePrepareResult {}
    impl Sealed for v1::JoseExternalSignaturePrepareResponse {}
    impl Sealed for v1::JoseExternalSignatureCompleteRequest {}
    impl Sealed for v1::JoseJweProtectedHeader {}
    impl Sealed for v1::JoseJweDeriveKeyRequest {}
    impl Sealed for v1::JoseSecretBytes {}
    impl Sealed for v1::JoseJweEncryptWithProviderRequest {}
    impl Sealed for v1::JoseJwePolicy {}
    impl Sealed for v1::JoseJweDecryptWithProviderRequest {}
    impl Sealed for v1::JoseContractInfoRequest {}
    impl Sealed for v1::JoseContractInfoResult {}
    impl Sealed for v1::JoseSignatureSignResponse {}
    impl Sealed for v1::JoseSignatureVerifyResponse {}
    impl Sealed for v1::JoseSignatureSuiteInfoResponse {}
    impl Sealed for v1::JoseJwtSignWithProviderResponse {}
    impl Sealed for v1::JoseJweDeriveKeyResponse {}
    impl Sealed for v1::JoseJweEncryptWithProviderResponse {}
    impl Sealed for v1::JoseJweDecryptWithProviderResponse {}
    impl Sealed for v1::JoseContractInfoResponse {}
    impl Sealed for v1::JoseJwtRegisteredClaims {}
    impl Sealed for v1::JoseJwtAudience {}
    impl Sealed for v1::JoseJwtClaimsParseRequest {}
    impl Sealed for v1::JoseJwtClaimsParseResult {}
    impl Sealed for v1::JoseJwtClaimsParseResponse {}
    impl Sealed for v1::JoseJwkThumbprintSha256Request {}
    impl Sealed for v1::JoseJwkThumbprintAkpMembers {}
    impl Sealed for v1::JoseJwkThumbprintEcMembers {}
    impl Sealed for v1::JoseJwkThumbprintOkpMembers {}
    impl Sealed for v1::JoseJwkThumbprintRsaMembers {}
    impl Sealed for v1::JoseJwkThumbprintOctMembers {}
    impl Sealed for v1::JoseJwkThumbprintSha256Result {}
    impl Sealed for v1::JoseJwkThumbprintSha256Response {}
}

/// Generated JOSE messages with protobuf, ProtoJSON and drop cleanup support.
pub trait JoseMessage: sealed::Sealed {}

impl<T> JoseMessage for T where T: sealed::Sealed {}

/// Current native function ABI.
pub const NATIVE_ABI_VERSION: u32 = 1;

/// Schema-defined compact bytes.
pub const COMPACT_BYTES: usize = 1048576;
/// Schema-defined proto json bytes.
pub const PROTO_JSON_BYTES: usize = 1572864;
/// Schema-defined response overhead bytes.
pub const RESPONSE_OVERHEAD_BYTES: usize = 32;
/// Schema-defined jwk thumbprint member bytes.
pub const JWK_THUMBPRINT_MEMBER_BYTES: usize = 8192;
/// Schema-defined proto recursion depth.
pub const PROTO_RECURSION_DEPTH: u32 = 64;
/// Schema-defined temporal skew seconds.
pub const TEMPORAL_SKEW_SECONDS: u64 = 300;
/// Schema-defined default temporal skew seconds.
pub const DEFAULT_TEMPORAL_SKEW_SECONDS: u64 = 60;
/// Schema-defined x509 header certificates.
pub const X509_HEADER_CERTIFICATES: usize = 8;
/// Schema-defined x509 header certificate bytes.
pub const X509_HEADER_CERTIFICATE_BYTES: usize = 16384;
/// Schema-defined x509 header chain bytes.
pub const X509_HEADER_CHAIN_BYTES: usize = 65536;
/// Schema-defined x509 header text bytes.
pub const X509_HEADER_TEXT_BYTES: usize = 1024;
/// Schema-defined accepted type values.
pub const ACCEPTED_TYPE_VALUES: usize = 32;

/// Returns the branch assigned by the schema's reason family.
#[must_use]
pub const fn error_branch(reason: JoseErrorReason) -> Option<JoseErrorBranch> {
    match reason {
        JoseErrorReason::JOSE_ERROR_REASON_JWS_INVALID_PAYLOAD_UTF8 => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWS_BAD_PAYLOAD_BASE64 => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWS_BAD_HEADER_BASE64 => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWS_BAD_HEADER_UTF8 => Some(JoseErrorBranch::Primitive),
        JoseErrorReason::JOSE_ERROR_REASON_JWS_HEADER_MISMATCH => Some(JoseErrorBranch::Primitive),
        JoseErrorReason::JOSE_ERROR_REASON_JWS_BAD_SIGNATURE_BASE64 => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWS_BAD_RAW_SIGNATURE => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWS_INVALID_SIGNATURE => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWS_SIGN_FAILED => Some(JoseErrorBranch::Primitive),
        JoseErrorReason::JOSE_ERROR_REASON_JWS_BAD_DER_SIGNATURE => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWS_TRANSPORT_MISSING_POLICY => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWS_TRANSPORT_INVALID_CHARACTER_POLICY => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWS_TRANSPORT_MISSING_BUDGET => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWS_TRANSPORT_MISSING_MEMBER => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWS_TRANSPORT_INPUT_TOO_LARGE => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWS_TRANSPORT_OUTPUT_TOO_LARGE => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWS_TRANSPORT_EMPTY_MEMBER => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWS_TRANSPORT_INVALID_CHARACTERS => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWS_TRANSPORT_LENGTH_OVERFLOW => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWS_TRANSPORT_INVALID_FRAMING => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWE_INVALID_HEADER => Some(JoseErrorBranch::Primitive),
        JoseErrorReason::JOSE_ERROR_REASON_JWE_UNSUPPORTED_KEY_MANAGEMENT_ALGORITHM => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWE_UNSUPPORTED_CONTENT_ENCRYPTION_ALGORITHM => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWE_MISSING_REQUIRED_HEADER_PARAMETER => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWE_HEADER_POLICY_MISMATCH => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWE_KID_POLICY_MISMATCH => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWE_APU_POLICY_MISMATCH => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWE_APV_POLICY_MISMATCH => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWE_UNSUPPORTED_COMPRESSION_ALGORITHM => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWE_INVALID_ENCRYPTED_KEY => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWE_INVALID_CONTENT_ENCRYPTION_KEY => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWE_INVALID_CONTENT_CIPHER_INPUT => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWE_DECRYPT_FAILED => Some(JoseErrorBranch::Primitive),
        JoseErrorReason::JOSE_ERROR_REASON_JWE_ENCRYPT_FAILED => Some(JoseErrorBranch::Primitive),
        JoseErrorReason::JOSE_ERROR_REASON_JWE_INVALID_KEY_AGREEMENT_KEY => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWE_INVALID_SHARED_SECRET => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWE_INVALID_PAYLOAD_JSON => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWE_COMPRESSION_FAILED => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWE_DECOMPRESSION_FAILED => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWE_DECOMPRESSED_PLAINTEXT_TOO_LARGE => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWT_INVALID_HEADER => Some(JoseErrorBranch::Primitive),
        JoseErrorReason::JOSE_ERROR_REASON_JWT_UNSUPPORTED_ALGORITHM => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWT_ALGORITHM_MISMATCH => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWT_MISSING_ALGORITHM => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWT_MISSING_PRIVATE_KEY => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWT_MISSING_PUBLIC_KEY => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWT_KID_POLICY_MISMATCH => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWT_PUBLIC_KEY_MISMATCH => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWT_INVALID_PUBLIC_KEY => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWT_INVALID_JWK => Some(JoseErrorBranch::Primitive),
        JoseErrorReason::JOSE_ERROR_REASON_JWT_INVALID_SIGNATURE => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWT_CRYPTO_FAILED => Some(JoseErrorBranch::Primitive),
        JoseErrorReason::JOSE_ERROR_REASON_JWT_INVALID_CLAIMS => Some(JoseErrorBranch::Primitive),
        JoseErrorReason::JOSE_ERROR_REASON_JWT_SERIALIZATION_FAILED => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWT_MISSING_REQUIRED_TEMPORAL_CLAIM => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWT_INVALID_TEMPORAL_CLAIM_VALUE => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWT_EXPIRED => Some(JoseErrorBranch::Primitive),
        JoseErrorReason::JOSE_ERROR_REASON_JWT_NOT_YET_VALID => Some(JoseErrorBranch::Primitive),
        JoseErrorReason::JOSE_ERROR_REASON_JWT_ISSUED_AT_IN_FUTURE => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWT_INVALID_VERIFICATION_TIME => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWT_INVALID_VERIFICATION_POLICY => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWT_SIGNING_KEY_MISMATCH => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWT_MISSING_REQUIRED_REGISTERED_CLAIM => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWT_INVALID_REGISTERED_CLAIM_VALUE => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWT_AUDIENCE_MISMATCH => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWT_ISSUER_MISMATCH => Some(JoseErrorBranch::Primitive),
        JoseErrorReason::JOSE_ERROR_REASON_JWT_SUBJECT_MISMATCH => Some(JoseErrorBranch::Primitive),
        JoseErrorReason::JOSE_ERROR_REASON_JWK_THUMBPRINT_MISSING_MEMBER => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWK_THUMBPRINT_INVALID_MEMBER_TYPE => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWK_THUMBPRINT_UNSUPPORTED_KEY_TYPE => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWK_THUMBPRINT_INVALID_JSON_OBJECT => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_JWK_THUMBPRINT_MEMBER_TOO_LARGE => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_COMMON_MALFORMED_PROTOBUF => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_COMMON_MALFORMED_JSON => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_COMMON_MISSING_OPERATION => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_COMMON_RESOURCE_LIMIT_EXCEEDED => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_COMMON_LENGTH_OVERFLOW => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_COMMON_INVALID_COMPACT => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_COMMON_INVALID_ENCODING => {
            Some(JoseErrorBranch::Primitive)
        }
        JoseErrorReason::JOSE_ERROR_REASON_PROVIDER_UNAVAILABLE => Some(JoseErrorBranch::Provider),
        JoseErrorReason::JOSE_ERROR_REASON_PROVIDER_UNSUPPORTED => Some(JoseErrorBranch::Provider),
        JoseErrorReason::JOSE_ERROR_REASON_PROVIDER_RANDOMNESS_UNAVAILABLE => {
            Some(JoseErrorBranch::Provider)
        }
        JoseErrorReason::JOSE_ERROR_REASON_BACKEND_INTERNAL => Some(JoseErrorBranch::Backend),
        JoseErrorReason::JOSE_ERROR_REASON_BACKEND_JSON_SERIALIZATION => {
            Some(JoseErrorBranch::Backend)
        }
        JoseErrorReason::JOSE_ERROR_REASON_BACKEND_KEY_DERIVATION_FAILED => {
            Some(JoseErrorBranch::Backend)
        }
        JoseErrorReason::JOSE_ERROR_REASON_BACKEND_JWK_THUMBPRINT_SERIALIZATION => {
            Some(JoseErrorBranch::Backend)
        }
        JoseErrorReason::JOSE_ERROR_REASON_BACKEND_JWK_THUMBPRINT_ALLOCATION => {
            Some(JoseErrorBranch::Backend)
        }
        JoseErrorReason::JOSE_ERROR_REASON_BACKEND_JWS_TRANSPORT_ALLOCATION => {
            Some(JoseErrorBranch::Backend)
        }
        JoseErrorReason::Unspecified => None,
    }
}
