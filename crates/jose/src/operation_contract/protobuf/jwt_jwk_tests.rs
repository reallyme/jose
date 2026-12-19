// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{jwk_from_json, JwkOperation};
use crate::api::contract::JoseErrorReason;

#[test]
fn declared_operations_are_distinct_and_authorize_the_caller() {
    let both = br#"{"kty":"OKP","crv":"Ed25519","x":"AQ","key_ops":["sign","verify"]}"#;
    for operation in [JwkOperation::Sign, JwkOperation::Verify] {
        assert!(jwk_from_json(both, operation).is_ok());
        for rejected in [
            &br#"{"kty":"OKP","crv":"Ed25519","x":"AQ","key_ops":["sign","verify","sign"]}"#[..],
            br#"{"kty":"OKP","crv":"Ed25519","x":"AQ","key_ops":["verify","sign","\u0076erify"]}"#,
            br#"{"kty":"OKP","crv":"Ed25519","x":"AQ","key_ops":"sign"}"#,
            br#"{"kty":"OKP","crv":"Ed25519","x":"AQ","kid":{"nested":["value"]}}"#,
            br#"{"kty":"OKP","crv":"Ed25519","x":"AQ","d":"private"}"#,
            br#"{"kty":"OKP","crv":"Ed25519","x":"AQ","x":"Ag"}"#,
        ] {
            assert!(matches!(jwk_from_json(rejected, operation),
                Err(error) if error.reason() == JoseErrorReason::JOSE_ERROR_REASON_JWT_INVALID_JWK));
        }
    }
}

#[test]
fn missing_permission_and_unknown_operations_remain_policy_failures() {
    for rejected in [
        &br#"{"kty":"OKP","crv":"Ed25519","x":"AQ","key_ops":["sign"]}"#[..],
        br#"{"kty":"OKP","crv":"Ed25519","x":"AQ","key_ops":["verify","unknown"]}"#,
        br#"{"kty":"OKP","crv":"Ed25519","x":"AQ","key_ops":[]}"#,
    ] {
        assert!(matches!(jwk_from_json(rejected, JwkOperation::Verify),
            Err(error) if error.reason() == JoseErrorReason::JOSE_ERROR_REASON_JWT_ALGORITHM_MISMATCH));
    }
}
