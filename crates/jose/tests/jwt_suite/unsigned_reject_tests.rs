#![allow(missing_docs, clippy::expect_used, clippy::unwrap_used)]
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_jose::jwt::{
    decode_unsigned_jwt, encode_unsigned_jwt, JwtError, RegisteredClaims, MAX_COMPACT_JWT_BYTES,
};

#[test]
fn reject_unsigned_jwt_with_invalid_registered_claim_shapes() {
    for claims in [
        serde_json::json!({"exp": -5}),
        serde_json::json!({"iat": 0}),
        serde_json::json!({"aud": []}),
        serde_json::json!({"aud": ["valid", 5]}),
        serde_json::json!({"aud": ["valid", ""]}),
        serde_json::json!({"aud": ""}),
        serde_json::json!({"aud": {"value": "valid"}}),
        serde_json::json!({"iss": null}),
        serde_json::json!({"sub": ""}),
        serde_json::json!({"jti": false}),
        serde_json::json!({"nbf": 0}),
    ] {
        assert!(matches!(
            encode_unsigned_jwt(&claims),
            Err(JwtError::InvalidClaims)
        ));
    }
}

#[test]
fn reject_two_part_jwt() {
    let jwt = "header.payload";
    let res: Result<RegisteredClaims, _> = decode_unsigned_jwt(jwt);
    assert!(res.is_err());
}

#[test]
fn reject_four_part_jwt() {
    let jwt = "a.b.c.d";
    let res: Result<RegisteredClaims, _> = decode_unsigned_jwt(jwt);
    assert!(res.is_err());
}

#[test]
fn reject_unsigned_with_alg_not_none() {
    let jwt = format!(
        "{}.{}.",
        bytes_to_base64url(br#"{"alg":"ES256","typ":"JWT"}"#),
        bytes_to_base64url(br#"{}"#),
    );

    let res: Result<RegisteredClaims, _> = decode_unsigned_jwt(&jwt);
    assert!(res.is_err());
}

#[test]
fn reject_unsigned_with_typ_not_jwt() {
    let jwt = format!(
        "{}.{}.",
        bytes_to_base64url(br#"{"alg":"none","typ":"JWS"}"#),
        bytes_to_base64url(br#"{}"#),
    );

    let res: Result<RegisteredClaims, _> = decode_unsigned_jwt(&jwt);
    assert!(res.is_err());
}

#[test]
fn reject_unsigned_with_duplicate_header_member() {
    let jwt = format!(
        "{}.{}.",
        bytes_to_base64url(br#"{"alg":"ES256","alg":"none","typ":"JWT"}"#),
        bytes_to_base64url(br#"{}"#),
    );

    let res: Result<RegisteredClaims, _> = decode_unsigned_jwt(&jwt);

    assert!(matches!(res, Err(JwtError::InvalidJwtFormat)));
}

#[test]
fn reject_unsigned_with_invalid_ignored_header_content() {
    for header in [
        br#"{"alg":"none","typ":"JWT","ignored":"\ud800"}"#.as_slice(),
        b"{\"alg\":\"none\",\"typ\":\"JWT\",\"ignored\":\"\xff\"}".as_slice(),
        br#"{"alg":"none","typ":"JWT","ignored":{"x":1,"x":2}}"#.as_slice(),
    ] {
        let jwt = format!("{}.e30.", bytes_to_base64url(header));
        assert!(matches!(
            decode_unsigned_jwt::<serde_json::Value>(&jwt),
            Err(JwtError::InvalidJwtFormat)
        ));
    }
}

#[test]
fn reject_unsigned_with_critical_header_parameter() {
    let jwt = format!(
        "{}.{}.",
        bytes_to_base64url(br#"{"alg":"none","typ":"JWT","crit":["exp"]}"#),
        bytes_to_base64url(br#"{}"#),
    );

    let res: Result<RegisteredClaims, _> = decode_unsigned_jwt(&jwt);

    assert!(matches!(res, Err(JwtError::InvalidJwtFormat)));
}

#[test]
fn reject_unsigned_with_duplicate_claim_member() {
    let jwt = format!(
        "{}.{}.",
        bytes_to_base64url(br#"{"alg":"none","typ":"JWT"}"#),
        bytes_to_base64url(br#"{"sub":"alice","sub":"bob"}"#),
    );

    let res: Result<RegisteredClaims, _> = decode_unsigned_jwt(&jwt);

    assert!(matches!(res, Err(JwtError::InvalidJwtFormat)));
}

#[test]
fn reject_invalid_base64url_segment() {
    let jwt = "!!!.e30.";
    let res: Result<RegisteredClaims, _> = decode_unsigned_jwt(jwt);
    assert!(res.is_err());
}

#[test]
fn reject_unsigned_jwt_over_size_limit() {
    let len = MAX_COMPACT_JWT_BYTES.checked_add(1).unwrap();
    let jwt = "a".repeat(len);

    let res: Result<RegisteredClaims, _> = decode_unsigned_jwt(&jwt);

    assert!(matches!(res, Err(JwtError::InputTooLarge)));
}

#[test]
fn reject_unsigned_jwt_encoding_over_size_limit() {
    let claims = serde_json::json!({"data": "a".repeat(800_000)});

    let err = encode_unsigned_jwt(&claims).unwrap_err();

    assert!(matches!(err, JwtError::InputTooLarge));
}

#[test]
fn reject_unsigned_jwt_with_non_object_payload() {
    let header = bytes_to_base64url(br#"{"alg":"none","typ":"JWT"}"#);
    for payload in [
        b"null".as_slice(),
        b"42",
        b"true",
        br#""hello""#,
        b"[1,2,3]",
        b"   [1]",
    ] {
        let jwt = format!("{header}.{}.", bytes_to_base64url(payload));
        assert!(matches!(
            decode_unsigned_jwt::<serde_json::Value>(&jwt),
            Err(JwtError::InvalidJwtFormat)
        ));
        assert!(matches!(
            reallyme_jose::jwt::decode_unsigned_jwt_claims_json(&jwt),
            Err(JwtError::InvalidJwtFormat)
        ));
    }
}

#[test]
fn reject_unsigned_jwt_with_content_type_header() {
    let jwt = format!(
        "{}.{}.",
        bytes_to_base64url(br#"{"alg":"none","typ":"JWT","cty":"JWT"}"#),
        bytes_to_base64url(br#"{"sub":"alice"}"#),
    );
    assert!(matches!(
        decode_unsigned_jwt::<serde_json::Value>(&jwt),
        Err(JwtError::InvalidJwtFormat)
    ));
}
