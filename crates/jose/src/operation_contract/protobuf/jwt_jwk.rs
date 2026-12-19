// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Hardened generated-boundary JWK JSON conversion for JWT operations.

use reallyme_crypto::jwk::{AkpJwk, EcJwk, OkpJwk};
use reallyme_jose_proto::generated::proto::reallyme::jose::v1::JoseErrorReason;
use serde_json::Value as JsonValue;
use zeroize::Zeroize;

use crate::jwt::reject_duplicate_object_members;
use crate::jwt::strict_json::parse_sensitive_json;
use crate::wire::{JoseWireError, JoseWireResult};
use crate::Jwk;

#[derive(Clone, Copy)]
pub(super) enum JwkOperation {
    Sign,
    Verify,
}

pub(super) struct SensitiveJwk(Jwk);

impl core::ops::Deref for SensitiveJwk {
    type Target = Jwk;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for SensitiveJwk {
    fn drop(&mut self) {
        zeroize_jwk(&mut self.0);
    }
}

pub(super) fn jwk_from_json(bytes: &[u8], operation: JwkOperation) -> JoseWireResult<SensitiveJwk> {
    reject_duplicate_object_members(bytes).map_err(|_| invalid_jwk_error())?;
    let mut value = parse_sensitive_json(bytes).map_err(|_| invalid_jwk_error())?;
    validate_jwk_operation(&value, operation)?;
    let object = value.as_object_mut().ok_or_else(invalid_jwk_error)?;
    jwk_from_object(object)
}

struct WipeString(String);

impl WipeString {
    fn as_str(&self) -> &str {
        &self.0
    }

    fn into_string(mut self) -> String {
        core::mem::take(&mut self.0)
    }
}

impl Drop for WipeString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

const PRIVATE_JWK_MEMBER_NAMES: &[&str] = &[
    "d",
    "p",
    "q",
    "dp",
    "dq",
    "qi",
    "oth",
    "k",
    "priv",
    "privateKey",
    "secretKey",
];

fn jwk_from_object(
    object: &mut serde_json::Map<String, JsonValue>,
) -> JoseWireResult<SensitiveJwk> {
    if PRIVATE_JWK_MEMBER_NAMES
        .iter()
        .any(|member| object.contains_key(*member))
    {
        return Err(invalid_jwk_error());
    }

    let kty = take_required_jwk_string(object, "kty")?;
    match kty.as_str() {
        "EC" => ec_jwk_from_object(kty, object),
        "OKP" => okp_jwk_from_object(kty, object),
        "AKP" => akp_jwk_from_object(kty, object),
        _ => Err(invalid_jwk_error()),
    }
}

fn ec_jwk_from_object(
    kty: WipeString,
    object: &mut serde_json::Map<String, JsonValue>,
) -> JoseWireResult<SensitiveJwk> {
    let crv = take_required_jwk_string(object, "crv")?;
    let x = take_required_jwk_string(object, "x")?;
    let y = take_required_jwk_string(object, "y")?;
    let alg = take_optional_jwk_string(object, "alg")?;
    let use_ = take_optional_jwk_string(object, "use")?;
    let kid = take_optional_jwk_string(object, "kid")?;
    Ok(SensitiveJwk(Jwk::Ec(EcJwk {
        kty: kty.into_string(),
        crv: crv.into_string(),
        x: x.into_string(),
        y: y.into_string(),
        alg: alg.map(WipeString::into_string),
        use_: use_.map(WipeString::into_string),
        kid: kid.map(WipeString::into_string),
    })))
}

fn okp_jwk_from_object(
    kty: WipeString,
    object: &mut serde_json::Map<String, JsonValue>,
) -> JoseWireResult<SensitiveJwk> {
    let crv = take_required_jwk_string(object, "crv")?;
    let x = take_required_jwk_string(object, "x")?;
    let alg = take_optional_jwk_string(object, "alg")?;
    let use_ = take_optional_jwk_string(object, "use")?;
    let kid = take_optional_jwk_string(object, "kid")?;
    Ok(SensitiveJwk(Jwk::Okp(OkpJwk {
        kty: kty.into_string(),
        crv: crv.into_string(),
        x: x.into_string(),
        alg: alg.map(WipeString::into_string),
        use_: use_.map(WipeString::into_string),
        kid: kid.map(WipeString::into_string),
    })))
}

fn akp_jwk_from_object(
    kty: WipeString,
    object: &mut serde_json::Map<String, JsonValue>,
) -> JoseWireResult<SensitiveJwk> {
    let alg = take_required_jwk_string(object, "alg")?;
    let public_key = take_required_jwk_string(object, "pub")?;
    let use_ = take_optional_jwk_string(object, "use")?;
    let kid = take_optional_jwk_string(object, "kid")?;
    Ok(SensitiveJwk(Jwk::Akp(AkpJwk {
        kty: kty.into_string(),
        alg: alg.into_string(),
        public_key: public_key.into_string(),
        use_: use_.map(WipeString::into_string),
        kid: kid.map(WipeString::into_string),
    })))
}

fn take_required_jwk_string(
    object: &mut serde_json::Map<String, JsonValue>,
    member: &str,
) -> JoseWireResult<WipeString> {
    take_optional_jwk_string(object, member)?.ok_or_else(invalid_jwk_error)
}

fn take_optional_jwk_string(
    object: &mut serde_json::Map<String, JsonValue>,
    member: &str,
) -> JoseWireResult<Option<WipeString>> {
    match object.get_mut(member) {
        None => Ok(None),
        Some(JsonValue::String(value)) => Ok(Some(WipeString(core::mem::take(value)))),
        Some(_) => Err(invalid_jwk_error()),
    }
}

const fn invalid_jwk_error() -> JoseWireError {
    JoseWireError::primitive_internal(JoseErrorReason::JOSE_ERROR_REASON_JWT_INVALID_JWK)
}

fn validate_jwk_operation(value: &JsonValue, operation: JwkOperation) -> JoseWireResult<()> {
    let object = value.as_object().ok_or(invalid_jwk_error())?;
    if object
        .get("use")
        .is_some_and(|value| value.as_str() != Some("sig"))
    {
        return Err(JoseWireError::primitive_internal(
            JoseErrorReason::JOSE_ERROR_REASON_JWT_ALGORITHM_MISMATCH,
        ));
    }
    let Some(key_ops) = object.get("key_ops") else {
        return Ok(());
    };
    let key_ops = key_ops.as_array().ok_or(invalid_jwk_error())?;
    let required = match operation {
        JwkOperation::Sign => "sign",
        JwkOperation::Verify => "verify",
    };
    // RFC 7517 §4.3 prohibits duplicate operations, even when the
    // repeated operation is unrelated to the requested use. Each preceding
    // entry is distinct and recognized, bounding this scan by the vocabulary.
    for (index, entry) in key_ops.iter().enumerate() {
        if key_ops.iter().take(index).any(|previous| previous == entry) {
            return Err(invalid_jwk_error());
        }
        if entry.as_str().is_none_or(|name| {
            ![
                "sign",
                "verify",
                "encrypt",
                "decrypt",
                "wrapKey",
                "unwrapKey",
                "deriveKey",
                "deriveBits",
            ]
            .contains(&name)
        }) {
            return Err(JoseWireError::primitive_internal(
                JoseErrorReason::JOSE_ERROR_REASON_JWT_ALGORITHM_MISMATCH,
            ));
        }
    }
    if !key_ops.iter().any(|value| value.as_str() == Some(required)) {
        return Err(JoseWireError::primitive_internal(
            JoseErrorReason::JOSE_ERROR_REASON_JWT_ALGORITHM_MISMATCH,
        ));
    }
    Ok(())
}

fn zeroize_jwk(jwk: &mut Jwk) {
    match jwk {
        Jwk::Ec(value) => {
            value.kty.zeroize();
            value.crv.zeroize();
            value.x.zeroize();
            value.y.zeroize();
            value.alg.zeroize();
            value.use_.zeroize();
            value.kid.zeroize();
        }
        Jwk::Okp(value) => {
            value.kty.zeroize();
            value.crv.zeroize();
            value.x.zeroize();
            value.alg.zeroize();
            value.use_.zeroize();
            value.kid.zeroize();
        }
        Jwk::Akp(value) => {
            value.kty.zeroize();
            value.alg.zeroize();
            value.public_key.zeroize();
            value.use_.zeroize();
            value.kid.zeroize();
        }
    }
}

#[cfg(test)]
#[path = "jwt_jwk_tests.rs"]
mod tests;
