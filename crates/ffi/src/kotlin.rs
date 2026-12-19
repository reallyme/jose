// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! JNI bridge for the typed Kotlin/JVM JOSE facade.
//!
//! JNI owns only managed-array conversion and typed transport failures. Every
//! request is executed through the frozen C ABI so JVM and Swift cannot drift
//! onto a second semantic path.

// JNI pointer use is confined to this adapter and reviewed at each call site.
#![allow(unsafe_code)]

use std::ptr;

use jni::objects::{JByteArray, JObject};
use jni::sys::{jbyteArray, jint, jlong};
use jni::{EnvUnowned, Outcome};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::guard::catch_boundary_unwind;
use crate::operation::{
    rm_jose_abi_version, rm_jose_max_json_request_bytes, rm_jose_max_request_bytes,
    rm_jose_max_response_bytes, JOSE_ABI_VERSION,
};
use crate::owned_response::{
    rm_jose_execute_owned_operation_json_v1, rm_jose_execute_owned_operation_v1,
    rm_jose_owned_response_release_v1, rm_jose_owned_response_view_v1, JoseOwnedResponse,
};
use crate::pointer::read_slice;
use crate::status::JoseFfiStatus;

type ExecuteFunction =
    unsafe extern "C" fn(u32, *const u8, usize, *mut *mut JoseOwnedResponse) -> i32;

/// Verifies that the loaded native image contains the expected JNI exports.
#[unsafe(no_mangle)]
pub const extern "system" fn Java_me_really_jose_ReallyMeJoseNative_probeNative(
    _env: EnvUnowned<'_>,
    _receiver: JObject<'_>,
) -> jint {
    1
}

/// Returns the exact C ABI version implemented by this native image.
#[unsafe(no_mangle)]
pub extern "system" fn Java_me_really_jose_ReallyMeJoseNative_abiVersionNative(
    _env: EnvUnowned<'_>,
    _receiver: JObject<'_>,
) -> jint {
    jint::try_from(rm_jose_abi_version()).unwrap_or(-1)
}

/// Returns the authoritative binary request limit.
#[unsafe(no_mangle)]
pub extern "system" fn Java_me_really_jose_ReallyMeJoseNative_maxRequestBytesNative(
    _env: EnvUnowned<'_>,
    _receiver: JObject<'_>,
) -> jlong {
    jlong::try_from(rm_jose_max_request_bytes()).unwrap_or(-1)
}

/// Returns the authoritative ProtoJSON request limit.
#[unsafe(no_mangle)]
pub extern "system" fn Java_me_really_jose_ReallyMeJoseNative_maxJsonRequestBytesNative(
    _env: EnvUnowned<'_>,
    _receiver: JObject<'_>,
) -> jlong {
    jlong::try_from(rm_jose_max_json_request_bytes()).unwrap_or(-1)
}

/// Returns the authoritative canonical response limit.
#[unsafe(no_mangle)]
pub extern "system" fn Java_me_really_jose_ReallyMeJoseNative_maxResponseBytesNative(
    _env: EnvUnowned<'_>,
    _receiver: JObject<'_>,
) -> jlong {
    jlong::try_from(rm_jose_max_response_bytes()).unwrap_or(-1)
}

/// Executes one binary protobuf operation request.
#[unsafe(no_mangle)]
pub extern "system" fn Java_me_really_jose_ReallyMeJoseNative_executeOperationNative<'local>(
    env: EnvUnowned<'local>,
    _receiver: JObject<'local>,
    request: JByteArray<'local>,
) -> jbyteArray {
    execute_operation(
        env,
        request,
        rm_jose_max_request_bytes(),
        rm_jose_execute_owned_operation_v1,
    )
}

/// Executes one generated ProtoJSON operation request.
#[unsafe(no_mangle)]
pub extern "system" fn Java_me_really_jose_ReallyMeJoseNative_executeOperationJsonNative<'local>(
    env: EnvUnowned<'local>,
    _receiver: JObject<'local>,
    request: JByteArray<'local>,
) -> jbyteArray {
    execute_operation(
        env,
        request,
        rm_jose_max_json_request_bytes(),
        rm_jose_execute_owned_operation_json_v1,
    )
}

fn execute_operation<'local>(
    mut env: EnvUnowned<'local>,
    request: JByteArray<'local>,
    maximum_request_bytes: usize,
    execute: ExecuteFunction,
) -> jbyteArray {
    let guarded_outcome = catch_boundary_unwind(|| {
        env.with_env(|env| -> jni::errors::Result<jbyteArray> {
            let request = match bounded_request(env, request, maximum_request_bytes)? {
                BoundedRequest::Bytes(bytes) => bytes,
                BoundedRequest::Oversized => {
                    let response = resource_limit_response();
                    return env
                        .byte_array_from_slice(response.as_slice())
                        .map(|array| array.into_raw());
                }
            };
            let response = match transfer_c_response(request.as_slice(), execute) {
                Ok(response) => response,
                Err(failure) => {
                    return throw_provider_failure(env, failure);
                }
            };
            let bytes = match response.as_bytes() {
                Ok(bytes) => bytes,
                Err(failure) => return throw_provider_failure(env, failure),
            };
            env.byte_array_from_slice(bytes)
                .map(|array| array.into_raw())
        })
    });
    match guarded_outcome {
        Ok(outcome) => match outcome.into_outcome() {
            Outcome::Ok(value) => value,
            Outcome::Err(_) | Outcome::Panic(_) => {
                throw_provider_failure_if_clear(&mut env);
                ptr::null_mut()
            }
        },
        Err(_) => {
            throw_provider_failure_if_clear(&mut env);
            ptr::null_mut()
        }
    }
}

enum BoundedRequest {
    Bytes(Zeroizing<Vec<u8>>),
    Oversized,
}

fn bounded_request<'local>(
    env: &mut jni::Env<'local>,
    request: JByteArray<'local>,
    maximum_request_bytes: usize,
) -> jni::errors::Result<BoundedRequest> {
    let request_len = match request.len(env) {
        Ok(value) => value,
        Err(_) => return throw_provider_failure(env, NativeProviderFailure),
    };
    if request_len > maximum_request_bytes {
        return Ok(BoundedRequest::Oversized);
    }
    match env.convert_byte_array(&request) {
        Ok(value) => Ok(BoundedRequest::Bytes(Zeroizing::new(value))),
        Err(_) => throw_provider_failure(env, NativeProviderFailure),
    }
}

fn resource_limit_response() -> Zeroizing<Vec<u8>> {
    use reallyme_jose::api::contract::{
        jose_error, jose_operation_response, JoseError, JoseErrorReason,
        JoseOperationContractVersion, JoseOperationResponse, JosePrimitiveError,
    };
    let error = JoseError::default().with_error(jose_error::Error::Primitive(Box::new(
        JosePrimitiveError::default().with_reason(JoseErrorReason::CommonResourceLimitExceeded),
    )));
    let response = JoseOperationResponse::default()
        .with_contract_version(JoseOperationContractVersion::V2)
        .with_response(jose_operation_response::Response::BoundaryError(Box::new(
            error,
        )));
    reallyme_jose::wire::encode_protobuf(&response)
}

// The slot is initialized before calling C, so even a failed transport that
// returned a live owner is cleaned up. Never cache a view beside its owner.
struct NativeOwnerSlot {
    owner: *mut JoseOwnedResponse,
}

impl NativeOwnerSlot {
    fn as_bytes(&self) -> Result<&[u8], NativeProviderFailure> {
        let mut data = ptr::null();
        let mut len = 0;
        // SAFETY: The live owner is immutable and the initialized output
        // slots are disjoint from each other and from the allocation.
        let status = unsafe {
            rm_jose_owned_response_view_v1(JOSE_ABI_VERSION, self.owner, &mut data, &mut len)
        };
        if status != JoseFfiStatus::Success.code()
            || data.is_null()
            || len == 0
            || len > rm_jose_max_response_bytes()
        {
            return Err(NativeProviderFailure);
        }
        // SAFETY: The C view covers len initialized bytes of this owner.
        // The returned borrow prevents release until the JVM copy ends.
        unsafe { read_slice(data, len) }.map_err(|_| NativeProviderFailure)
    }
}

impl Drop for NativeOwnerSlot {
    fn drop(&mut self) {
        // SAFETY: self owns the unique slot. All byte borrows ended before
        // this drop, and the slot remains valid through the release.
        unsafe { rm_jose_owned_response_release_v1(JOSE_ABI_VERSION, &mut self.owner) };
    }
}

fn transfer_c_response(
    request: &[u8],
    execute: ExecuteFunction,
) -> Result<NativeOwnerSlot, NativeProviderFailure> {
    let mut response = NativeOwnerSlot {
        owner: ptr::null_mut(),
    };
    // SAFETY: The request and initialized null slot are live and disjoint.
    let status = unsafe {
        execute(
            JOSE_ABI_VERSION,
            request.as_ptr(),
            request.len(),
            &mut response.owner,
        )
    };
    if status != JoseFfiStatus::Success.code() || response.owner.is_null() {
        return Err(NativeProviderFailure);
    }
    Ok(response)
}

#[derive(Debug, PartialEq, Eq, Error)]
#[error("native provider failure")]
struct NativeProviderFailure;

impl NativeProviderFailure {
    const fn exception_class(&self) -> &'static jni::strings::JNIStr {
        jni::jni_str!("me/really/jose/ReallyMeJoseException$NativeProviderFailure")
    }
}

fn throw_provider_failure_if_clear(env: &mut EnvUnowned<'_>) {
    let _outcome = env.with_env(|env| -> jni::errors::Result<()> {
        if !env.exception_check() {
            env.throw_new_void(NativeProviderFailure.exception_class())?;
        }
        Ok(())
    });
}

fn throw_provider_failure<T>(
    env: &mut jni::Env<'_>,
    failure: NativeProviderFailure,
) -> jni::errors::Result<T> {
    env.throw_new_void(failure.exception_class())?;
    Err(jni::errors::Error::JavaException)
}

#[cfg(test)]
#[path = "kotlin_tests.rs"]
mod kotlin_tests;
