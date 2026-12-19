// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

use crate::JoseOwnedResponse;
use jni::{
    objects::{JByteArray, JObject},
    sys::{jbyteArray, jint, jlong},
    EnvUnowned,
};

const _: extern "C" fn() -> u32 = crate::operation::rm_jose_abi_version;
const _: extern "C" fn() -> usize = crate::operation::rm_jose_max_request_bytes;
const _: extern "C" fn() -> usize = crate::operation::rm_jose_max_json_request_bytes;
const _: extern "C" fn() -> usize = crate::operation::rm_jose_max_response_bytes;
const _: unsafe extern "C" fn(
    abi_version: u32,
    request_ptr: *const u8,
    request_len: usize,
    output_ptr: *mut u8,
    output_capacity: usize,
    len_out: *mut usize,
) -> i32 = crate::operation::rm_jose_execute_operation_v1;
const _: unsafe extern "C" fn(
    abi_version: u32,
    request_ptr: *const u8,
    request_len: usize,
    output_ptr: *mut u8,
    output_capacity: usize,
    len_out: *mut usize,
) -> i32 = crate::operation::rm_jose_execute_operation_json_v1;
const _: unsafe extern "C" fn(abi_version: u32, ptr: *mut u8, len: usize) -> i32 =
    crate::operation::rm_jose_zeroize_buffer;
const _: unsafe extern "C" fn(
    abi_version: u32,
    request: *const u8,
    request_len: usize,
    owner_out: *mut *mut JoseOwnedResponse,
) -> i32 = crate::owned_response::rm_jose_execute_owned_operation_v1;
const _: unsafe extern "C" fn(
    abi_version: u32,
    request: *const u8,
    request_len: usize,
    owner_out: *mut *mut JoseOwnedResponse,
) -> i32 = crate::owned_response::rm_jose_execute_owned_operation_json_v1;
const _: unsafe extern "C" fn(
    abi_version: u32,
    owner: *const JoseOwnedResponse,
    data_out: *mut *const u8,
    len_out: *mut usize,
) -> i32 = crate::owned_response::rm_jose_owned_response_view_v1;
const _: unsafe extern "C" fn(abi_version: u32, owner_slot: *mut *mut JoseOwnedResponse) -> i32 =
    crate::owned_response::rm_jose_owned_response_release_v1;
const _: extern "system" fn(_env: EnvUnowned<'_>, _receiver: JObject<'_>) -> jint =
    crate::kotlin::Java_me_really_jose_ReallyMeJoseNative_probeNative;
const _: extern "system" fn(_env: EnvUnowned<'_>, _receiver: JObject<'_>) -> jint =
    crate::kotlin::Java_me_really_jose_ReallyMeJoseNative_abiVersionNative;
const _: extern "system" fn(_env: EnvUnowned<'_>, _receiver: JObject<'_>) -> jlong =
    crate::kotlin::Java_me_really_jose_ReallyMeJoseNative_maxRequestBytesNative;
const _: extern "system" fn(_env: EnvUnowned<'_>, _receiver: JObject<'_>) -> jlong =
    crate::kotlin::Java_me_really_jose_ReallyMeJoseNative_maxJsonRequestBytesNative;
const _: extern "system" fn(_env: EnvUnowned<'_>, _receiver: JObject<'_>) -> jlong =
    crate::kotlin::Java_me_really_jose_ReallyMeJoseNative_maxResponseBytesNative;
const _: for<'local> extern "system" fn(
    env: EnvUnowned<'local>,
    _receiver: JObject<'local>,
    request: JByteArray<'local>,
) -> jbyteArray = crate::kotlin::Java_me_really_jose_ReallyMeJoseNative_executeOperationNative;
const _: for<'local> extern "system" fn(
    env: EnvUnowned<'local>,
    _receiver: JObject<'local>,
    request: JByteArray<'local>,
) -> jbyteArray = crate::kotlin::Java_me_really_jose_ReallyMeJoseNative_executeOperationJsonNative;
