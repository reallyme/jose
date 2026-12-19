// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Canonical generated-operation adapter for the TypeScript package.

use js_sys::{Function, Object, Reflect, Symbol, Uint8Array};
use reallyme_crypto::csprng::OsSecureRandom;
use reallyme_jose::api::contract::{
    jose_error, jose_operation_response, JoseError, JoseErrorReason, JoseOperationContractVersion,
    JoseOperationResponse, JosePrimitiveError,
};
use reallyme_jose::wire::{
    encode_protobuf, execute_operation_json_v1, execute_operation_v1, MAX_JOSE_PROTO_JSON_BYTES,
    MAX_JOSE_PROTO_MESSAGE_BYTES,
};
use wasm_bindgen::prelude::{wasm_bindgen, JsValue};
use wasm_bindgen::JsCast;
use zeroize::Zeroizing;

#[wasm_bindgen(js_name = executeOperation)]
/// Execute one binary `JoseOperationRequest` and return a binary response.
#[must_use]
pub fn execute_operation(request: &Uint8Array) -> Uint8Array {
    let response = match read_bounded_request(request, MAX_JOSE_PROTO_MESSAGE_BYTES) {
        Ok(bytes) => {
            let mut random = OsSecureRandom;
            execute_operation_v1(bytes.as_slice(), &mut random)
        }
        Err(reason) => boundary_error_response(reason),
    };
    Uint8Array::from(response.as_slice())
}

#[wasm_bindgen(js_name = executeOperationJson)]
/// Execute one generated ProtoJSON request and return a binary response.
#[must_use]
pub fn execute_operation_json(request: &Uint8Array) -> Uint8Array {
    let response = match read_bounded_request(request, MAX_JOSE_PROTO_JSON_BYTES) {
        Ok(bytes) => {
            let mut random = OsSecureRandom;
            execute_operation_json_v1(bytes.as_slice(), &mut random)
        }
        Err(reason) => boundary_error_response(reason),
    };
    Uint8Array::from(response.as_slice())
}

fn read_bounded_request(
    request: &Uint8Array,
    maximum: usize,
) -> Result<Zeroizing<Vec<u8>>, JoseErrorReason> {
    let intrinsics = typed_array_intrinsics().ok_or(JoseErrorReason::CommonMalformedProtobuf)?;
    if !is_unshared_uint8_array(request, &intrinsics) {
        return Err(JoseErrorReason::CommonMalformedProtobuf);
    }
    let request_length = intrinsic_length(request, &intrinsics.length_getter)
        .ok_or(JoseErrorReason::CommonMalformedProtobuf)?;
    let bounded_length = usize::try_from(request_length)
        .map_err(|_| JoseErrorReason::CommonResourceLimitExceeded)?;
    if bounded_length > maximum {
        return Err(JoseErrorReason::CommonResourceLimitExceeded);
    }
    // Detached and out-of-bounds views also report zero length. Even an
    // empty request must pass the intrinsic set operation below.
    // Snapshot into a freshly allocated native Uint8Array of the validated
    // intrinsic length using the catching `Function::call2` binding to
    // `%TypedArray%.prototype.set`. This avoids both `js-sys`'s panicking
    // `copy_to` length assertion on `request` and uncaught JS exceptions that
    // would leak WASM externref table slots.
    let snapshot = Uint8Array::new_with_length(request_length);
    let copy_result =
        intrinsics
            .set_method
            .call2(snapshot.as_ref(), request.as_ref(), &JsValue::from(0_u32));
    if copy_result.is_err() {
        snapshot.fill(0, 0, request_length);
        return Err(JoseErrorReason::CommonMalformedProtobuf);
    }
    let mut bytes = Zeroizing::new(vec![0_u8; bounded_length]);
    snapshot.copy_to(&mut bytes);
    snapshot.fill(0, 0, request_length);
    if intrinsic_length(request, &intrinsics.length_getter) != Some(request_length) {
        return Err(JoseErrorReason::CommonMalformedProtobuf);
    }
    Ok(bytes)
}

struct TypedArrayIntrinsics {
    to_string_tag_getter: Function,
    length_getter: Function,
    buffer_getter: Function,
    byte_length_getter: Function,
    set_method: Function,
}

fn typed_array_intrinsics() -> Option<TypedArrayIntrinsics> {
    let empty = Uint8Array::new_with_length(0);
    let uint8_proto = Object::get_prototype_of(empty.as_ref());
    let typed_array_proto = Object::get_prototype_of(&uint8_proto);
    let to_string_tag_getter = getter(&typed_array_proto, Symbol::to_string_tag().as_ref())?;
    let length_getter = getter(&typed_array_proto, &JsValue::from_str("length"))?;
    let buffer_getter = getter(&typed_array_proto, &JsValue::from_str("buffer"))?;
    let empty_buffer = buffer_getter.call0(empty.as_ref()).ok()?;
    let buffer_proto = Object::get_prototype_of(&empty_buffer);
    let byte_length_getter = getter(&buffer_proto, &JsValue::from_str("byteLength"))?;
    let set_method = Reflect::get(&typed_array_proto, &JsValue::from_str("set"))
        .ok()?
        .dyn_into::<Function>()
        .ok()?;
    Some(TypedArrayIntrinsics {
        to_string_tag_getter,
        length_getter,
        buffer_getter,
        byte_length_getter,
        set_method,
    })
}

fn getter(prototype: &Object, key: &JsValue) -> Option<Function> {
    let descriptor = Object::get_own_property_descriptor(prototype, key);
    Reflect::get(&descriptor, &JsValue::from_str("get"))
        .ok()?
        .dyn_into::<Function>()
        .ok()
}

fn is_unshared_uint8_array(request: &Uint8Array, intrinsics: &TypedArrayIntrinsics) -> bool {
    let Ok(tag) = intrinsics.to_string_tag_getter.call0(request.as_ref()) else {
        return false;
    };
    if !Object::is(&tag, &JsValue::from_str("Uint8Array")) {
        return false;
    }
    let Ok(buffer) = intrinsics.buffer_getter.call0(request.as_ref()) else {
        return false;
    };
    // ArrayBuffer's getter checks the backing store even if a shared buffer
    // has a spoofed prototype. A concurrent writer could tear the snapshot.
    intrinsics.byte_length_getter.call0(&buffer).is_ok()
}

fn intrinsic_length(request: &Uint8Array, length_getter: &Function) -> Option<u32> {
    let value = length_getter.call0(request.as_ref()).ok()?;
    js_length_to_u32(&value)
}

fn js_length_to_u32(value: &JsValue) -> Option<u32> {
    let number = value.as_f64()?;
    if !number.is_finite() || number < 0.0 || number.fract() != 0.0 || number > f64::from(u32::MAX)
    {
        return None;
    }
    if number == 0.0 {
        return Some(0);
    }
    let bits = number.to_bits();
    let exponent = i32::try_from((bits >> 52) & 0x7ff)
        .ok()?
        .checked_sub(1023)?;
    if !(0..=31).contains(&exponent) {
        return None;
    }
    let shift = u32::try_from(exponent).ok()?;
    let mantissa = (bits & ((1_u64 << 52) - 1)) | (1_u64 << 52);
    let integer = mantissa >> 52_u32.checked_sub(shift)?;
    u32::try_from(integer).ok()
}

fn boundary_error_response(reason: JoseErrorReason) -> Zeroizing<Vec<u8>> {
    let error = JoseError::default().with_error(jose_error::Error::Primitive(Box::new(
        JosePrimitiveError::default().with_reason(reason),
    )));
    let response = JoseOperationResponse::default()
        .with_contract_version(JoseOperationContractVersion::V2)
        .with_response(jose_operation_response::Response::BoundaryError(Box::new(
            error,
        )));
    encode_protobuf(&response)
}
