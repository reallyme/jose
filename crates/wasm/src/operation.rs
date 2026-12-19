// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Canonical generated-operation adapter for the TypeScript package.

use js_sys::Uint8Array;
use reallyme_crypto::csprng::OsSecureRandom;
use reallyme_jose::api::contract::{
    jose_error, jose_operation_response, JoseError, JoseErrorReason, JoseOperationContractVersion,
    JoseOperationResponse, JosePrimitiveError,
};
use reallyme_jose::wire::{
    encode_protobuf, execute_operation_json_v1, execute_operation_v1, MAX_JOSE_PROTO_JSON_BYTES,
    MAX_JOSE_PROTO_MESSAGE_BYTES,
};
use wasm_bindgen::prelude::wasm_bindgen;
use zeroize::Zeroizing;

#[wasm_bindgen(js_name = executeOperation)]
/// Execute one binary `JoseOperationRequest` and return a binary response.
#[must_use]
pub fn execute_operation(request: &Uint8Array) -> Uint8Array {
    let response = match bounded_request(request, MAX_JOSE_PROTO_MESSAGE_BYTES) {
        BoundedRequest::Bytes(bytes) => {
            let mut random = OsSecureRandom;
            execute_operation_v1(bytes.as_slice(), &mut random)
        }
        BoundedRequest::Oversized => resource_limit_response(),
    };
    Uint8Array::from(response.as_slice())
}

#[wasm_bindgen(js_name = executeOperationJson)]
/// Execute one generated ProtoJSON request and return a binary response.
#[must_use]
pub fn execute_operation_json(request: &Uint8Array) -> Uint8Array {
    let response = match bounded_request(request, MAX_JOSE_PROTO_JSON_BYTES) {
        BoundedRequest::Bytes(bytes) => {
            let mut random = OsSecureRandom;
            execute_operation_json_v1(bytes.as_slice(), &mut random)
        }
        BoundedRequest::Oversized => resource_limit_response(),
    };
    Uint8Array::from(response.as_slice())
}

enum BoundedRequest {
    Bytes(Zeroizing<Vec<u8>>),
    Oversized,
}

fn bounded_request(request: &Uint8Array, maximum: usize) -> BoundedRequest {
    let Ok(request_length) = usize::try_from(request.length()) else {
        return BoundedRequest::Oversized;
    };
    if request_length > maximum {
        return BoundedRequest::Oversized;
    }
    let Ok(bounded_u32) = u32::try_from(request_length) else {
        return BoundedRequest::Oversized;
    };
    // Slice to the already-validated length before copying so a hostile
    // Uint8Array subclass or resizable buffer cannot exceed the checked bound.
    let view = request.subarray(0, bounded_u32);
    if view.length() != bounded_u32 {
        return BoundedRequest::Oversized;
    }
    let mut bytes = Zeroizing::new(vec![0_u8; request_length]);
    view.copy_to(&mut bytes);
    BoundedRequest::Bytes(bytes)
}

fn resource_limit_response() -> Zeroizing<Vec<u8>> {
    let error = JoseError::default().with_error(jose_error::Error::Primitive(Box::new(
        JosePrimitiveError::default().with_reason(JoseErrorReason::CommonResourceLimitExceeded),
    )));
    let response = JoseOperationResponse::default()
        .with_contract_version(JoseOperationContractVersion::V2)
        .with_response(jose_operation_response::Response::BoundaryError(Box::new(
            error,
        )));
    encode_protobuf(&response)
}
