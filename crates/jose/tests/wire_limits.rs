// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoJSON admission enforces the equivalent binary message budget.

#![cfg(feature = "wire")]

use reallyme_jose::api::contract::{JoseCompactResult, JoseErrorReason};
use reallyme_jose::wire::{
    decode_json, encode_json, encode_protobuf, JoseWireResult, MAX_JOSE_PROTO_JSON_BYTES,
    MAX_JOSE_PROTO_MESSAGE_BYTES,
};

#[test]
#[allow(clippy::unwrap_used)]
fn json_budget_cannot_override_binary_budget() -> JoseWireResult<()> {
    // Measure the tag and varint at the limit instead of duplicating the
    // schema field number and protobuf length encoding in the fixture.
    let probe = JoseCompactResult::default().with_compact("x".repeat(MAX_JOSE_PROTO_MESSAGE_BYTES));
    let overhead = encode_protobuf(&probe)
        .len()
        .checked_sub(MAX_JOSE_PROTO_MESSAGE_BYTES)
        .unwrap();
    let payload_len = MAX_JOSE_PROTO_MESSAGE_BYTES.checked_sub(overhead).unwrap();
    let mut payload = "x".repeat(payload_len);
    let message = JoseCompactResult::default().with_compact(payload.as_str());
    assert_eq!(
        encode_protobuf(&message).len(),
        MAX_JOSE_PROTO_MESSAGE_BYTES
    );
    let accepted = decode_json::<JoseCompactResult>(&encode_json(&message)?)?;
    assert_eq!(accepted.compact.as_str(), payload);

    payload.push('x');
    let message = JoseCompactResult::default().with_compact(payload);
    let json = encode_json(&message)?;
    assert!(json.len() < MAX_JOSE_PROTO_JSON_BYTES);
    assert!(matches!(decode_json::<JoseCompactResult>(&json),
        Err(error) if error.reason() == JoseErrorReason::JOSE_ERROR_REASON_COMMON_RESOURCE_LIMIT_EXCEEDED));
    Ok(())
}
