// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

type DecodeOperationResponseV1Signature =
    fn(&[u8], JoseOperationKind) -> JoseWireResult<JoseOperationResponse>;
const _: DecodeOperationResponseV1Signature = self::decode_operation_response_v1;
