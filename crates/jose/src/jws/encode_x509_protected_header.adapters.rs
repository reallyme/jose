// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

type EncodeX509ProtectedHeaderSignature = fn(
    &JoseJwsEncodeX509ProtectedHeaderRequest,
) -> JoseWireResult<JoseJwsX509ProtectedHeaderResult>;
const _: EncodeX509ProtectedHeaderSignature = self::encode_x509_protected_header;
