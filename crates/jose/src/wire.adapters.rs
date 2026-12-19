// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

type JoseErrorSignature = fn(JoseWireError) -> JoseError;
const _: JoseErrorSignature = self::jose_error;
type JoseErrorBytesSignature = fn(JoseWireError) -> Zeroizing<Vec<u8>>;
const _: JoseErrorBytesSignature = self::jose_error_bytes;
