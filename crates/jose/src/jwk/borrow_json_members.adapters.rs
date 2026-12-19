// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

type ThumbprintSha256FromJsonSignature =
    fn(&Value) -> Result<Zeroizing<[u8; 32]>, JwkThumbprintErrorReason>;
const _: ThumbprintSha256FromJsonSignature = self::thumbprint_sha256_from_json;
