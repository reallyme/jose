// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

type ThumbprintSha256Signature =
    fn(
        &JwkThumbprintMembers<'_>,
    ) -> Result<Zeroizing<[u8; SHA256_DIGEST_BYTES]>, JwkThumbprintErrorReason>;
const _: ThumbprintSha256Signature = self::thumbprint_sha256;
