// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

type DecodeUnsignedJwtClaimsJsonSignature = fn(&str) -> Result<Zeroizing<Vec<u8>>, JwtError>;
const _: DecodeUnsignedJwtClaimsJsonSignature = self::decode_unsigned_jwt_claims_json;
