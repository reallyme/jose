// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

type DecodeVerifyJwtClaimsJsonSignatureOnlyWithHeaderValidationSignature =
    fn(&str, &Jwk, &[u8], &JwtHeaderValidationOptions<'_>) -> Result<Zeroizing<Vec<u8>>, JwtError>;
const _: DecodeVerifyJwtClaimsJsonSignatureOnlyWithHeaderValidationSignature =
    self::decode_verify_jwt_claims_json_signature_only_with_header_validation;
type DecodeVerifyJwtClaimsJsonWithClaimsValidationAndHeaderValidationSignature =
    fn(
        &str,
        &Jwk,
        &[u8],
        u64,
        JwtClaimsValidationPolicy<'_>,
        &JwtHeaderValidationOptions<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, JwtError>;
const _: DecodeVerifyJwtClaimsJsonWithClaimsValidationAndHeaderValidationSignature =
    self::decode_verify_jwt_claims_json_with_claims_validation_and_header_validation;
