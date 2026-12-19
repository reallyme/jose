// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

type SignEddsaJwsSignature = fn(&[u8], &str) -> Result<String, JwsEddsaError>;
const _: SignEddsaJwsSignature = self::sign_eddsa_jws;
type VerifyEddsaJwsSignature = fn(&str, &[u8]) -> Result<(), JwsEddsaError>;
const _: VerifyEddsaJwsSignature = self::verify_eddsa_jws;
type VerifyEddsaJwsAndDecodePayloadSignature =
    fn(&str, &[u8]) -> Result<Zeroizing<Vec<u8>>, JwsEddsaError>;
const _: VerifyEddsaJwsAndDecodePayloadSignature = self::verify_eddsa_jws_and_decode_payload;
type VerifyEddsaJwsAndDecodeAuthenticatedPartsSignature =
    fn(&str, &[u8]) -> Result<crate::jws::AuthenticatedCompactJws, JwsEddsaError>;
const _: VerifyEddsaJwsAndDecodeAuthenticatedPartsSignature =
    self::verify_eddsa_jws_and_decode_authenticated_parts;
