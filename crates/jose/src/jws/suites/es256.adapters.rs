// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

type SignEs256JwsSignature = fn(&[u8], &str) -> Result<String, JwsEs256Error>;
const _: SignEs256JwsSignature = self::sign_es256_jws;
type VerifyEs256JwsSignature = fn(&str, &[u8]) -> Result<(), JwsEs256Error>;
const _: VerifyEs256JwsSignature = self::verify_es256_jws;
type VerifyEs256JwsAndDecodePayloadSignature =
    fn(&str, &[u8]) -> Result<Zeroizing<Vec<u8>>, JwsEs256Error>;
const _: VerifyEs256JwsAndDecodePayloadSignature = self::verify_es256_jws_and_decode_payload;
type VerifyEs256JwsAndDecodeAuthenticatedPartsSignature =
    fn(&str, &[u8]) -> Result<crate::jws::AuthenticatedCompactJws, JwsEs256Error>;
const _: VerifyEs256JwsAndDecodeAuthenticatedPartsSignature =
    self::verify_es256_jws_and_decode_authenticated_parts;
type SignP256JosePrehashSignature =
    fn(&[u8], &[u8]) -> Result<[u8; ES256_JOSE_SIGNATURE_LEN], JwsEs256Error>;
const _: SignP256JosePrehashSignature = self::sign_p256_jose_prehash;
type VerifyP256JosePrehashSignature = fn(&[u8], &[u8], &[u8]) -> Result<(), JwsEs256Error>;
const _: VerifyP256JosePrehashSignature = self::verify_p256_jose_prehash;
