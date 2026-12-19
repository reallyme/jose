// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

type DeriveEcdhEsContentEncryptionKeySignature =
    fn(&[u8], &CompactJweProtectedHeader) -> Result<Zeroizing<Vec<u8>>, JweError>;
const _: DeriveEcdhEsContentEncryptionKeySignature = self::derive_ecdh_es_content_encryption_key;
