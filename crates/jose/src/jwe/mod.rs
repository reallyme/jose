// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! JSON Web Encryption helpers.

mod compression;
pub(crate) mod decrypt;
mod derive_key;
pub(crate) mod encrypt;
mod error;
mod parse_compact;
mod validate_ephemeral_key;
mod validate_header;
mod validate_key_management;

pub use compression::MAX_DECOMPRESSED_JWE_BYTES;
pub use decrypt::{
    decrypt_compact_jwe_bytes, decrypt_compact_jwe_json, DirectJweKeyResolver,
    JweContentEncryptionKeyResolver,
};
pub use derive_key::derive_ecdh_es_content_encryption_key;
pub(crate) use derive_key::{derive_cek, PartyInfo};
pub use encrypt::{
    encrypt_compact_jwe_bytes, encrypt_compact_jwe_json, CompactJweEncryptRequest,
    DirectJweKeyEncryptor, JweContentEncryptionKeyEncryptor, P256EcdhEsJweKeyEncryptor,
    P256EcdhEsJweKeyResolver, PreparedJweEncryptionKey,
};
#[cfg(feature = "native")]
pub use encrypt::{
    P384EcdhEsJweKeyEncryptor, P384EcdhEsJweKeyResolver, P521EcdhEsJweKeyEncryptor,
    P521EcdhEsJweKeyResolver,
};
pub use error::JweError;
pub use parse_compact::MAX_COMPACT_JWE_BYTES;
pub use validate_header::{
    CompactJwePolicy, CompactJweProtectedHeader, JweCompressionAlgorithm,
    JweContentEncryptionAlgorithm, JweKeyManagementAlgorithm,
};
