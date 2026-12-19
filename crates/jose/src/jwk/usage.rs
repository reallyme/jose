// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

pub(crate) const SIG: &str = "sig";
pub(crate) const KEY_OPS: &str = "key_ops";
pub(crate) const OPERATIONS: &[&str] = &[
    "sign",
    "verify",
    "encrypt",
    "decrypt",
    "wrapKey",
    "unwrapKey",
    "deriveKey",
    "deriveBits",
];
pub(crate) const SIGN: &str = "sign";
pub(crate) const VERIFY: &str = "verify";
