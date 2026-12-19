// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

/// Borrowed JWK text. Callers retain ownership and cleanup of all members,
/// including symmetric keys. No optional metadata enters canonical encoding.
pub enum JwkThumbprintMembers<'a> {
    /// Required members for `EC` key.
    Ec {
        /// Encoded `crv` member.
        crv: &'a str,
        /// Encoded `x` member.
        x: &'a str,
        /// Encoded `y` member.
        y: &'a str,
    },
    /// Required members for `OKP` key.
    Okp {
        /// Encoded `crv` member.
        crv: &'a str,
        /// Encoded `x` member.
        x: &'a str,
    },
    /// Required members for `RSA` key.
    Rsa {
        /// Encoded `e` member.
        e: &'a str,
        /// Encoded `n` member.
        n: &'a str,
    },
    /// Required members for `oct` key.
    Oct {
        /// Encoded `k` member.
        k: &'a str,
    },
    /// Required members for `AKP` key.
    Akp {
        /// Encoded `alg` member.
        alg: &'a str,
        /// Encoded `pub` member.
        public_key: &'a str,
    },
}
