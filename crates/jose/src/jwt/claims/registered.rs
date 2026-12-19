// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use super::super::datatype::{NumericDate, StringOrURI};
use super::deserialize_audience::{deserialize_audience, serialize_audience};

include!("registered.RegisteredClaims.rs");

impl core::fmt::Debug for RegisteredClaims {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("RegisteredClaims(<redacted>)")
    }
}

impl Drop for RegisteredClaims {
    fn drop(&mut self) {
        self.jti.zeroize();
        self.exp.zeroize();
        self.nbf.zeroize();
        self.iat.zeroize();
        // StringOrURI clears issuer, subject, and each audience on drop.
    }
}

impl zeroize::ZeroizeOnDrop for RegisteredClaims {}
