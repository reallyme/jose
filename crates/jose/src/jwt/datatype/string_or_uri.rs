// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

include!("string_or_uri.StringOrURI.rs");

impl core::fmt::Debug for StringOrURI {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("StringOrURI(<redacted>)")
    }
}

impl Drop for StringOrURI {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl From<&str> for StringOrURI {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

impl From<String> for StringOrURI {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl zeroize::ZeroizeOnDrop for StringOrURI {}
