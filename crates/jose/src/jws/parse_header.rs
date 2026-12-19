// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;
use std::fmt::{Display, Formatter};

use serde::de::{IgnoredAny, MapAccess, Visitor};
use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

pub(crate) use crate::generated_contract::JwsAlgorithm;
use crate::jwk::member_names::HEADER_ALG;

impl JwsAlgorithm {
    fn parse(input: &str) -> Result<Self, JwsHeaderError> {
        Self::from_jose_name(input).ok_or(JwsHeaderError::Invalid)
    }
}

include!("parse_header.reader.rs");

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum JwsHeaderError {
    Invalid,
}

impl Display for JwsHeaderError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid JWS protected header"),
        }
    }
}
