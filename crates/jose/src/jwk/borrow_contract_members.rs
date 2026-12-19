// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

use super::{
    borrow_json_members::member, encode_required_members::encode_fields, JwkThumbprintErrorReason,
    JwkThumbprintMembers,
};
use crate::api::contract::{
    __buffa::oneof::jose_jwk_thumbprint_sha256request::Key, JoseJwkThumbprintSha256Request,
};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

impl<'a> TryFrom<&'a JoseJwkThumbprintSha256Request> for JwkThumbprintMembers<'a> {
    type Error = JwkThumbprintErrorReason;
    fn try_from(request: &'a JoseJwkThumbprintSha256Request) -> Result<Self, Self::Error> {
        match request.key.as_ref() {
            Some(Key::Ec(key)) => Ok(Self::Ec {
                crv: &key.crv,
                x: &key.x,
                y: &key.y,
            }),
            Some(Key::Okp(key)) => Ok(Self::Okp {
                crv: &key.crv,
                x: &key.x,
            }),
            Some(Key::Rsa(key)) => Ok(Self::Rsa {
                e: &key.e,
                n: &key.n,
            }),
            Some(Key::Oct(key)) => Ok(Self::Oct { k: &key.k }),
            Some(Key::Akp(key)) => Ok(Self::Akp {
                alg: &key.alg,
                public_key: &key.public_key,
            }),
            None => Err(JwkThumbprintErrorReason::MissingMember),
        }
    }
}
impl<'a> JwkThumbprintMembers<'a> {
    pub(crate) fn from_object(
        object: &'a Map<String, Value>,
    ) -> Result<Self, JwkThumbprintErrorReason> {
        match member(object, "kty")? {
            "EC" => Ok(Self::Ec {
                crv: member(object, "crv")?,
                x: member(object, "x")?,
                y: member(object, "y")?,
            }),
            "OKP" => Ok(Self::Okp {
                crv: member(object, "crv")?,
                x: member(object, "x")?,
            }),
            "RSA" => Ok(Self::Rsa {
                e: member(object, "e")?,
                n: member(object, "n")?,
            }),
            "oct" => Ok(Self::Oct {
                k: member(object, "k")?,
            }),
            "AKP" => Ok(Self::Akp {
                alg: member(object, "alg")?,
                public_key: member(object, "pub")?,
            }),
            _ => Err(JwkThumbprintErrorReason::UnsupportedKeyType),
        }
    }
    pub(super) fn canonical(&self) -> Result<Zeroizing<Vec<u8>>, JwkThumbprintErrorReason> {
        match self {
            Self::Ec { crv, x, y } => {
                #[derive(serde::Serialize)]
                struct Canonical<'a> {
                    #[serde(rename = "crv")]
                    crv: &'a str,
                    #[serde(rename = "kty")]
                    kty: &'a str,
                    #[serde(rename = "x")]
                    x: &'a str,
                    #[serde(rename = "y")]
                    y: &'a str,
                }
                let canonical = Canonical {
                    crv,
                    kty: "EC",
                    x,
                    y,
                };
                encode_fields(&canonical, &[crv, x, y])
            }
            Self::Okp { crv, x } => {
                #[derive(serde::Serialize)]
                struct Canonical<'a> {
                    #[serde(rename = "crv")]
                    crv: &'a str,
                    #[serde(rename = "kty")]
                    kty: &'a str,
                    #[serde(rename = "x")]
                    x: &'a str,
                }
                let canonical = Canonical { crv, kty: "OKP", x };
                encode_fields(&canonical, &[crv, x])
            }
            Self::Rsa { e, n } => {
                #[derive(serde::Serialize)]
                struct Canonical<'a> {
                    #[serde(rename = "e")]
                    e: &'a str,
                    #[serde(rename = "kty")]
                    kty: &'a str,
                    #[serde(rename = "n")]
                    n: &'a str,
                }
                let canonical = Canonical { e, kty: "RSA", n };
                encode_fields(&canonical, &[e, n])
            }
            Self::Oct { k } => {
                #[derive(serde::Serialize)]
                struct Canonical<'a> {
                    #[serde(rename = "k")]
                    k: &'a str,
                    #[serde(rename = "kty")]
                    kty: &'a str,
                }
                let canonical = Canonical { k, kty: "oct" };
                encode_fields(&canonical, &[k])
            }
            Self::Akp { alg, public_key } => {
                #[derive(serde::Serialize)]
                struct Canonical<'a> {
                    #[serde(rename = "alg")]
                    alg: &'a str,
                    #[serde(rename = "kty")]
                    kty: &'a str,
                    #[serde(rename = "pub")]
                    public_key: &'a str,
                }
                let canonical = Canonical {
                    alg,
                    kty: "AKP",
                    public_key,
                };
                encode_fields(&canonical, &[alg, public_key])
            }
        }
    }
}
