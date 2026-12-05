// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

use crate::api::contract::JoseSignatureAlgorithm as Contract;

/// Closed native view of the schema's JoseSignatureAlgorithm selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum JwtAlgorithm {
    /// Schema-defined EdDSA identity.
    Eddsa,
    /// Schema-defined ES256 identity.
    Es256,
    /// Schema-defined ES256K identity.
    Es256k,
    /// Schema-defined ML-DSA-65 identity.
    MlDsa65,
    /// Schema-defined ML-DSA-87 identity.
    MlDsa87,
    /// Schema-defined ML-DSA-44 identity.
    MlDsa44,
    /// Schema-defined SLH-DSA-SHA2-128s identity.
    SlhDsaSha2_128s,
    /// Schema-defined SLH-DSA-SHA2-128f identity.
    SlhDsaSha2_128f,
    /// Schema-defined SLH-DSA-SHA2-192s identity.
    SlhDsaSha2_192s,
    /// Schema-defined SLH-DSA-SHA2-192f identity.
    SlhDsaSha2_192f,
    /// Schema-defined SLH-DSA-SHA2-256s identity.
    SlhDsaSha2_256s,
    /// Schema-defined SLH-DSA-SHA2-256f identity.
    SlhDsaSha2_256f,
    /// Schema-defined SLH-DSA-SHAKE-128s identity.
    SlhDsaShake128s,
    /// Schema-defined SLH-DSA-SHAKE-128f identity.
    SlhDsaShake128f,
    /// Schema-defined SLH-DSA-SHAKE-192s identity.
    SlhDsaShake192s,
    /// Schema-defined SLH-DSA-SHAKE-192f identity.
    SlhDsaShake192f,
    /// Schema-defined SLH-DSA-SHAKE-256s identity.
    SlhDsaShake256s,
    /// Schema-defined SLH-DSA-SHAKE-256f identity.
    SlhDsaShake256f,
}

impl TryFrom<buffa::EnumValue<crate::api::contract::JoseSignatureAlgorithm>> for JwtAlgorithm {
    type Error = crate::wire::JoseWireError;
    fn try_from(value: buffa::EnumValue<Contract>) -> Result<Self, Self::Error> {
        match value.as_known() {
            Some(Contract::JOSE_SIGNATURE_ALGORITHM_EDDSA) => Ok(Self::Eddsa),
            Some(Contract::JOSE_SIGNATURE_ALGORITHM_ES256) => Ok(Self::Es256),
            Some(Contract::JOSE_SIGNATURE_ALGORITHM_ES256K) => Ok(Self::Es256k),
            Some(Contract::JOSE_SIGNATURE_ALGORITHM_ML_DSA_65) => Ok(Self::MlDsa65),
            Some(Contract::JOSE_SIGNATURE_ALGORITHM_ML_DSA_87) => Ok(Self::MlDsa87),
            Some(Contract::JOSE_SIGNATURE_ALGORITHM_ML_DSA_44) => Ok(Self::MlDsa44),
            Some(Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHA2_128S) => Ok(Self::SlhDsaSha2_128s),
            Some(Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHA2_128F) => Ok(Self::SlhDsaSha2_128f),
            Some(Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHA2_192S) => Ok(Self::SlhDsaSha2_192s),
            Some(Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHA2_192F) => Ok(Self::SlhDsaSha2_192f),
            Some(Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHA2_256S) => Ok(Self::SlhDsaSha2_256s),
            Some(Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHA2_256F) => Ok(Self::SlhDsaSha2_256f),
            Some(Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_128S) => {
                Ok(Self::SlhDsaShake128s)
            }
            Some(Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_128F) => {
                Ok(Self::SlhDsaShake128f)
            }
            Some(Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_192S) => {
                Ok(Self::SlhDsaShake192s)
            }
            Some(Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_192F) => {
                Ok(Self::SlhDsaShake192f)
            }
            Some(Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_256S) => {
                Ok(Self::SlhDsaShake256s)
            }
            Some(Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_256F) => {
                Ok(Self::SlhDsaShake256f)
            }
            _ => Err(crate::wire::JoseWireError::provider_internal(
                crate::api::contract::JoseErrorReason::JOSE_ERROR_REASON_PROVIDER_UNSUPPORTED,
            )),
        }
    }
}

impl From<JwtAlgorithm> for Contract {
    fn from(value: JwtAlgorithm) -> Self {
        match value {
            JwtAlgorithm::Eddsa => Self::JOSE_SIGNATURE_ALGORITHM_EDDSA,
            JwtAlgorithm::Es256 => Self::JOSE_SIGNATURE_ALGORITHM_ES256,
            JwtAlgorithm::Es256k => Self::JOSE_SIGNATURE_ALGORITHM_ES256K,
            JwtAlgorithm::MlDsa65 => Self::JOSE_SIGNATURE_ALGORITHM_ML_DSA_65,
            JwtAlgorithm::MlDsa87 => Self::JOSE_SIGNATURE_ALGORITHM_ML_DSA_87,
            JwtAlgorithm::MlDsa44 => Self::JOSE_SIGNATURE_ALGORITHM_ML_DSA_44,
            JwtAlgorithm::SlhDsaSha2_128s => Self::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHA2_128S,
            JwtAlgorithm::SlhDsaSha2_128f => Self::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHA2_128F,
            JwtAlgorithm::SlhDsaSha2_192s => Self::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHA2_192S,
            JwtAlgorithm::SlhDsaSha2_192f => Self::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHA2_192F,
            JwtAlgorithm::SlhDsaSha2_256s => Self::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHA2_256S,
            JwtAlgorithm::SlhDsaSha2_256f => Self::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHA2_256F,
            JwtAlgorithm::SlhDsaShake128s => Self::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_128S,
            JwtAlgorithm::SlhDsaShake128f => Self::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_128F,
            JwtAlgorithm::SlhDsaShake192s => Self::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_192S,
            JwtAlgorithm::SlhDsaShake192f => Self::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_192F,
            JwtAlgorithm::SlhDsaShake256s => Self::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_256S,
            JwtAlgorithm::SlhDsaShake256f => Self::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_256F,
        }
    }
}

impl JwtAlgorithm {
    /// Returns the schema-defined as str.
    #[must_use]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Eddsa => "EdDSA",
            Self::Es256 => "ES256",
            Self::Es256k => "ES256K",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
            Self::MlDsa44 => "ML-DSA-44",
            Self::SlhDsaSha2_128s => "SLH-DSA-SHA2-128s",
            Self::SlhDsaSha2_128f => "SLH-DSA-SHA2-128f",
            Self::SlhDsaSha2_192s => "SLH-DSA-SHA2-192s",
            Self::SlhDsaSha2_192f => "SLH-DSA-SHA2-192f",
            Self::SlhDsaSha2_256s => "SLH-DSA-SHA2-256s",
            Self::SlhDsaSha2_256f => "SLH-DSA-SHA2-256f",
            Self::SlhDsaShake128s => "SLH-DSA-SHAKE-128s",
            Self::SlhDsaShake128f => "SLH-DSA-SHAKE-128f",
            Self::SlhDsaShake192s => "SLH-DSA-SHAKE-192s",
            Self::SlhDsaShake192f => "SLH-DSA-SHAKE-192f",
            Self::SlhDsaShake256s => "SLH-DSA-SHAKE-256s",
            Self::SlhDsaShake256f => "SLH-DSA-SHAKE-256f",
        }
    }
}

impl JwtAlgorithm {
    pub(crate) fn from_jose_name(value: &str) -> Option<Self> {
        match value {
            "EdDSA" => Some(Self::Eddsa),
            "ES256" => Some(Self::Es256),
            "ES256K" => Some(Self::Es256k),
            "ML-DSA-65" => Some(Self::MlDsa65),
            "ML-DSA-87" => Some(Self::MlDsa87),
            "ML-DSA-44" => Some(Self::MlDsa44),
            "SLH-DSA-SHA2-128s" => Some(Self::SlhDsaSha2_128s),
            "SLH-DSA-SHA2-128f" => Some(Self::SlhDsaSha2_128f),
            "SLH-DSA-SHA2-192s" => Some(Self::SlhDsaSha2_192s),
            "SLH-DSA-SHA2-192f" => Some(Self::SlhDsaSha2_192f),
            "SLH-DSA-SHA2-256s" => Some(Self::SlhDsaSha2_256s),
            "SLH-DSA-SHA2-256f" => Some(Self::SlhDsaSha2_256f),
            "SLH-DSA-SHAKE-128s" => Some(Self::SlhDsaShake128s),
            "SLH-DSA-SHAKE-128f" => Some(Self::SlhDsaShake128f),
            "SLH-DSA-SHAKE-192s" => Some(Self::SlhDsaShake192s),
            "SLH-DSA-SHAKE-192f" => Some(Self::SlhDsaShake192f),
            "SLH-DSA-SHAKE-256s" => Some(Self::SlhDsaShake256s),
            "SLH-DSA-SHAKE-256f" => Some(Self::SlhDsaShake256f),
            _ => None,
        }
    }
}

impl JwtAlgorithm {
    /// Returns the schema-defined backend.
    #[must_use]
    pub(crate) const fn backend(self) -> crate::Algorithm {
        match self {
            Self::Eddsa => crate::Algorithm::Ed25519,
            Self::Es256 => crate::Algorithm::P256,
            Self::Es256k => crate::Algorithm::Secp256k1,
            Self::MlDsa65 => crate::Algorithm::MlDsa65,
            Self::MlDsa87 => crate::Algorithm::MlDsa87,
            Self::MlDsa44 => crate::Algorithm::MlDsa44,
            Self::SlhDsaSha2_128s => crate::Algorithm::SlhDsaSha2_128s,
            Self::SlhDsaSha2_128f => crate::Algorithm::SlhDsaSha2_128f,
            Self::SlhDsaSha2_192s => crate::Algorithm::SlhDsaSha2_192s,
            Self::SlhDsaSha2_192f => crate::Algorithm::SlhDsaSha2_192f,
            Self::SlhDsaSha2_256s => crate::Algorithm::SlhDsaSha2_256s,
            Self::SlhDsaSha2_256f => crate::Algorithm::SlhDsaSha2_256f,
            Self::SlhDsaShake128s => crate::Algorithm::SlhDsaShake128s,
            Self::SlhDsaShake128f => crate::Algorithm::SlhDsaShake128f,
            Self::SlhDsaShake192s => crate::Algorithm::SlhDsaShake192s,
            Self::SlhDsaShake192f => crate::Algorithm::SlhDsaShake192f,
            Self::SlhDsaShake256s => crate::Algorithm::SlhDsaShake256s,
            Self::SlhDsaShake256f => crate::Algorithm::SlhDsaShake256f,
        }
    }
}

impl JwtAlgorithm {
    /// Returns the schema-defined named curve.
    #[must_use]
    pub(crate) const fn named_curve(self) -> crate::api::contract::JoseNamedCurve {
        match self {
            Self::Eddsa => crate::api::contract::JoseNamedCurve::JOSE_NAMED_CURVE_ED25519,
            Self::Es256 => crate::api::contract::JoseNamedCurve::JOSE_NAMED_CURVE_P256,
            Self::Es256k => crate::api::contract::JoseNamedCurve::JOSE_NAMED_CURVE_SECP256K1,
            Self::MlDsa65 => crate::api::contract::JoseNamedCurve::JOSE_NAMED_CURVE_UNSPECIFIED,
            Self::MlDsa87 => crate::api::contract::JoseNamedCurve::JOSE_NAMED_CURVE_UNSPECIFIED,
            Self::MlDsa44 => crate::api::contract::JoseNamedCurve::JOSE_NAMED_CURVE_UNSPECIFIED,
            Self::SlhDsaSha2_128s => {
                crate::api::contract::JoseNamedCurve::JOSE_NAMED_CURVE_UNSPECIFIED
            }
            Self::SlhDsaSha2_128f => {
                crate::api::contract::JoseNamedCurve::JOSE_NAMED_CURVE_UNSPECIFIED
            }
            Self::SlhDsaSha2_192s => {
                crate::api::contract::JoseNamedCurve::JOSE_NAMED_CURVE_UNSPECIFIED
            }
            Self::SlhDsaSha2_192f => {
                crate::api::contract::JoseNamedCurve::JOSE_NAMED_CURVE_UNSPECIFIED
            }
            Self::SlhDsaSha2_256s => {
                crate::api::contract::JoseNamedCurve::JOSE_NAMED_CURVE_UNSPECIFIED
            }
            Self::SlhDsaSha2_256f => {
                crate::api::contract::JoseNamedCurve::JOSE_NAMED_CURVE_UNSPECIFIED
            }
            Self::SlhDsaShake128s => {
                crate::api::contract::JoseNamedCurve::JOSE_NAMED_CURVE_UNSPECIFIED
            }
            Self::SlhDsaShake128f => {
                crate::api::contract::JoseNamedCurve::JOSE_NAMED_CURVE_UNSPECIFIED
            }
            Self::SlhDsaShake192s => {
                crate::api::contract::JoseNamedCurve::JOSE_NAMED_CURVE_UNSPECIFIED
            }
            Self::SlhDsaShake192f => {
                crate::api::contract::JoseNamedCurve::JOSE_NAMED_CURVE_UNSPECIFIED
            }
            Self::SlhDsaShake256s => {
                crate::api::contract::JoseNamedCurve::JOSE_NAMED_CURVE_UNSPECIFIED
            }
            Self::SlhDsaShake256f => {
                crate::api::contract::JoseNamedCurve::JOSE_NAMED_CURVE_UNSPECIFIED
            }
        }
    }
}

impl JwtAlgorithm {
    /// Returns the schema-defined signature encoding.
    #[must_use]
    pub(crate) const fn signature_encoding(self) -> crate::api::contract::JoseSignatureEncoding {
        crate::api::contract::JoseSignatureEncoding::JOSE_SIGNATURE_ENCODING_FIXED_WIDTH
    }
}

impl JwtAlgorithm {
    /// Returns the schema-defined signature bytes.
    #[must_use]
    pub(crate) const fn signature_bytes(self) -> u32 {
        match self {
            Self::Eddsa => 64,
            Self::Es256 => 64,
            Self::Es256k => 64,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
            Self::MlDsa44 => 2420,
            Self::SlhDsaSha2_128s => 7856,
            Self::SlhDsaSha2_128f => 17088,
            Self::SlhDsaSha2_192s => 16224,
            Self::SlhDsaSha2_192f => 35664,
            Self::SlhDsaSha2_256s => 29792,
            Self::SlhDsaSha2_256f => 49856,
            Self::SlhDsaShake128s => 7856,
            Self::SlhDsaShake128f => 17088,
            Self::SlhDsaShake192s => 16224,
            Self::SlhDsaShake192f => 35664,
            Self::SlhDsaShake256s => 29792,
            Self::SlhDsaShake256f => 49856,
        }
    }
}

impl JwtAlgorithm {
    /// Returns the schema-defined signature len.
    #[must_use]
    pub(crate) const fn signature_len(self) -> usize {
        match self {
            Self::Eddsa => 64,
            Self::Es256 => 64,
            Self::Es256k => 64,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
            Self::MlDsa44 => 2420,
            Self::SlhDsaSha2_128s => 7856,
            Self::SlhDsaSha2_128f => 17088,
            Self::SlhDsaSha2_192s => 16224,
            Self::SlhDsaSha2_192f => 35664,
            Self::SlhDsaSha2_256s => 29792,
            Self::SlhDsaSha2_256f => 49856,
            Self::SlhDsaShake128s => 7856,
            Self::SlhDsaShake128f => 17088,
            Self::SlhDsaShake192s => 16224,
            Self::SlhDsaShake192f => 35664,
            Self::SlhDsaShake256s => 29792,
            Self::SlhDsaShake256f => 49856,
        }
    }
}

impl JwtAlgorithm {
    /// Returns the schema-defined builtin raw provider.
    #[must_use]
    pub(crate) const fn builtin_raw_provider(self) -> bool {
        match self {
            Self::Eddsa => false,
            Self::Es256 => true,
            Self::Es256k => false,
            Self::MlDsa65 => false,
            Self::MlDsa87 => false,
            Self::MlDsa44 => false,
            Self::SlhDsaSha2_128s => false,
            Self::SlhDsaSha2_128f => false,
            Self::SlhDsaSha2_192s => false,
            Self::SlhDsaSha2_192f => false,
            Self::SlhDsaSha2_256s => false,
            Self::SlhDsaSha2_256f => false,
            Self::SlhDsaShake128s => false,
            Self::SlhDsaShake128f => false,
            Self::SlhDsaShake192s => false,
            Self::SlhDsaShake192f => false,
            Self::SlhDsaShake256s => false,
            Self::SlhDsaShake256f => false,
        }
    }
}

impl JwtAlgorithm {
    /// Returns the schema-defined akp public key len.
    #[must_use]
    pub(crate) const fn akp_public_key_len(self) -> Option<usize> {
        match self {
            Self::Eddsa => None,
            Self::Es256 => None,
            Self::Es256k => None,
            Self::MlDsa65 => Some(1952),
            Self::MlDsa87 => Some(2592),
            Self::MlDsa44 => Some(1312),
            Self::SlhDsaSha2_128s => Some(32),
            Self::SlhDsaSha2_128f => Some(32),
            Self::SlhDsaSha2_192s => Some(48),
            Self::SlhDsaSha2_192f => Some(48),
            Self::SlhDsaSha2_256s => Some(64),
            Self::SlhDsaSha2_256f => Some(64),
            Self::SlhDsaShake128s => Some(32),
            Self::SlhDsaShake128f => Some(32),
            Self::SlhDsaShake192s => Some(48),
            Self::SlhDsaShake192f => Some(48),
            Self::SlhDsaShake256s => Some(64),
            Self::SlhDsaShake256f => Some(64),
        }
    }
}

impl JwtAlgorithm {
    pub(crate) fn matches_jwk(self, key: &crate::Jwk) -> bool {
        match (self, key) {
            (Self::Eddsa, crate::Jwk::Okp(key)) => key.crv == "Ed25519",
            (Self::Es256, crate::Jwk::Ec(key)) => key.crv == "P-256",
            (Self::Es256k, crate::Jwk::Ec(key)) => key.crv == "secp256k1",
            (Self::MlDsa65, crate::Jwk::Akp(key)) => key.alg == "ML-DSA-65",
            (Self::MlDsa87, crate::Jwk::Akp(key)) => key.alg == "ML-DSA-87",
            (Self::MlDsa44, crate::Jwk::Akp(key)) => key.alg == "ML-DSA-44",
            (Self::SlhDsaSha2_128s, crate::Jwk::Akp(key)) => key.alg == "SLH-DSA-SHA2-128s",
            (Self::SlhDsaSha2_128f, crate::Jwk::Akp(key)) => key.alg == "SLH-DSA-SHA2-128f",
            (Self::SlhDsaSha2_192s, crate::Jwk::Akp(key)) => key.alg == "SLH-DSA-SHA2-192s",
            (Self::SlhDsaSha2_192f, crate::Jwk::Akp(key)) => key.alg == "SLH-DSA-SHA2-192f",
            (Self::SlhDsaSha2_256s, crate::Jwk::Akp(key)) => key.alg == "SLH-DSA-SHA2-256s",
            (Self::SlhDsaSha2_256f, crate::Jwk::Akp(key)) => key.alg == "SLH-DSA-SHA2-256f",
            (Self::SlhDsaShake128s, crate::Jwk::Akp(key)) => key.alg == "SLH-DSA-SHAKE-128s",
            (Self::SlhDsaShake128f, crate::Jwk::Akp(key)) => key.alg == "SLH-DSA-SHAKE-128f",
            (Self::SlhDsaShake192s, crate::Jwk::Akp(key)) => key.alg == "SLH-DSA-SHAKE-192s",
            (Self::SlhDsaShake192f, crate::Jwk::Akp(key)) => key.alg == "SLH-DSA-SHAKE-192f",
            (Self::SlhDsaShake256s, crate::Jwk::Akp(key)) => key.alg == "SLH-DSA-SHAKE-256s",
            (Self::SlhDsaShake256f, crate::Jwk::Akp(key)) => key.alg == "SLH-DSA-SHAKE-256f",
            _ => false,
        }
    }
}

#[cfg(test)]
#[path = "jwt_algorithm_tests.rs"]
mod tests;
