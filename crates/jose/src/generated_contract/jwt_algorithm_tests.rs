// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

use super::{Contract, JwtAlgorithm};
use buffa::Enumeration;

#[test]
fn schema_parity_and_invalid_values() {
    let cases = [
        (
            Contract::JOSE_SIGNATURE_ALGORITHM_EDDSA,
            JwtAlgorithm::Eddsa,
        ),
        (
            Contract::JOSE_SIGNATURE_ALGORITHM_ES256,
            JwtAlgorithm::Es256,
        ),
        (
            Contract::JOSE_SIGNATURE_ALGORITHM_ES256K,
            JwtAlgorithm::Es256k,
        ),
        (
            Contract::JOSE_SIGNATURE_ALGORITHM_ML_DSA_65,
            JwtAlgorithm::MlDsa65,
        ),
        (
            Contract::JOSE_SIGNATURE_ALGORITHM_ML_DSA_87,
            JwtAlgorithm::MlDsa87,
        ),
        (
            Contract::JOSE_SIGNATURE_ALGORITHM_ML_DSA_44,
            JwtAlgorithm::MlDsa44,
        ),
        (
            Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHA2_128S,
            JwtAlgorithm::SlhDsaSha2_128s,
        ),
        (
            Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHA2_128F,
            JwtAlgorithm::SlhDsaSha2_128f,
        ),
        (
            Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHA2_192S,
            JwtAlgorithm::SlhDsaSha2_192s,
        ),
        (
            Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHA2_192F,
            JwtAlgorithm::SlhDsaSha2_192f,
        ),
        (
            Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHA2_256S,
            JwtAlgorithm::SlhDsaSha2_256s,
        ),
        (
            Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHA2_256F,
            JwtAlgorithm::SlhDsaSha2_256f,
        ),
        (
            Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_128S,
            JwtAlgorithm::SlhDsaShake128s,
        ),
        (
            Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_128F,
            JwtAlgorithm::SlhDsaShake128f,
        ),
        (
            Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_192S,
            JwtAlgorithm::SlhDsaShake192s,
        ),
        (
            Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_192F,
            JwtAlgorithm::SlhDsaShake192f,
        ),
        (
            Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_256S,
            JwtAlgorithm::SlhDsaShake256s,
        ),
        (
            Contract::JOSE_SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_256F,
            JwtAlgorithm::SlhDsaShake256f,
        ),
    ];
    for (contract, native) in cases {
        assert_eq!(
            JwtAlgorithm::try_from(buffa::EnumValue::from(contract)),
            Ok(native)
        );
        assert_eq!(Contract::from(native), contract);
    }
    for contract in Contract::values() {
        assert_eq!(
            JwtAlgorithm::try_from(buffa::EnumValue::from(*contract)).is_ok(),
            cases.iter().any(|(value, _)| value == contract)
        );
    }
    for invalid in [0, -1, i32::MIN, i32::MAX] {
        assert!(JwtAlgorithm::try_from(buffa::EnumValue::from(invalid)).is_err());
    }
}
