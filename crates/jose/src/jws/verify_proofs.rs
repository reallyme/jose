// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{validate_protected_algorithm, JwsAlgorithm};
use crate::jws::parse_header::forbidden_protected_member;

#[kani::proof]
#[kani::unwind(8)]
fn jws_rejects_key_indirection_and_critical_extensions() {
    let member = match kani::any::<u8>() {
        0 => "b64",
        1 => "crit",
        2 => "zip",
        3 => "jku",
        4 => "x5u",
        5 => "jwk",
        _ => "kid",
    };
    let rejected = forbidden_protected_member(member);
    kani::assert(
        rejected == (member != "kid"),
        "key references and unsupported critical features are forbidden, while kid is metadata",
    );
    kani::cover!(rejected && member == "jwk", "embedded JWK rejected");
    kani::cover!(rejected && member == "crit", "critical extension rejected");
    kani::cover!(!rejected, "noncritical key identifier allowed");
}

#[kani::proof]
fn compact_jws_requires_the_callers_selected_algorithm() {
    let select = |code: u8| match code {
        0 => JwsAlgorithm::Es256,
        1 => JwsAlgorithm::Eddsa,
        2 => JwsAlgorithm::MlDsa44,
        3 => JwsAlgorithm::MlDsa65,
        _ => JwsAlgorithm::MlDsa87,
    };
    let protected = select(kani::any());
    let caller = select(kani::any());
    let result = validate_protected_algorithm(protected, caller, false);
    kani::assert(
        result.is_ok() == (protected == caller),
        "only the caller-selected suite is permitted",
    );
    kani::cover!(
        result.is_ok() && caller == JwsAlgorithm::Es256,
        "matching ES256"
    );
    kani::cover!(
        result.is_ok() && caller == JwsAlgorithm::Eddsa,
        "matching EdDSA"
    );
    kani::cover!(
        result.is_ok() && caller == JwsAlgorithm::MlDsa44,
        "matching ML-DSA-44"
    );
    kani::cover!(
        result.is_ok() && caller == JwsAlgorithm::MlDsa65,
        "matching ML-DSA-65"
    );
    kani::cover!(
        result.is_ok() && caller == JwsAlgorithm::MlDsa87,
        "matching ML-DSA-87"
    );
    kani::cover!(
        result.is_err() && protected == JwsAlgorithm::MlDsa44 && caller == JwsAlgorithm::MlDsa65,
        "ML-DSA parameter set mismatch"
    );
}
