// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::Enumeration;

use super::{JoseErrorReason, JoseWireError, JoseWireErrorBranch};

#[test]
fn internal_errors_never_emit_unassigned_or_mismatched_reasons() {
    for &reason in JoseErrorReason::values() {
        for (branch, error) in [
            (
                JoseWireErrorBranch::Primitive,
                JoseWireError::primitive_internal(reason),
            ),
            (
                JoseWireErrorBranch::Provider,
                JoseWireError::provider_internal(reason),
            ),
            (
                JoseWireErrorBranch::Backend,
                JoseWireError::backend_internal(reason),
            ),
        ] {
            match JoseWireError::try_new(branch, reason) {
                Ok(expected) => assert_eq!(error, expected),
                Err(_) => {
                    assert_eq!(error.branch(), JoseWireErrorBranch::Backend);
                    assert_eq!(
                        error.reason(),
                        JoseErrorReason::JOSE_ERROR_REASON_BACKEND_INTERNAL
                    );
                }
            }
        }
    }
}
