// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

/// Native projection of `JoseJwsTransportFrameRequest`.
pub struct FrameCompactJwsRequest<'a, 'policy> {
    /// Projection of `JoseJwsTransportFrameRequest.compact`.
    pub compact: &'a str,
    /// Projection of `JoseJwsTransportFrameRequest.policy`.
    pub policy: &'policy JoseJwsTransportPolicy,
    /// Projection of `JoseJwsTransportFrameRequest.budgets`.
    pub budgets: &'policy JoseJwsTransportFrameBudgets,
}
