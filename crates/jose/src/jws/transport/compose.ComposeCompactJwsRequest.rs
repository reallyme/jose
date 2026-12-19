// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

/// Native projection of `JoseJwsTransportComposeRequest`.
pub struct ComposeCompactJwsRequest<'a> {
    /// Projection of `JoseJwsTransportComposeRequest.protected_header`.
    pub protected_header: &'a str,
    /// Projection of `JoseJwsTransportComposeRequest.payload`.
    pub payload: &'a str,
    /// Projection of `JoseJwsTransportComposeRequest.signature`.
    pub signature: &'a str,
    /// Projection of `JoseJwsTransportComposeRequest.policy`.
    pub policy: &'a JoseJwsTransportPolicy,
    /// Projection of `JoseJwsTransportComposeRequest.budgets`.
    pub budgets: &'a JoseJwsTransportComposeBudgets,
}
