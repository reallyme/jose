// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Versioned native C ABI for the canonical JOSE operation contract.
//!
//! The ABI accepts binary protobuf or generated ProtoJSON requests and always
//! returns the canonical binary V2 response. Operation failures remain inside
//! the generated response; C status codes describe only ABI transport state.

#![cfg(not(target_arch = "wasm32"))]
// A panic firewall is ineffective under panic=abort. Native artifact builders
// select the workspace's release-ffi profile, and this check rejects any
// incorrectly configured build. Kani models normal control flow with
// panic=abort and stubs the panic firewall in the boundary harnesses.
#[cfg(not(panic = "unwind"))]
#[cfg(not(kani))]
compile_error!("reallyme-jose-ffi must be compiled with panic=unwind");

#[path = "generated_contract/abi.rs"]
mod abi;

/// Panic containment shared by every non-leaf exported function.
pub(crate) mod guard;
/// JNI adapter for the typed Kotlin/JVM facade.
mod kotlin;
#[cfg(kani)]
mod model_compiler_barrier;
/// Canonical operation-contract exports.
pub mod operation;
mod owned_response;
/// Shared raw-pointer and alias validation.
pub(crate) mod pointer;
/// Stable C ABI status values.
pub mod status;

pub use operation::{
    rm_jose_abi_version, rm_jose_execute_operation_json_v1, rm_jose_execute_operation_v1,
    rm_jose_max_json_request_bytes, rm_jose_max_request_bytes, rm_jose_max_response_bytes,
    rm_jose_zeroize_buffer, JOSE_ABI_VERSION,
};

pub use owned_response::{
    rm_jose_execute_owned_operation_json_v1, rm_jose_execute_owned_operation_v1,
    rm_jose_owned_response_release_v1, rm_jose_owned_response_view_v1, JoseOwnedResponse,
};

#[cfg(test)]
mod guard_tests;
