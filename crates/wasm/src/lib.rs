// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! npm-facing WebAssembly boundary for ReallyMe JOSE.

#![forbid(unsafe_code)]

#[path = "generated_contract/abi.rs"]
mod abi;

mod operation;

pub use operation::{execute_operation, execute_operation_json};
