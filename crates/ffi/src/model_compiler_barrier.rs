// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// The readonly assembly barrier has no Rust-visible memory effects. Kani
// models that observation while retaining the real wipes and destruction.
// Optimizer retention requires native execution checks.
pub(crate) fn observe<T: ?Sized>(_value: &T) {}
