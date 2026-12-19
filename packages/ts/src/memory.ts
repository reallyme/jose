// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { borrowBytes } from "./validate.js";

/** Best-effort cleanup for caller-controlled mutable byte storage. */
export const bestEffortClear = (value: Uint8Array): void => {
  borrowBytes(value).fill(0);
};
