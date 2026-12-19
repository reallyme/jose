// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

export type ReallyMeJoseWasmInitOutput = Readonly<{ memory: unknown }>;

export declare function initSync(module: { module: Uint8Array }): ReallyMeJoseWasmInitOutput;
export declare function executeOperation(request: Uint8Array): Uint8Array;
export declare function executeOperationJson(request: Uint8Array): Uint8Array;
