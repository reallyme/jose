// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { ReallyMeJoseError, ReallyMeJoseSdkErrorCode } from "./errors.js";
import { requireReallyMeJoseWasmProvider } from "./provider.js";
import type { ReallyMeJoseWasmProvider } from "./provider.js";
import {
  borrowBytes,
  ensureIndependentBytes,
  resourceLimit,
} from "./validate.js";
import { COMPACT_BYTES, PROTO_JSON_BYTES, RESPONSE_OVERHEAD_BYTES } from "./proto/contract-values.js";

const MAX_JOSE_RESPONSE_BYTES = COMPACT_BYTES + RESPONSE_OVERHEAD_BYTES;

const execute = (
  provider: ReallyMeJoseWasmProvider,
  input: Uint8Array,
  maximum: number,
  json: boolean,
): Uint8Array => {
  const request = borrowBytes(input);
  if (request.length > maximum) {
    resourceLimit();
  }
  const raw = json
    ? provider.executeOperationJson(request)
    : provider.executeOperation(request);
  const result = borrowBytes(raw, ReallyMeJoseSdkErrorCode.PROVIDER_FAILURE);
  ensureIndependentBytes(result, [request]);
  if (result.length === 0 || result.length > MAX_JOSE_RESPONSE_BYTES) {
    result.fill(0);
    throw new ReallyMeJoseError(ReallyMeJoseSdkErrorCode.PROVIDER_FAILURE);
  }
  return result;
};

export const executeOperation = (request: Uint8Array): Uint8Array =>
  execute(
    requireReallyMeJoseWasmProvider(),
    request,
    COMPACT_BYTES,
    false,
  );

export const executeOperationJson = (request: Uint8Array): Uint8Array =>
  execute(
    requireReallyMeJoseWasmProvider(),
    request,
    PROTO_JSON_BYTES,
    true,
  );
