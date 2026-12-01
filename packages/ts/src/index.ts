// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

export { executeOperation, executeOperationJson } from "./boundary.js";
export { ReallyMeJoseError, ReallyMeJoseSdkErrorCode } from "./errors.js";
export type { ReallyMeJoseErrorBranch } from "./errors.js";
export { ReallyMeJose } from "./facade.js";
export { createReallyMeCryptoSignatureProvider } from "./signature-provider.js";
export type { ReallyMeJoseSignatureProvider } from "./signature-provider.js";
export { signJwsWithProvider, signJwtWithProvider } from "./sign-external.js";
export type {
  ReallyMeJoseDecryptJweOptions,
  ReallyMeJoseEncryptJweOptions,
  ReallyMeJoseJweHeaderPolicy,
  ReallyMeJoseJwtHeaderPolicy,
  ReallyMeJoseJwtHeaderOptions,
  ReallyMeJoseJwtClaimsPolicy,
  ReallyMeJoseSignJwsOptions,
  ReallyMeJoseSignJwtOptions,
  ReallyMeJoseVerifyJwsOptions,
  ReallyMeJoseVerifyJwtOptions,
} from "./facade.js";
export { bestEffortClear } from "./memory.js";
export {
  createReallyMeJoseWasmProvider,
  installReallyMeJoseWasmProvider,
} from "./provider.js";
export type { ReallyMeJoseWasmProvider } from "./provider.js";
export {
  JoseErrorReason,
  JoseJweCompressionAlgorithm,
  JoseJweContentEncryptionAlgorithm,
  JoseJweKeyManagementAlgorithm,
  JoseSdkErrorCode,
  JoseSignatureAlgorithm,
} from "./proto/generated/reallyme/jose/v1/jose_pb.js";

export type { ReallyMeJoseJwtVerification, ReallyMeJoseJwtTemporalPolicy } from "./contract-verification.js";
