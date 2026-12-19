// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

import type { JoseExternalSignatureCompleteRequest, JoseJweCompressionAlgorithm, JoseJweContentEncryptionAlgorithm, JoseJweKeyManagementAlgorithm, JoseSignatureAlgorithm } from "./proto/generated/reallyme/jose/v1/jose_pb.js";

export type ReallyMeJoseWasmProvider = Readonly<{
  executeOperation: (request: Uint8Array) => unknown;
  executeOperationJson: (request: Uint8Array) => unknown;
}>;

type Signature = Readonly<Pick<JoseExternalSignatureCompleteRequest, "signature" | "encoding">>;

/** Sign the full message and transfer ownership of the signature to JOSE. */
export interface ReallyMeJoseSignatureProvider {
  readonly algorithm: JoseSignatureAlgorithm;
  readonly publicKey: Uint8Array;
  sign(message: Uint8Array): Signature | Promise<Signature>;
}

export type ReallyMeJoseJwtHeaderPolicy = Readonly<{
  allowMissingType?: boolean;
  allowEmbeddedKeyHeaders?: boolean;
  acceptedTypes?: ReadonlyArray<string>;
}>;

export type ReallyMeJoseJwtClaimsPolicy = Readonly<{
  requireExpiration?: boolean;
  requireNotBefore?: boolean;
  requireIssuedAt?: boolean;
  clockSkewSeconds?: bigint;
  maximumFutureIssuedAtSkewSeconds?: bigint;
  verificationTimeUnixSeconds: bigint;
  expectedAudience: string;
  expectedIssuer?: string;
  expectedSubject?: string;
}>;

export type ReallyMeJoseJweHeaderPolicy = Readonly<{
  requireKeyIdentifier?: boolean;
  expectedKeyIdentifier?: string;
  expectedType?: string;
  expectedContentType?: string;
  expectedAgreementPartyUInfo?: Uint8Array;
  expectedAgreementPartyVInfo?: Uint8Array;
  allowedCompressionAlgorithms?: ReadonlyArray<JoseJweCompressionAlgorithm>;
}>;

export type ReallyMeJoseJwtHeaderOptions = Readonly<{
  type?: string;
}>;

export type ReallyMeJoseSignJwsOptions = Readonly<{
  algorithm: JoseSignatureAlgorithm;
  privateKey: Uint8Array;
  payload: Uint8Array;
}>;

export type ReallyMeJoseVerifyJwsOptions = Readonly<{
  algorithm: JoseSignatureAlgorithm;
  compact: string;
  publicKey: Uint8Array;
}>;

export type ReallyMeJoseSignJwtOptions = Readonly<{
  claimsJson: Uint8Array;
  jwkJson: Uint8Array;
  privateKey: Uint8Array;
  headerOptions?: ReallyMeJoseJwtHeaderOptions;
}>;

export type ReallyMeJoseVerifyJwtOptions = Readonly<{
  compact: string;
  jwkJson: Uint8Array;
  publicKey: Uint8Array;
  headerPolicy?: ReallyMeJoseJwtHeaderPolicy;
  verification: import("./contract-verification.js").ReallyMeJoseJwtVerification;
}>;

export type ReallyMeJoseEncryptJweOptions = Readonly<{
  keyManagementAlgorithm: JoseJweKeyManagementAlgorithm;
  contentEncryptionAlgorithm: JoseJweContentEncryptionAlgorithm;
  key: Uint8Array;
  plaintext: Uint8Array;
  keyIdentifier?: string;
  agreementPartyUInfo?: Uint8Array;
  agreementPartyVInfo?: Uint8Array;
  type?: string;
  contentType?: string;
  compressionAlgorithm?: JoseJweCompressionAlgorithm;
}>;

export type ReallyMeJoseDecryptJweOptions = Readonly<{
  compact: string;
  keyManagementAlgorithm: JoseJweKeyManagementAlgorithm;
  contentEncryptionAlgorithm: JoseJweContentEncryptionAlgorithm;
  key: Uint8Array;
  headerPolicy?: ReallyMeJoseJweHeaderPolicy;
}>;
