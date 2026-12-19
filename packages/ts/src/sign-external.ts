// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { create } from "@bufbuild/protobuf";
import { ReallyMeJoseError, ReallyMeJoseSdkErrorCode } from "./errors.js";
import { compactOutcome, jwtHeaderOptions, malformedProviderResponse, optionalBoolean,
  ownedBytes, throwJoseError, validateAlgorithm, withResponse } from "./facade-support.js";
import type { ReallyMeJoseSignJwtOptions } from "./facade.js";
import type { ReallyMeJoseSignatureProvider } from "./signature-provider.js";
import { postQuantumSignature } from "./proto/contract-values.js";
import { borrowBytes, ensureAggregateLength, ensureObjectFields, invalidInput, utf8Length } from "./validate.js";
import { JoseErrorReason, JoseExternalJwsAlgorithm, JoseExternalSignatureInputSchema, JoseOperationRequestSchema,
  JoseSignatureAlgorithm, JoseSignatureEncoding } from "./proto/generated/reallyme/jose/v1/jose_pb.js";
import type { JoseExternalSignatureInput } from "./proto/generated/reallyme/jose/v1/jose_pb.js";

const externalAlgorithm = (algorithm: JoseSignatureAlgorithm): JoseExternalJwsAlgorithm => {
  switch (algorithm) {
    case JoseSignatureAlgorithm.EDDSA: return JoseExternalJwsAlgorithm.EDDSA;
    case JoseSignatureAlgorithm.ES256: return JoseExternalJwsAlgorithm.ES256;
    case JoseSignatureAlgorithm.ES256K: return JoseExternalJwsAlgorithm.ES256K;
    default:
      if (postQuantumSignature(algorithm) !== undefined) {
        throw new ReallyMeJoseError(ReallyMeJoseSdkErrorCode.JOSE_FAILURE, JoseErrorReason.PROVIDER_UNSUPPORTED);
      }
      return invalidInput();
  }
};

/** Signs exact protected-header and payload bytes with an explicitly selected provider. */
export const signJwsWithProvider = async (
  options: Readonly<{ protectedHeaderJson: Uint8Array; payload: Uint8Array; allowEmbeddedJwk?: boolean }>,
  provider: ReallyMeJoseSignatureProvider,
): Promise<string> => {
  const owners: Uint8Array[] = [];
  try {
    ensureObjectFields(options, { protectedHeaderJson: true, payload: true, allowEmbeddedJwk: true });
    const algorithm = provider.algorithm;
    const header = ownedBytes(options.protectedHeaderJson, owners);
    const payload = ownedBytes(options.payload, owners);
    const publicKey = ownedBytes(provider.publicKey, owners);
    ensureAggregateLength(header.length, payload.length, publicKey.length);
    const input = create(JoseExternalSignatureInputSchema, { publicKey, operation: {
      case: "jws", value: { protectedHeaderJson: header, payload, algorithm: externalAlgorithm(algorithm),
        allowEmbeddedJwk: optionalBoolean(options.allowEmbeddedJwk, false) },
    } });
    return await signExternal(input, algorithm, provider, owners);
  } catch (error: unknown) {
    if (error instanceof ReallyMeJoseError) throw error;
    throw new ReallyMeJoseError(ReallyMeJoseSdkErrorCode.PROVIDER_FAILURE);
  } finally { for (const owner of owners) owner.fill(0); }
};

/** Binds the public JWK before signing; JOSE retains claim and header policy. */
export const signJwtWithProvider = async (
  options: Omit<ReallyMeJoseSignJwtOptions, "privateKey">,
  provider: ReallyMeJoseSignatureProvider,
): Promise<string> => {
  const owners: Uint8Array[] = [];
  try {
    ensureObjectFields(options, { claimsJson: true, jwkJson: true, headerOptions: true });
    const algorithm = provider.algorithm;
    if (postQuantumSignature(algorithm) === undefined) externalAlgorithm(algorithm);
    const claimsJson = ownedBytes(options.claimsJson, owners);
    const jwkJson = ownedBytes(options.jwkJson, owners);
    const publicKey = ownedBytes(provider.publicKey, owners);
    const headerOptions = jwtHeaderOptions(options.headerOptions);
    ensureAggregateLength(claimsJson.length, jwkJson.length, publicKey.length, utf8Length(headerOptions?.typ ?? ""));
    const input = create(JoseExternalSignatureInputSchema, { publicKey, operation: {
      case: "jwt", value: { claimsJson, jwkJson, headerOptions },
    } });
    return await signExternal(input, algorithm, provider, owners);
  } catch (error: unknown) {
    if (error instanceof ReallyMeJoseError) throw error;
    throw new ReallyMeJoseError(ReallyMeJoseSdkErrorCode.PROVIDER_FAILURE);
  } finally { for (const owner of owners) owner.fill(0); }
};

const signExternal = async (
  input: JoseExternalSignatureInput,
  algorithm: JoseSignatureAlgorithm,
  provider: ReallyMeJoseSignatureProvider,
  owners: Uint8Array[],
): Promise<string> => {
  const message = withResponse(create(JoseOperationRequestSchema, { operation: {
    case: "externalSignaturePrepare", value: { input },
  } }), (response) => {
    if (response.response.case !== "externalSignaturePrepare") return malformedProviderResponse();
    const outcome = response.response.value.outcome;
    if (outcome.case === "error") return throwJoseError(outcome.value);
    if (outcome.case !== "result") return malformedProviderResponse();
    try {
      if (outcome.value.algorithm !== algorithm || outcome.value.$unknown?.length) return malformedProviderResponse();
      if (outcome.value.signingInput.length === 0) return malformedProviderResponse();
      return ownedBytes(outcome.value.signingInput, owners);
    } finally { outcome.value.signingInput.fill(0); }
  });
  let result: unknown;
  try { result = await provider.sign(message); }
  catch (_error: unknown) { throw new ReallyMeJoseError(ReallyMeJoseSdkErrorCode.PROVIDER_FAILURE); }
  try {
    if (typeof result !== "object" || result === null) return invalidInput();
    // Take one snapshot and clear the transferred storage before inspecting
    // metadata. Proxy traps can return different values on subsequent reads.
    const descriptor = Object.getOwnPropertyDescriptor(result, "signature");
    if (descriptor === undefined || !Object.hasOwn(descriptor, "value")) return invalidInput();
    const transferred = borrowBytes(descriptor.value);
    let signature: Uint8Array;
    try {
      signature = ownedBytes(transferred, owners);
    } finally {
      transferred.fill(0);
    }
    ensureObjectFields(result, { signature: true, encoding: true });
    const metadata = Object.getOwnPropertyDescriptor(result, "encoding");
    if (metadata === undefined || !Object.hasOwn(metadata, "value")) return invalidInput();
    const encoding: unknown = metadata.value;
    if (typeof encoding !== "number") return invalidInput();
    validateAlgorithm(encoding, [JoseSignatureEncoding.FIXED_WIDTH, JoseSignatureEncoding.DER]);
    return withResponse(create(JoseOperationRequestSchema, { operation: {
      case: "externalSignatureComplete", value: { input, signature, encoding },
    } }), (response) => {
      if (response.response.case !== "externalSignatureComplete") return malformedProviderResponse();
      return compactOutcome(response.response.value.outcome);
    });
  } catch (error: unknown) {
    if (error instanceof ReallyMeJoseError) throw error;
    throw new ReallyMeJoseError(ReallyMeJoseSdkErrorCode.PROVIDER_FAILURE);
  }
};
