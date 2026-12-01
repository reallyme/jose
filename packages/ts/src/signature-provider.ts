// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { ReallyMeEd25519, ReallyMeP256Ecdsa, ReallyMeSecp256k1 } from "@reallyme/crypto";
import { ReallyMeJoseError, ReallyMeJoseSdkErrorCode } from "./errors.js";
import { JoseSignatureAlgorithm, JoseSignatureEncoding } from "./proto/generated/reallyme/jose/v1/jose_pb.js";
import type { JoseExternalSignatureCompleteRequest } from "./proto/generated/reallyme/jose/v1/jose_pb.js";
import { ensureBytes, invalidInput } from "./validate.js";

/** Process-local capability for the schema's external-signature operations.
 * The provider owns its key; returned signatures transfer ownership to JOSE.
 * A provider signs the full message, including the single SHA-256 step for EC.
 */
export interface ReallyMeJoseSignatureProvider {
  readonly algorithm: JoseSignatureAlgorithm;
  readonly publicKey: Uint8Array;
  sign(message: Uint8Array): Readonly<Pick<JoseExternalSignatureCompleteRequest, "signature" | "encoding">>
    | Promise<Readonly<Pick<JoseExternalSignatureCompleteRequest, "signature" | "encoding">>>;
}

/** Imports a software key into the published Crypto SDK. Dispose clears the owned copy. */
export const createReallyMeCryptoSignatureProvider = (
  algorithm: JoseSignatureAlgorithm,
  privateKey: Uint8Array,
): ReallyMeJoseSignatureProvider & { dispose(): void } => {
  ensureBytes(privateKey);
  const SECRET_KEY_BYTES = 32;
  if (privateKey.length !== SECRET_KEY_BYTES) return invalidInput();
  const secret = new Uint8Array(privateKey);
  let publicKey: Uint8Array;
  let disposed = false;
  try {
    switch (algorithm) {
      case JoseSignatureAlgorithm.EDDSA: {
        const pair = ReallyMeEd25519.deriveKeyPair(secret);
        try { publicKey = new Uint8Array(pair.publicKey); }
        finally { pair.secretKey.fill(0); pair.publicKey.fill(0); }
        break;
      }
      case JoseSignatureAlgorithm.ES256: publicKey = ReallyMeP256Ecdsa.derivePublicKey(secret); break;
      case JoseSignatureAlgorithm.ES256K: publicKey = ReallyMeSecp256k1.derivePublicKey(secret); break;
      default: return invalidInput();
    }
  } catch (_error: unknown) {
    secret.fill(0);
    return invalidInput();
  }
  return Object.freeze({
    algorithm,
    get publicKey(): Uint8Array { return new Uint8Array(publicKey); },
    sign(message: Uint8Array) {
      if (disposed) throw new ReallyMeJoseError(ReallyMeJoseSdkErrorCode.PROVIDER_FAILURE);
      ensureBytes(message);
      try {
        switch (algorithm) {
          case JoseSignatureAlgorithm.EDDSA:
            return { signature: ReallyMeEd25519.sign(message, secret), encoding: JoseSignatureEncoding.FIXED_WIDTH };
          case JoseSignatureAlgorithm.ES256:
            return { signature: ReallyMeP256Ecdsa.sign(message, secret), encoding: JoseSignatureEncoding.DER };
          case JoseSignatureAlgorithm.ES256K:
            return { signature: ReallyMeSecp256k1.sign(message, secret), encoding: JoseSignatureEncoding.FIXED_WIDTH };
          default: return invalidInput();
        }
      } catch (_error: unknown) {
        throw new ReallyMeJoseError(ReallyMeJoseSdkErrorCode.PROVIDER_FAILURE);
      }
    },
    dispose(): void { disposed = true; secret.fill(0); publicKey.fill(0); },
    toString(): string { return "ReallyMeCryptoSignatureProvider(<redacted>)"; },
    toJSON(): string { return "ReallyMeCryptoSignatureProvider(<redacted>)"; },
    [Symbol.for("nodejs.util.inspect.custom")](): string {
      return "ReallyMeCryptoSignatureProvider(<redacted>)";
    },
  });
};
