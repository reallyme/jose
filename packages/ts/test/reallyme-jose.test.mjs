// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";

import { create, fromBinary, toBinary, toJsonString } from "@bufbuild/protobuf";
import {
  bestEffortClear,
  executeOperation,
  executeOperationJson,
  installReallyMeJoseWasmProvider,
  JoseErrorReason,
  JoseJweCompressionAlgorithm,
  JoseJweContentEncryptionAlgorithm,
  JoseJweKeyManagementAlgorithm,
  JoseSdkErrorCode,
  JoseSignatureAlgorithm,
  ReallyMeJose,
  ReallyMeJoseError,
  ReallyMeJoseSdkErrorCode,
} from "../dist/index.js";
import { JoseOperationResponseSchema, JoseOperationRequestSchema, JoseContractLimit } from "../dist/proto.js";
import { initializeWasmProvider } from "./wasm-provider-module.mjs";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

const fromHex = (hex) => Uint8Array.from(Buffer.from(hex, "hex"));
const assertSdkError = (expectedCode, expectedReason) => (error) => {
  assert.ok(error instanceof ReallyMeJoseError);
  assert.equal(error.code, expectedCode);
  if (expectedReason !== undefined) assert.equal(error.reason, expectedReason);
  return true;
};

test("SDK errors preserve public labels and expose protobuf codes", () => {
  const cases = [
    [ReallyMeJoseSdkErrorCode.INVALID_INPUT, "invalid-input", JoseSdkErrorCode.INVALID_INPUT],
    [ReallyMeJoseSdkErrorCode.PROVIDER_NOT_INSTALLED, "provider-not-installed", JoseSdkErrorCode.PROVIDER_NOT_INSTALLED],
    [ReallyMeJoseSdkErrorCode.PROVIDER_FAILURE, "provider-failure", JoseSdkErrorCode.PROVIDER_FAILURE],
    [ReallyMeJoseSdkErrorCode.MALFORMED_PROVIDER_RESPONSE, "malformed-provider-response", JoseSdkErrorCode.MALFORMED_PROVIDER_RESPONSE],
    [ReallyMeJoseSdkErrorCode.JOSE_FAILURE, "jose-failure", JoseSdkErrorCode.JOSE_FAILURE],
  ];
  for (const [code, expectedLabel, schemaCode] of cases) {
    const error = code === ReallyMeJoseSdkErrorCode.JOSE_FAILURE
      ? new ReallyMeJoseError(code, JoseErrorReason.JWS_INVALID_SIGNATURE)
      : new ReallyMeJoseError(code);
    assert.equal(error.code, expectedLabel);
    assert.equal(error.schemaCode, schemaCode);
    const isOperationFailure = schemaCode === JoseSdkErrorCode.JOSE_FAILURE;
    assert.equal(error.branch, isOperationFailure ? "primitive" : undefined);
    assert.equal(error.reason, isOperationFailure ? JoseErrorReason.JWS_INVALID_SIGNATURE : undefined);
  }
  const marker = "private-provider-error-detail";
  const invalid = new ReallyMeJoseError(marker, marker, marker);
  assert.equal(invalid.schemaCode, JoseSdkErrorCode.INVALID_INPUT);
  assert.equal(invalid.branch, undefined);
  assert.equal(invalid.reason, undefined);
  assert.doesNotMatch(invalid.message, /private-provider-error-detail/u);
  for (const reason of [JoseErrorReason.UNSPECIFIED, 9_999, "provider", undefined, null, { marker }]) {
    const malformed = new ReallyMeJoseError(ReallyMeJoseSdkErrorCode.JOSE_FAILURE, reason);
    assert.equal(malformed.schemaCode, JoseSdkErrorCode.MALFORMED_PROVIDER_RESPONSE);
    assert.equal(malformed.branch, undefined);
    assert.equal(malformed.reason, undefined);
  }
  for (const [name, reason] of Object.entries(JoseErrorReason)) {
    if (typeof reason !== "number" || reason === JoseErrorReason.UNSPECIFIED) continue;
    const error = new ReallyMeJoseError(ReallyMeJoseSdkErrorCode.JOSE_FAILURE, reason);
    const expected = name.startsWith("PROVIDER_") ? "provider" : name.startsWith("BACKEND_") ? "backend" : "primitive";
    assert.equal(error.branch, expected, name);
    assert.equal(error.reason, reason, name);
  }
});

test("production WASM provider and TypeScript facade", async (suite) => {
  await suite.test("fails closed before provider installation", () => {
    assert.throws(
      () => ReallyMeJose.encodeUnsignedJwt(textEncoder.encode("{}")),
      (error) => {
        assertSdkError("provider-not-installed")(error);
        assert.equal(error.schemaCode, JoseSdkErrorCode.PROVIDER_NOT_INSTALLED);
        assert.equal(error.branch, undefined);
        assert.equal(error.reason, undefined);
        return true;
      },
    );
  });

  await suite.test("rejects malformed, oversized, and aliased provider boundaries", () => {
    assert.throws(
      () => installReallyMeJoseWasmProvider(Object.create(null)),
      assertSdkError("provider-failure"),
    );
    assert.throws(
      () => installReallyMeJoseWasmProvider({
        get executeOperation() {
          throw new Error("private provider detail");
        },
      }),
      (error) => {
        assertSdkError("provider-failure")(error);
        assert.equal(error.schemaCode, JoseSdkErrorCode.PROVIDER_FAILURE);
        assert.doesNotMatch(error.message, /private provider detail/u);
        return true;
      },
    );

    let providerCalls = 0;
    installReallyMeJoseWasmProvider({
      executeOperation(request) {
        providerCalls += 1;
        return request;
      },
      executeOperationJson(request) {
        providerCalls += 1;
        return request;
      },
    });
    assert.throws(
      () => executeOperation(new Uint8Array(1_048_577)),
      assertSdkError("jose-failure", JoseErrorReason.COMMON_RESOURCE_LIMIT_EXCEEDED),
    );
    assert.equal(providerCalls, 0);
    assert.throws(
      () => executeOperation(new Uint8Array([1])),
      assertSdkError("provider-failure"),
    );
    assert.equal(providerCalls, 1);

    installReallyMeJoseWasmProvider({
      executeOperation() {
        return new Uint8Array([0]);
      },
      executeOperationJson() {
        return new Uint8Array([0]);
      },
    });
    assert.throws(
      () => ReallyMeJose.encodeUnsignedJwt(textEncoder.encode("{}")),
      assertSdkError("malformed-provider-response"),
    );
  });

  await suite.test("uses intrinsic byte ranges and rejects invalid backing storage", () => {
    class MisleadingView extends Uint8Array {
      get length() { return 1; }
      get buffer() { return new ArrayBuffer(1); }
      fill() { throw new Error("overridden fill"); }
    }
    const storage = new Uint8Array([1, 2, 3, 4]);
    bestEffortClear(new MisleadingView(storage.buffer, 1, 2));
    assert.deepEqual(storage, new Uint8Array([1, 0, 0, 4]));

    const detached = new Uint8Array(1);
    structuredClone(detached.buffer, { transfer: [detached.buffer] });
    const shared = new SharedArrayBuffer(1);
    Object.setPrototypeOf(shared, ArrayBuffer.prototype);
    const invalidViews = [
      Object.create(Uint8Array.prototype), new Proxy(storage, {}), detached,
      new Uint8Array(shared), Object.setPrototypeOf(new Uint16Array(1), Uint8Array.prototype),
    ];
    for (const invalid of invalidViews) {
      assert.throws(() => bestEffortClear(invalid), assertSdkError("invalid-input"));
      const supply = () => invalid;
      installReallyMeJoseWasmProvider({ executeOperation: supply, executeOperationJson: supply });
      assert.throws(() => executeOperation(storage), assertSdkError("provider-failure"));
    }
    let calls = 0;
    const alias = (request) => {
      calls += 1;
      const result = new MisleadingView(request.buffer);
      Object.defineProperty(request, "buffer", { value: new ArrayBuffer(1) });
      return result;
    };
    installReallyMeJoseWasmProvider({ executeOperation: alias, executeOperationJson: alias });
    assert.throws(() => executeOperation(new MisleadingView(1_048_577)),
      assertSdkError("jose-failure", JoseErrorReason.COMMON_RESOURCE_LIMIT_EXCEEDED));
    assert.equal(calls, 0);
    assert.throws(() => executeOperationJson(storage), assertSdkError("provider-failure"));
    assert.deepEqual(storage, new Uint8Array([1, 0, 0, 4]));
  });

  await suite.test("Buffer-backed provider results survive response cleanup", () => {
    for (const [operation, field, invoke] of [
      ["jwtDecodeUnsigned", "claimsJson", () => ReallyMeJose.decodeUnsignedJwt("a.b.")],
      ["jweDecrypt", "plaintext", () => ReallyMeJose.decryptJwe({
        compact: "a..b.c.d",
        keyManagementAlgorithm: JoseJweKeyManagementAlgorithm.DIRECT,
        contentEncryptionAlgorithm: JoseJweContentEncryptionAlgorithm.A128GCM,
        key: Buffer.alloc(16, 8),
      })],
    ]) {
      const expected = new Uint8Array([11, 22, 33]);
      let returned;
      const execute = () => {
        returned = Buffer.from(toBinary(JoseOperationResponseSchema, create(
          JoseOperationResponseSchema,
          { contractVersion: 2, response: { case: operation, value: {
            outcome: { case: "result", value: { [field]: expected } },
          } } },
        )));
        return returned;
      };
      installReallyMeJoseWasmProvider({ executeOperation: execute, executeOperationJson: execute });
      const actual = invoke();
      assert.deepEqual(actual, expected);
      assert.ok(returned.every((byte) => byte === 0));
      actual.fill(0);
    }
  });

  await suite.test("rejects unknown response fields at every contract layer", () => {
    for (const layer of ["response", "operation", "result", "error", "reason"]) {
      const message = create(JoseOperationResponseSchema, {
        contractVersion: 2,
        response: { case: "jwtDecodeUnsigned", value: { outcome: {
          case: "result", value: { claimsJson: new Uint8Array([123, 125]) },
        } } },
      });
      if (layer === "error" || layer === "reason") {
        message.response.value.outcome = {
          case: "error", value: {
            $typeName: "reallyme.jose.v1.JoseError",
            error: { case: "primitive", value: {
              $typeName: "reallyme.jose.v1.JosePrimitiveError", reason: JoseErrorReason.COMMON_INVALID_COMPACT,
            } },
          },
        };
      }
      const outcome = message.response.value.outcome;
      const target = layer === "response" ? message
        : layer === "operation" ? message.response.value
        : layer === "reason" ? outcome.value.error.value
        : outcome.value;
      target.$unknown = [{ no: 127, wireType: 0, data: new Uint8Array([1]) }];
      const execute = () => toBinary(JoseOperationResponseSchema, message);
      installReallyMeJoseWasmProvider({ executeOperation: execute, executeOperationJson: execute });
      assert.throws(
        () => ReallyMeJose.decodeUnsignedJwt("a.b."),
        assertSdkError("malformed-provider-response"),
        layer,
      );
    }
  });

  await suite.test("clears earlier copies when later input validation fails", (context) => {
    const cleared = [];
    const fill = Uint8Array.prototype.fill;
    context.mock.method(Uint8Array.prototype, "fill", function (value, ...rest) {
      if (value === 0 && this.length > 0) cleared.push(this);
      return Reflect.apply(fill, this, [value, ...rest]);
    });
    const privateKey = Buffer.alloc(32, 9);
    const claims = Buffer.from("{}");
    const jwk = Buffer.from("{}");
    for (const [expectedCopies, invoke] of [
      [1, () => ReallyMeJose.signJws({ algorithm: JoseSignatureAlgorithm.EDDSA, privateKey, payload: null })],
      [3, () => ReallyMeJose.signJwt({ claimsJson: claims, jwkJson: jwk, privateKey, headerOptions: { type: 123 } })],
      [2, () => ReallyMeJose.encryptJwe({
        keyManagementAlgorithm: JoseJweKeyManagementAlgorithm.DIRECT,
        contentEncryptionAlgorithm: JoseJweContentEncryptionAlgorithm.A128GCM,
        key: privateKey, plaintext: claims, agreementPartyUInfo: [],
      })],
      [1, () => ReallyMeJose.decryptJwe({
        compact: "a..b.c.d",
        keyManagementAlgorithm: JoseJweKeyManagementAlgorithm.DIRECT,
        contentEncryptionAlgorithm: JoseJweContentEncryptionAlgorithm.A128GCM,
        key: privateKey, headerPolicy: { expectedAgreementPartyUInfo: [] },
      })],
    ]) {
      cleared.length = 0;
      assert.throws(invoke, assertSdkError("invalid-input"));
      assert.equal(cleared.length, expectedCopies);
      assert.ok(cleared.every((bytes) => bytes.every((byte) => byte === 0)));
      assert.ok(privateKey.every((byte) => byte === 9));
      assert.equal(claims.toString(), "{}");
      assert.equal(jwk.toString(), "{}");
    }
  });

  const wasm = await initializeWasmProvider();
  installReallyMeJoseWasmProvider(wasm);

  await suite.test("optional headers preserve absent, empty, and explicitly omitted JWT types", () => {
    const key = new Uint8Array(16).fill(8);
    const plaintext = textEncoder.encode("presence");
    const base = { keyManagementAlgorithm: JoseJweKeyManagementAlgorithm.DIRECT,
      contentEncryptionAlgorithm: JoseJweContentEncryptionAlgorithm.A128GCM, key, plaintext };
    try {
      for (const values of [{}, { keyIdentifier: "", type: "", contentType: "" }]) {
        const compact = ReallyMeJose.encryptJwe({ ...base, ...values });
        const header = JSON.parse(Buffer.from(compact.split(".")[0], "base64url").toString("utf8"));
        assert.equal(Object.hasOwn(header, "kid"), Object.hasOwn(values, "keyIdentifier"));
        if (Object.hasOwn(values, "keyIdentifier")) {
          assert.equal(header.kid, ""); assert.equal(header.typ, ""); assert.equal(header.cty, "");
        }
      }
      assert.throws(() => ReallyMeJose.encryptJwe({ ...base, agreementPartyUInfo: new Uint8Array() }),
        assertSdkError("jose-failure", JoseErrorReason.JWE_INVALID_HEADER));
      const privateKey = fromHex("09".repeat(32));
      const jwkJson = textEncoder.encode('{"alg":"EdDSA","crv":"Ed25519","kty":"OKP","use":"sig","x":"_RckOFqgx1tk-3jNYC-h2ZH96_drE8WO1wLqyDXp9hg"}');
      const claimsJson = textEncoder.encode("{}");
      const options = { privateKey, jwkJson, claimsJson };
      try {
        for (const [headerOptions, expected] of [[undefined, "JWT"], [{}, undefined], [{ type: "example+jwt" }, "example+jwt"]]) {
          const compact = ReallyMeJose.signJwt({ ...options, headerOptions });
          const header = JSON.parse(Buffer.from(compact.split(".")[0], "base64url").toString("utf8"));
          assert.equal(header.typ, expected);
          assert.equal(Object.hasOwn(header, "typ"), expected !== undefined);
        }
        assert.throws(() => ReallyMeJose.signJwt({ ...options, headerOptions: { type: "" } }),
          assertSdkError("jose-failure", JoseErrorReason.JWT_INVALID_HEADER));
        assert.throws(() => ReallyMeJose.signJwt({ ...options, type: "ignored-legacy-field" }), assertSdkError("invalid-input"));
        assert.throws(() => ReallyMeJose.signJwt({ ...options, headerOptions: { typ: "ignored-field" } }), assertSdkError("invalid-input"));
      } finally { privateKey.fill(0); jwkJson.fill(0); claimsJson.fill(0); }
    } finally { key.fill(0); plaintext.fill(0); }
  });

  await suite.test("Buffer inputs retain caller ownership through signing and encryption", () => {
    const key = Buffer.alloc(16, 8);
    const plaintext = Buffer.from("caller-owned plaintext");
    const compact = ReallyMeJose.encryptJwe({
      keyManagementAlgorithm: JoseJweKeyManagementAlgorithm.DIRECT,
      contentEncryptionAlgorithm: JoseJweContentEncryptionAlgorithm.A128GCM,
      key, plaintext,
    });
    assert.ok(key.every((byte) => byte === 8));
    assert.equal(plaintext.toString(), "caller-owned plaintext");
    const decrypted = ReallyMeJose.decryptJwe({
      compact,
      keyManagementAlgorithm: JoseJweKeyManagementAlgorithm.DIRECT,
      contentEncryptionAlgorithm: JoseJweContentEncryptionAlgorithm.A128GCM,
      key,
    });
    assert.deepEqual(decrypted, new Uint8Array(plaintext));
    const privateKey = Buffer.alloc(32, 9);
    ReallyMeJose.signJws({ algorithm: JoseSignatureAlgorithm.EDDSA, privateKey, payload: plaintext });
    assert.ok(privateKey.every((byte) => byte === 9));
    assert.equal(plaintext.toString(), "caller-owned plaintext");
    for (const value of [key, plaintext, decrypted, privateKey]) value.fill(0);
  });

  await suite.test("raw WASM requires attached, non-shared request storage", () => {
    const request = create(JoseOperationRequestSchema, {
      operation: { case: "jwtDecodeUnsigned", value: { compact: "eyJhbGciOiJub25lIn0.e30." } },
    });
    for (const [invoke, input] of [
      [wasm.executeOperation, toBinary(JoseOperationRequestSchema, request)],
      [wasm.executeOperationJson, textEncoder.encode(toJsonString(JoseOperationRequestSchema, request))],
    ]) {
      const shared = new Uint8Array(new SharedArrayBuffer(input.length));
      shared.set(input);
      const detached = input.slice();
      structuredClone(detached.buffer, { transfer: [detached.buffer] });
      const resizable = new ArrayBuffer(input.length, { maxByteLength: input.length });
      const outOfBounds = new Uint8Array(resizable, 0, input.length);
      resizable.resize(0);
      const reject = (view) => {
        const { response } = fromBinary(JoseOperationResponseSchema, invoke(view));
        assert.equal(response.case, "boundaryError");
        assert.equal(response.value.error.value.reason, JoseErrorReason.COMMON_MALFORMED_PROTOBUF);
      };
      reject(shared);
      Object.setPrototypeOf(shared.buffer, ArrayBuffer.prototype);
      Object.defineProperty(shared, "buffer", { value: input.buffer });
      reject(shared);
      reject(detached);
      reject(outOfBounds);
      const { response } = fromBinary(JoseOperationResponseSchema, invoke(input));
      assert.equal(response.case, "jwtDecodeUnsigned");
    }
  });

  await suite.test("binary and ProtoJSON routes produce the same canonical response", () => {
    const request = create(JoseOperationRequestSchema, {
      operation: {
        case: "jwtDecodeUnsigned",
        value: {
          compact:
            "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ0eXBlc2NyaXB0In0.",
        },
      },
    });
    const binaryRequest = toBinary(JoseOperationRequestSchema, request);
    const jsonRequest = textEncoder.encode(toJsonString(JoseOperationRequestSchema, request));
    const binaryResponse = executeOperation(binaryRequest);
    const jsonResponse = executeOperationJson(jsonRequest);
    try {
      assert.deepEqual(jsonResponse, binaryResponse);
    } finally {
      binaryRequest.fill(0);
      jsonRequest.fill(0);
      binaryResponse.fill(0);
      jsonResponse.fill(0);
    }
  });

  await suite.test("JWS signs, verifies, clears its receipt, and returns a stable typed tamper error", (context) => {
    const privateKey = fromHex("09".repeat(32));
    const publicKey = fromHex(
      "fd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f618",
    );
    const payload = textEncoder.encode("reallyme-typescript-jws");
    const compact = ReallyMeJose.signJws({
      algorithm: JoseSignatureAlgorithm.EDDSA,
      privateKey,
      payload,
    });
    const expectedHeader = textEncoder.encode('{"alg":"EdDSA"}');
    const clearedReceiptParts = new Set();
    const fill = Uint8Array.prototype.fill;
    context.mock.method(Uint8Array.prototype, "fill", function (value, ...rest) {
      if (value === 0 && Buffer.from(this).equals(Buffer.from(expectedHeader))) {
        clearedReceiptParts.add("header");
      }
      if (value === 0 && Buffer.from(this).equals(Buffer.from(payload))) {
        clearedReceiptParts.add("payload");
      }
      return Reflect.apply(fill, this, [value, ...rest]);
    });
    ReallyMeJose.verifyJws({
      algorithm: JoseSignatureAlgorithm.EDDSA,
      compact,
      publicKey,
    });
    assert.deepEqual(clearedReceiptParts, new Set(["header", "payload"]));
    const tampered = compact.replace(/\.[^.]+$/, ".AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    assert.throws(
      () => ReallyMeJose.verifyJws({
        algorithm: JoseSignatureAlgorithm.EDDSA,
        compact: tampered,
        publicKey,
      }),
      assertSdkError("jose-failure", JoseErrorReason.JWS_INVALID_SIGNATURE),
    );
    assert.ok(privateKey.some((value) => value !== 0));
    privateKey.fill(0);
    publicKey.fill(0);
    payload.fill(0);
  });

  await suite.test("unsigned JWT encodes, decodes, and rejects a signed-path token", () => {
    const claims = textEncoder.encode('{"iss":"did:me:issuer","sub":"typescript"}');
    const compact = ReallyMeJose.encodeUnsignedJwt(claims);
    const decoded = ReallyMeJose.decodeUnsignedJwt(compact);
    assert.deepEqual(decoded, claims);
    assert.throws(
      () => ReallyMeJose.decodeUnsignedJwt(`${compact}AAAA`),
      assertSdkError("jose-failure", JoseErrorReason.COMMON_INVALID_COMPACT),
    );
    claims.fill(0);
    decoded.fill(0);
  });

  await suite.test("signed JWT round-trips through explicit signature-only policy", () => {
    const privateKey = fromHex("09".repeat(32));
    const publicKey = fromHex(
      "fd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f618",
    );
    const claims = textEncoder.encode('{"sub":"reallyme-typescript-signed"}');
    const jwk = textEncoder.encode(
      '{"alg":"EdDSA","crv":"Ed25519","kid":"k-ed","kty":"OKP","use":"sig","x":"_RckOFqgx1tk-3jNYC-h2ZH96_drE8WO1wLqyDXp9hg"}',
    );
    const compact = ReallyMeJose.signJwt({ claimsJson: claims, jwkJson: jwk, privateKey });
    const verified = ReallyMeJose.verifyJwt({
      compact,
      jwkJson: jwk,
      publicKey,
      verification: { mode: "signatureOnly" },
    });
    assert.deepEqual(verified, claims);
    privateKey.fill(0);
    publicKey.fill(0);
    claims.fill(0);
    jwk.fill(0);
    verified.fill(0);
  });

  await suite.test("temporal JWT verification binds configured issuer and subject", () => {
    const privateKey = fromHex("09".repeat(32));
    const publicKey = fromHex(
      "fd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f618",
    );
    const jwk = textEncoder.encode(
      '{"alg":"EdDSA","crv":"Ed25519","kid":"k-ed","kty":"OKP","use":"sig","x":"_RckOFqgx1tk-3jNYC-h2ZH96_drE8WO1wLqyDXp9hg"}',
    );
    const claims = textEncoder.encode(
      '{"aud":"recipient","iss":"trusted","sub":"alice","exp":1720000100}',
    );
    const compact = ReallyMeJose.signJwt({ claimsJson: claims, jwkJson: jwk, privateKey });
    const basePolicy = {
      verificationTimeUnixSeconds: 1720000000n,
      expectedAudience: "recipient",
    };
    const verify = (temporalPolicy) => ReallyMeJose.verifyJwt({
      compact,
      jwkJson: jwk,
      publicKey,
      verification: { mode: "claims", policy: temporalPolicy },
    });

    const temporal = ReallyMeJose.verifyJwt({ compact, jwkJson: jwk, publicKey,
      verification: { mode: "temporalOnly", policy: { verificationTimeUnixSeconds: 1720000000n } },
    });
    assert.deepEqual(temporal, claims);
    temporal.fill(0);
    assert.throws(() => ReallyMeJose.verifyJwt({ compact, jwkJson: jwk, publicKey,
      verification: { mode: "temporalOnly", policy: { verificationTimeUnixSeconds: 1720000200n, clockSkewSeconds: 0n } },
    }), assertSdkError("jose-failure", JoseErrorReason.JWT_EXPIRED));
    const unconstrained = verify(basePolicy);
    assert.deepEqual(unconstrained, claims);
    const constrained = verify({
      ...basePolicy,
      expectedIssuer: "trusted",
      expectedSubject: "alice",
    });
    assert.deepEqual(constrained, claims);
    for (const field of ["expectedIssuer", "expectedSubject"]) {
      assert.throws(
        () => verify({ ...basePolicy, [field]: "" }),
        assertSdkError("jose-failure", JoseErrorReason.JWT_INVALID_VERIFICATION_POLICY),
      );
    }
    assert.throws(
      () => verify({ ...basePolicy, expectedIssuer: "other" }),
      assertSdkError("jose-failure", JoseErrorReason.JWT_ISSUER_MISMATCH),
    );
    assert.throws(
      () => verify({ ...basePolicy, expectedSubject: "bob" }),
      assertSdkError("jose-failure", JoseErrorReason.JWT_SUBJECT_MISMATCH),
    );

    const noExpiration = textEncoder.encode('{"aud":"recipient"}');
    const noExpirationCompact = ReallyMeJose.signJwt({
      claimsJson: noExpiration,
      jwkJson: jwk,
      privateKey,
    });
    assert.throws(
      () => ReallyMeJose.verifyJwt({
        compact: noExpirationCompact,
        jwkJson: jwk,
        publicKey,
        verification: { mode: "claims", policy: basePolicy },
      }),
      assertSdkError("jose-failure", JoseErrorReason.JWT_MISSING_REQUIRED_TEMPORAL_CLAIM),
    );
    privateKey.fill(0);
    publicKey.fill(0);
    jwk.fill(0);
    claims.fill(0);
    noExpiration.fill(0);
    unconstrained.fill(0);
    constrained.fill(0);
  });

  await suite.test("direct JWE round-trips and fails closed on a tampered tag", () => {
    const key = new Uint8Array(16).fill(8);
    const plaintext = textEncoder.encode("reallyme-typescript-jwe");
    const compact = ReallyMeJose.encryptJwe({
      keyManagementAlgorithm: JoseJweKeyManagementAlgorithm.DIRECT,
      contentEncryptionAlgorithm: JoseJweContentEncryptionAlgorithm.A128GCM,
      key,
      plaintext,
      keyIdentifier: "typescript-key",
    });
    const decrypted = ReallyMeJose.decryptJwe({
      compact,
      keyManagementAlgorithm: JoseJweKeyManagementAlgorithm.DIRECT,
      contentEncryptionAlgorithm: JoseJweContentEncryptionAlgorithm.A128GCM,
      key,
      headerPolicy: {
        requireKeyIdentifier: true,
        expectedKeyIdentifier: "typescript-key",
      },
    });
    assert.equal(textDecoder.decode(decrypted), "reallyme-typescript-jwe");
    const parts = compact.split(".");
    assert.equal(parts.length, 5);
    parts[4] = "AAAAAAAAAAAAAAAAAAAAAA";
    assert.throws(
      () => ReallyMeJose.decryptJwe({
        compact: parts.join("."),
        keyManagementAlgorithm: JoseJweKeyManagementAlgorithm.DIRECT,
        contentEncryptionAlgorithm: JoseJweContentEncryptionAlgorithm.A128GCM,
        key,
      }),
      assertSdkError("jose-failure", JoseErrorReason.JWE_DECRYPT_FAILED),
    );
    key.fill(0);
    plaintext.fill(0);
    decrypted.fill(0);
  });

  await suite.test("direct JWE applies negotiated raw DEFLATE compression", () => {
    const key = new Uint8Array(32).fill(6);
    const plaintext = textEncoder.encode("credential-".repeat(64));
    const compact = ReallyMeJose.encryptJwe({
      keyManagementAlgorithm: JoseJweKeyManagementAlgorithm.DIRECT,
      contentEncryptionAlgorithm: JoseJweContentEncryptionAlgorithm.A256GCM,
      compressionAlgorithm: JoseJweCompressionAlgorithm.DEFLATE,
      key,
      plaintext,
    });
    assert.throws(
      () => ReallyMeJose.decryptJwe({
        compact,
        keyManagementAlgorithm: JoseJweKeyManagementAlgorithm.DIRECT,
        contentEncryptionAlgorithm: JoseJweContentEncryptionAlgorithm.A256GCM,
        key,
      }),
      assertSdkError("jose-failure", JoseErrorReason.JWE_UNSUPPORTED_COMPRESSION_ALGORITHM),
    );
    const decrypted = ReallyMeJose.decryptJwe({
      compact,
      keyManagementAlgorithm: JoseJweKeyManagementAlgorithm.DIRECT,
      contentEncryptionAlgorithm: JoseJweContentEncryptionAlgorithm.A256GCM,
      key,
      headerPolicy: {
        allowedCompressionAlgorithms: [JoseJweCompressionAlgorithm.DEFLATE],
      },
    });
    assert.deepEqual(decrypted, plaintext);
    key.fill(0);
    plaintext.fill(0);
    decrypted.fill(0);
  });

  await suite.test("malformed option and policy objects return typed input errors", () => {
    for (const options of [null, undefined, [], "invalid"]) {
      for (const method of ["signJws", "verifyJws", "signJwt", "verifyJwt", "encryptJwe", "decryptJwe"]) {
        assert.throws(() => ReallyMeJose[method](options), assertSdkError("invalid-input"));
      }
    }
    for (const headerPolicy of [null, [], { acceptedTypes: "JWT" }, { acceptedTypes: null }, { acceptedTypes: [null] }]) {
      assert.throws(() => ReallyMeJose.verifyJwt({
        compact: "a.b.c", jwkJson: new Uint8Array(), publicKey: new Uint8Array(), headerPolicy,
      }), assertSdkError("invalid-input"));
    }
  });

  await suite.test("unknown and inherited facade fields cannot disable policy constraints", () => {
    let calls = 0;
    const unavailable = () => { calls += 1; return new Uint8Array(); };
    installReallyMeJoseWasmProvider({ executeOperation: unavailable, executeOperationJson: unavailable });
    const signature = { algorithm: JoseSignatureAlgorithm.EDDSA, privateKey: new Uint8Array(), payload: new Uint8Array() };
    const verification = { compact: "a.b.c", jwkJson: new Uint8Array(), publicKey: new Uint8Array(), verification: { mode: "signatureOnly" } };
    const encryption = { keyManagementAlgorithm: JoseJweKeyManagementAlgorithm.DIRECT,
      contentEncryptionAlgorithm: JoseJweContentEncryptionAlgorithm.A128GCM,
      key: new Uint8Array(16), plaintext: new Uint8Array() };
    try {
      for (const [method, options] of [
        ["signJws", signature],
        ["verifyJws", { algorithm: JoseSignatureAlgorithm.EDDSA, compact: "a.b.c", publicKey: new Uint8Array() }],
        ["signJwt", { claimsJson: new Uint8Array(), jwkJson: new Uint8Array(), privateKey: new Uint8Array() }],
        ["verifyJwt", verification],
        ["encryptJwe", encryption],
        ["decryptJwe", { compact: "a..b.c.d", keyManagementAlgorithm: encryption.keyManagementAlgorithm,
          contentEncryptionAlgorithm: encryption.contentEncryptionAlgorithm, key: encryption.key }],
      ]) {
        for (const extra of [{ unknownOption: true }, { [Symbol("unknown")]: true }, JSON.parse('{"__proto__":{}}')]) {
          assert.throws(() => ReallyMeJose[method]({ ...options, ...extra }), assertSdkError("invalid-input"));
        }
      }
      for (const headerPolicy of [
        { acceptedTypes: null },
        { allowMissingTyp: true },
        { acceptedTypes: ["JWT"], unexpected: true },
      ]) {
        assert.throws(() => ReallyMeJose.verifyJwt({ ...verification, headerPolicy }), assertSdkError("invalid-input"));
      }
      assert.throws(() => ReallyMeJose.verifyJwt({ ...verification, verification: { mode: "claims", policy: { verificationTimeUnixSeconds: 1n, expectedAudience: "recipient", expected_issuer: "required" } },
      }), assertSdkError("invalid-input"));
      for (const headerPolicy of [{ allowedCompressionAlgorithms: null }, { expected_kid: "required" }]) {
        assert.throws(() => ReallyMeJose.decryptJwe({ compact: "a..b.c.d", key: encryption.key,
          keyManagementAlgorithm: encryption.keyManagementAlgorithm,
          contentEncryptionAlgorithm: encryption.contentEncryptionAlgorithm, headerPolicy,
        }), assertSdkError("invalid-input"));
      }
      assert.throws(() => ReallyMeJose.decryptJwe({ compact: "a..b.c.d", key: encryption.key,
        keyManagementAlgorithm: encryption.keyManagementAlgorithm,
        contentEncryptionAlgorithm: encryption.contentEncryptionAlgorithm,
        headerPolicy: { allowedCompressionAlgorithms: new Array(JoseContractLimit.COMPACT_BYTES + 1) },
      }), assertSdkError("jose-failure", JoseErrorReason.COMMON_RESOURCE_LIMIT_EXCEEDED));
      assert.throws(() => ReallyMeJose.decryptJwe({ compact: "a..b.c.d", key: encryption.key,
        keyManagementAlgorithm: encryption.keyManagementAlgorithm,
        contentEncryptionAlgorithm: encryption.contentEncryptionAlgorithm,
        headerPolicy: { allowedCompressionAlgorithms: new Array(JoseContractLimit.COMPACT_BYTES - 100) },
      }), assertSdkError("invalid-input"));
      const inherited = Object.assign(Object.create({ verification: { mode: "signatureOnly" } }), verification);
      assert.throws(() => ReallyMeJose.verifyJwt(inherited), assertSdkError("invalid-input"));
      let getterCalls = 0;
      const accessor = { ...verification };
      Object.defineProperty(accessor, "jwkJson", { get() { getterCalls += 1; return new Uint8Array(); } });
      assert.throws(() => ReallyMeJose.verifyJwt(accessor), assertSdkError("invalid-input"));
      assert.equal(getterCalls, 0);
      const previous = Object.getOwnPropertyDescriptor(Object.prototype, "verification");
      try {
        Object.defineProperty(Object.prototype, "verification", { value: { mode: "signatureOnly" }, configurable: true });
        assert.throws(() => ReallyMeJose.verifyJwt({ compact: "a.b.c", jwkJson: new Uint8Array(),
          publicKey: new Uint8Array(),
        }), assertSdkError("invalid-input"));
      } finally {
        if (previous === undefined) Reflect.deleteProperty(Object.prototype, "verification");
        else Object.defineProperty(Object.prototype, "verification", previous);
      }
      for (const mode of [undefined, null, {}, { mode: "unknown" },
        { mode: "signatureOnly", policy: {} }, { mode: "claims" },
        { mode: "temporalOnly", policy: { verificationTimeUnixSeconds: 0n } },
        { mode: "temporalOnly", policy: { verificationTimeUnixSeconds: 1n, expectedAudience: "ignored" } }]) {
        assert.throws(() => ReallyMeJose.verifyJwt({ ...verification, verification: mode }), assertSdkError("invalid-input"));
      }
      assert.equal(calls, 0);
    } finally { installReallyMeJoseWasmProvider(wasm); encryption.key.fill(0); }
  });

  await suite.test("runtime enum and temporal-policy validation reject malicious JS input", () => {
    assert.throws(
      () => ReallyMeJose.verifyJws({
        algorithm: 999,
        compact: "a.b.c",
        publicKey: new Uint8Array(),
      }),
      assertSdkError("invalid-input"),
    );
    assert.throws(
      () => ReallyMeJose.verifyJwt({
        compact: "a.b.c",
        jwkJson: new Uint8Array(),
        publicKey: new Uint8Array(),
        verification: { mode: "claims", policy: {
          verificationTimeUnixSeconds: 0n,
          expectedAudience: "required-audience",
        } },
      }),
      assertSdkError("invalid-input"),
    );
    assert.throws(() => bestEffortClear([]), assertSdkError("invalid-input"));
    const bytes = new Uint8Array([1, 2, 3]);
    bestEffortClear(bytes);
    assert.deepEqual(bytes, new Uint8Array(3));
  });

  await suite.test("WASM provider rejects inherited prototype exports and poisons after traps", () => {
    const previousExecute = Object.getOwnPropertyDescriptor(Object.prototype, "executeOperation");
    const previousJson = Object.getOwnPropertyDescriptor(Object.prototype, "executeOperationJson");
    try {
      Object.defineProperty(Object.prototype, "executeOperation", {
        value: () => new Uint8Array([1]),
        configurable: true,
      });
      Object.defineProperty(Object.prototype, "executeOperationJson", {
        value: () => new Uint8Array([1]),
        configurable: true,
      });
      assert.throws(
        () => installReallyMeJoseWasmProvider({}),
        assertSdkError("provider-failure"),
      );
    } finally {
      if (previousExecute === undefined) Reflect.deleteProperty(Object.prototype, "executeOperation");
      else Object.defineProperty(Object.prototype, "executeOperation", previousExecute);
      if (previousJson === undefined) Reflect.deleteProperty(Object.prototype, "executeOperationJson");
      else Object.defineProperty(Object.prototype, "executeOperationJson", previousJson);
    }

    let trapCalls = 0;
    const trappingModule = {
      executeOperation() {
        trapCalls += 1;
        throw new WebAssembly.RuntimeError("unreachable");
      },
      executeOperationJson() {
        trapCalls += 1;
        return new Uint8Array([1]);
      },
    };
    let throwingNameCalls = 0;
    const throwingNameModule = {
      executeOperation() {
        throwingNameCalls += 1;
        const hostile = new Error("hostile");
        Object.defineProperty(hostile, "name", {
          get() {
            throw new TypeError("untyped getter failure");
          },
        });
        throw hostile;
      },
      executeOperationJson() {
        throwingNameCalls += 1;
        return new Uint8Array([1]);
      },
    };
    let throwingProxyCalls = 0;
    const throwingProxyModule = {
      executeOperation() {
        throwingProxyCalls += 1;
        throw new Proxy(
          {},
          {
            getPrototypeOf() {
              throw new TypeError("untyped proxy failure");
            },
          },
        );
      },
      executeOperationJson() {
        throwingProxyCalls += 1;
        return new Uint8Array([1]);
      },
    };
    const originalWasm = wasm;
    try {
      installReallyMeJoseWasmProvider(trappingModule);
      assert.throws(() => executeOperation(new Uint8Array([1])), assertSdkError("provider-failure"));
      assert.equal(trapCalls, 1);
      // Poisoned module must fail closed without re-entering either export.
      assert.throws(() => executeOperation(new Uint8Array([1])), assertSdkError("provider-failure"));
      assert.throws(() => executeOperationJson(new Uint8Array([1])), assertSdkError("provider-failure"));
      assert.equal(trapCalls, 1);

      // Hostile thrown error with a throwing `.name` getter must never leak an untyped exception.
      installReallyMeJoseWasmProvider(throwingNameModule);
      assert.throws(() => executeOperation(new Uint8Array([1])), assertSdkError("provider-failure"));
      assert.equal(throwingNameCalls, 1);
      assert.throws(() => executeOperation(new Uint8Array([1])), assertSdkError("provider-failure"));
      assert.equal(throwingNameCalls, 1);

      // Hostile thrown Proxy with throwing `getPrototypeOf` must fail closed and poison the module.
      installReallyMeJoseWasmProvider(throwingProxyModule);
      assert.throws(() => executeOperation(new Uint8Array([1])), assertSdkError("provider-failure"));
      assert.equal(throwingProxyCalls, 1);
      assert.throws(() => executeOperation(new Uint8Array([1])), assertSdkError("provider-failure"));
      assert.equal(throwingProxyCalls, 1);
    } finally {
      installReallyMeJoseWasmProvider(originalWasm);
    }

    // Raw WASM boundary must resist fluctuating/lying `.length` getters and non-Uint8Array inputs without trapping.
    const fluctuating = new Uint8Array([1, 2, 3, 4]);
    let lengthReads = 0;
    Object.defineProperty(fluctuating, "length", {
      get() {
        lengthReads += 1;
        return lengthReads === 1 ? 4 : 999_999;
      },
    });
    const fluctuatingResponse = fromBinary(
      JoseOperationResponseSchema,
      originalWasm.executeOperation(fluctuating),
    );
    assert.equal(lengthReads, 0);
    assert.equal(fluctuatingResponse.response.case, "boundaryError");

    const oversizedLying = new Uint8Array(2 * 1024 * 1024);
    Object.defineProperty(oversizedLying, "length", { get: () => 4 });
    const oversizedResponse = fromBinary(
      JoseOperationResponseSchema,
      originalWasm.executeOperation(oversizedLying),
    );
    assert.equal(oversizedResponse.response.case, "boundaryError");
    assert.equal(
      oversizedResponse.response.value.error.value.reason,
      JoseErrorReason.COMMON_RESOURCE_LIMIT_EXCEEDED,
    );

    const hostileProxy = new Proxy(
      {},
      {
        get() {
          throw new TypeError("hostile");
        },
        getPrototypeOf() {
          throw new TypeError("hostile");
        },
      },
    );
    for (const badInput of [new Uint16Array(4), { length: 4 }, hostileProxy]) {
      const badResponse = fromBinary(
        JoseOperationResponseSchema,
        originalWasm.executeOperation(badInput),
      );
      assert.equal(badResponse.response.case, "boundaryError");
      assert.equal(
        badResponse.response.value.error.value.reason,
        JoseErrorReason.COMMON_MALFORMED_PROTOBUF,
      );
    }
  });
});
