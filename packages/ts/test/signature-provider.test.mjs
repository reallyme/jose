// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import { installReallyMeCodecWasmProvider } from "@reallyme/codec";
import * as codecWasm from "@reallyme/codec/wasm/reallyme_codec_wasm.js";
import { installReallyMeWasmProvider, ReallyMeJwk, ReallyMeSlhDsa } from "@reallyme/crypto";
import * as cryptoWasm from "@reallyme/crypto/wasm/reallyme_crypto_wasm.js";
import { createReallyMeCryptoSignatureProvider, installReallyMeJoseWasmProvider,
  JoseErrorReason, JoseSignatureAlgorithm, ReallyMeJose, ReallyMeJoseError,
  ReallyMeJoseSdkErrorCode, signJwsWithProvider, signJwtWithProvider } from "../dist/index.js";
import { JoseSignatureEncoding } from "../dist/proto.js";
import { initializeWasmProvider } from "./wasm-provider-module.mjs";

installReallyMeJoseWasmProvider(await initializeWasmProvider());
codecWasm.initSync({ module: readFileSync(new URL(import.meta.resolve("@reallyme/codec/wasm/reallyme_codec_wasm_bg.wasm"))) });
installReallyMeCodecWasmProvider(codecWasm);
const utf8 = (text) => new TextEncoder().encode(text);
const secret = () => new Uint8Array(32).fill(23);
const claims = () => utf8('{ "sub":"synthetic", "aud":"test" }');
const algorithms = [
  [JoseSignatureAlgorithm.EDDSA, "Ed25519", "EdDSA"],
  [JoseSignatureAlgorithm.ES256, "P-256", "ES256"],
  [JoseSignatureAlgorithm.ES256K, "secp256k1", "ES256K"],
];
const jwkFor = (curve, provider) => utf8(JSON.stringify(ReallyMeJwk.toJwk(curve, provider.publicKey)));
const typedFailure = (reason) => (error) => {
  assert.ok(error instanceof ReallyMeJoseError);
  assert.equal(error.reason, reason);
  return true;
};

test("published Crypto SDK signatures preserve exact JWS bytes for all three algorithms", async () => {
  for (const [algorithm, curve, label] of algorithms) {
    const privateKey = secret();
    const provider = createReallyMeCryptoSignatureProvider(algorithm, privateKey);
    try {
      const protectedHeaderJson = utf8(`{ "typ":"JWT", "alg":"${label}" }`);
      const payload = claims();
      const compact = await signJwsWithProvider({ protectedHeaderJson, payload }, provider);
      const [header, body] = compact.split(".");
      assert.deepEqual(Buffer.from(header, "base64url"), Buffer.from(protectedHeaderJson));
      assert.deepEqual(Buffer.from(body, "base64url"), Buffer.from(payload));
      ReallyMeJose.verifyJwt({ compact, jwkJson: jwkFor(curve, provider), publicKey: provider.publicKey,
        verification: { mode: "signatureOnly" } });
      assert.deepEqual(privateKey, secret());
    } finally { provider.dispose(); privateKey.fill(0); }
  }
});

test("published Crypto SDK JWT signatures match the existing Rust route byte for byte", async () => {
  for (const [algorithm, curve] of algorithms) {
    const privateKey = secret();
    const provider = createReallyMeCryptoSignatureProvider(algorithm, privateKey);
    try {
      const options = { claimsJson: claims(), jwkJson: jwkFor(curve, provider) };
      const compact = await signJwtWithProvider(options, provider);
      assert.equal(compact, ReallyMeJose.signJwt({ ...options, privateKey }));
      ReallyMeJose.verifyJwt({ compact, jwkJson: options.jwkJson, publicKey: provider.publicKey,
        verification: { mode: "signatureOnly" } });
    } finally { provider.dispose(); privateKey.fill(0); }
  }
});

test("ML-DSA provider JWTs use the selected AKP algorithm and signature size", async () => {
  const seedWithoutProvider = secret();
  try {
    assert.throws(() => createReallyMeCryptoSignatureProvider(JoseSignatureAlgorithm.ML_DSA_65, seedWithoutProvider),
      typedFailure(JoseErrorReason.PROVIDER_UNSUPPORTED));
  } finally { seedWithoutProvider.fill(0); }
  cryptoWasm.initSync({ module: readFileSync(new URL(import.meta.resolve("@reallyme/crypto/wasm/reallyme_crypto_wasm_bg.wasm"))) });
  installReallyMeWasmProvider(cryptoWasm);
  for (const [algorithm, name, signatureBytes] of [
    [JoseSignatureAlgorithm.ML_DSA_44, "ML-DSA-44", 2420],
    [JoseSignatureAlgorithm.ML_DSA_65, "ML-DSA-65", 3309],
    [JoseSignatureAlgorithm.ML_DSA_87, "ML-DSA-87", 4627],
  ]) {
    const privateKey = new Uint8Array(32);
    const provider = createReallyMeCryptoSignatureProvider(algorithm, privateKey);
    try {
      const publicKey = provider.publicKey;
      const vector = new URL(`../../../vectors/rfc9964-${name.slice(-2)}.jws`, import.meta.url);
      ReallyMeJose.verifyJws({ algorithm, compact: readFileSync(vector, "ascii").trimEnd(), publicKey });
      const jwkJson = utf8(JSON.stringify({ kty: "AKP", alg: name, pub: Buffer.from(publicKey).toString("base64url") }));
      const options = { claimsJson: claims(), jwkJson };
      const compact = await signJwtWithProvider(options, provider);
      assert.equal(ReallyMeJose.signJwt({ ...options, privateKey }), compact);
      const [header, payload, signature] = compact.split(".");
      assert.equal(JSON.parse(Buffer.from(header, "base64url").toString()).alg, name);
      const bytes = Buffer.from(signature, "base64url");
      assert.equal(bytes.length, signatureBytes);
      const verify = (token) => ReallyMeJose.verifyJwt({ compact: token, jwkJson, publicKey,
        verification: { mode: "signatureOnly" } });
      verify(compact);
      const shortSignature = bytes.subarray(1).toString("base64url");
      assert.throws(() => verify(`${header}.${payload}.${shortSignature}`), typedFailure(JoseErrorReason.JWT_INVALID_SIGNATURE));
      const rawJws = ReallyMeJose.signJws({ algorithm, privateKey, payload: claims() });
      const protectedHeaderJson = Buffer.from(rawJws.split(".")[0], "base64url");
      const jws = await signJwsWithProvider({ protectedHeaderJson, payload: claims() }, provider);
      ReallyMeJose.verifyJws({ algorithm, compact: jws, publicKey });
      assert.equal(jws, rawJws);
    } finally { provider.dispose(); privateKey.fill(0); }
  }
});

test("SLH-DSA accepts expanded FIPS keys and verifies the exact FIPS algorithm name", async () => {
  for (const [algorithm, name, seedBytes, signatureBytes] of [
    [JoseSignatureAlgorithm.SLH_DSA_SHA2_128F, "SLH-DSA-SHA2-128f", 16, 17088],
    [JoseSignatureAlgorithm.SLH_DSA_SHAKE_192F, "SLH-DSA-SHAKE-192f", 24, 35664],
    [JoseSignatureAlgorithm.SLH_DSA_SHAKE_256F, "SLH-DSA-SHAKE-256f", 32, 49856],
  ]) {
    const skSeed = new Uint8Array(seedBytes).fill(23);
    const skPrf = new Uint8Array(seedBytes).fill(24);
    const pkSeed = new Uint8Array(seedBytes).fill(25);
    const pair = ReallyMeSlhDsa.deriveKeyPair(name, skSeed, skPrf, pkSeed);
    try {
      const provider = createReallyMeCryptoSignatureProvider(algorithm, pair.secretKey);
      try {
        const publicKey = provider.publicKey;
        assert.deepEqual(publicKey, pair.publicKey);
        const jwkJson = utf8(JSON.stringify({ kty: "AKP", alg: name, pub: Buffer.from(publicKey).toString("base64url") }));
        const options = { claimsJson: claims(), jwkJson };
        const compact = await signJwtWithProvider(options, provider);
        assert.equal(ReallyMeJose.signJwt({ ...options, privateKey: pair.secretKey }), compact);
        assert.equal(Buffer.from(compact.split(".")[2], "base64url").length, signatureBytes);
        ReallyMeJose.verifyJwt({ compact, jwkJson, publicKey, verification: { mode: "signatureOnly" } });
      } finally { provider.dispose(); }
      pair.secretKey[pair.secretKey.length - 1] ^= 1;
      assert.throws(() => createReallyMeCryptoSignatureProvider(algorithm, pair.secretKey), ReallyMeJoseError);
    } finally { pair.secretKey.fill(0); skSeed.fill(0); skPrf.fill(0); pkSeed.fill(0); }
  }
});

test("async signing snapshots caller inputs and clears transferred message and signature", async () => {
  const software = createReallyMeCryptoSignatureProvider(JoseSignatureAlgorithm.ES256, secret());
  const options = { claimsJson: claims(), jwkJson: jwkFor("P-256", software) };
  const expected = ReallyMeJose.signJwt({ ...options, privateKey: secret() });
  let message;
  let signature;
  const provider = { algorithm: software.algorithm, publicKey: software.publicKey,
    async sign(bytes) {
      message = bytes;
      options.claimsJson.fill(0);
      options.jwkJson.fill(0);
      await Promise.resolve();
      const result = software.sign(bytes);
      signature = result.signature;
      return result;
    } };
  try {
    assert.equal(await signJwtWithProvider(options, provider), expected);
    assert.ok(message.every((byte) => byte === 0));
    assert.ok(signature.every((byte) => byte === 0));
  } finally { software.dispose(); }
});

test("provider rejection clears preparation and redacts backend diagnostics", async () => {
  const software = createReallyMeCryptoSignatureProvider(JoseSignatureAlgorithm.ES256, secret());
  let message;
  const provider = { algorithm: software.algorithm, publicKey: software.publicKey,
    async sign(bytes) { message = bytes; throw new Error("synthetic private backend detail"); } };
  try {
    await assert.rejects(signJwtWithProvider({ claimsJson: claims(), jwkJson: jwkFor("P-256", software) }, provider), (error) => {
      assert.ok(error instanceof ReallyMeJoseError);
      assert.equal(error.code, ReallyMeJoseSdkErrorCode.PROVIDER_FAILURE);
      assert.doesNotMatch(String(error), /synthetic private/u);
      return true;
    });
    assert.ok(message.every((byte) => byte === 0));
  } finally { software.dispose(); }
});

test("invalid headers and public-key bindings fail before invoking a provider", async () => {
  const software = createReallyMeCryptoSignatureProvider(JoseSignatureAlgorithm.ES256, secret());
  const other = createReallyMeCryptoSignatureProvider(JoseSignatureAlgorithm.ES256, new Uint8Array(32).fill(24));
  let calls = 0;
  const provider = { algorithm: software.algorithm, publicKey: software.publicKey,
    sign(bytes) { calls++; return software.sign(bytes); } };
  try {
    await assert.rejects(signJwsWithProvider({ protectedHeaderJson: utf8('{"alg":"none"}'), payload: claims() }, provider),
      typedFailure(JoseErrorReason.JWS_HEADER_MISMATCH));
    await assert.rejects(signJwtWithProvider({ claimsJson: claims(), jwkJson: jwkFor("P-256", other) }, provider),
      typedFailure(JoseErrorReason.JWT_SIGNING_KEY_MISMATCH));
    assert.equal(calls, 0);
  } finally { software.dispose(); other.dispose(); }
});

test("completion rejects forged signatures and clears the provider's output on failure", async () => {
  const software = createReallyMeCryptoSignatureProvider(JoseSignatureAlgorithm.ES256, secret());
  const signature = new Uint8Array(64).fill(1);
  const provider = { algorithm: software.algorithm, publicKey: software.publicKey,
    sign() { return { signature, encoding: JoseSignatureEncoding.FIXED_WIDTH }; } };
  try {
    await assert.rejects(signJwtWithProvider({ claimsJson: claims(), jwkJson: jwkFor("P-256", software) }, provider),
      typedFailure(JoseErrorReason.JWT_SIGNING_KEY_MISMATCH));
    assert.ok(signature.every((byte) => byte === 0));
  } finally { software.dispose(); }
});

test("disposed software key owners fail closed and never clear the caller's key", () => {
  const privateKey = secret();
  const provider = createReallyMeCryptoSignatureProvider(JoseSignatureAlgorithm.EDDSA, privateKey);
  assert.equal(JSON.stringify(provider), '"ReallyMeCryptoSignatureProvider(<redacted>)"');
  provider.dispose();
  provider.dispose();
  assert.throws(() => provider.sign(claims()), (error) => error instanceof ReallyMeJoseError && error.code === ReallyMeJoseSdkErrorCode.PROVIDER_FAILURE);
  assert.deepEqual(privateKey, secret());
  assert.throws(() => createReallyMeCryptoSignatureProvider(JoseSignatureAlgorithm.EDDSA, new Uint8Array(31)), ReallyMeJoseError);
  privateKey.fill(0);
});

test("malformed provider metadata still clears transferred signatures", async () => {
  const software = createReallyMeCryptoSignatureProvider(JoseSignatureAlgorithm.ES256, secret());
  try {
    for (const metadata of [
      { encoding: "invalid" },
      { encoding: 999 },
      { encoding: JoseSignatureEncoding.FIXED_WIDTH, extra: true },
    ]) {
      const signature = new Uint8Array(64).fill(1);
      const provider = { algorithm: software.algorithm, publicKey: software.publicKey,
        sign() { return { signature, ...metadata }; } };
      await assert.rejects(signJwtWithProvider({ claimsJson: claims(), jwkJson: jwkFor("P-256", software) }, provider), ReallyMeJoseError);
      assert.ok(signature.every((byte) => byte === 0));
    }
    const provider = { algorithm: software.algorithm, publicKey: software.publicKey,
      sign() { return new Proxy({}, { getOwnPropertyDescriptor() { throw new Error("synthetic backend detail"); } }); } };
    await assert.rejects(signJwtWithProvider({ claimsJson: claims(), jwkJson: jwkFor("P-256", software) }, provider), (error) => {
      assert.ok(error instanceof ReallyMeJoseError);
      assert.equal(error.code, ReallyMeJoseSdkErrorCode.PROVIDER_FAILURE);
      assert.doesNotMatch(String(error), /synthetic backend detail/u);
      return true;
    });
  } finally { software.dispose(); }
});

test("signature transfer uses the actual byte range and never invokes provider accessors", async () => {
  const software = createReallyMeCryptoSignatureProvider(JoseSignatureAlgorithm.ES256, secret());
  class MisleadingSignature extends Uint8Array {
    get length() { return 0; }
    fill() { assert.fail("provider fill was called"); }
  }
  try {
    const storage = new Uint8Array(66).fill(1);
    const signature = new MisleadingSignature(storage.buffer, 1, 64);
    let reads = 0;
    const provider = {
      algorithm: software.algorithm,
      publicKey: software.publicKey,
      sign() {
        return new Proxy({ signature, encoding: 999 }, {
          get(target, key) {
            if (key === "signature" || key === "encoding") reads++;
            return Reflect.get(target, key);
          },
        });
      },
    };
    await assert.rejects(signJwtWithProvider({ claimsJson: claims(), jwkJson: jwkFor("P-256", software) }, provider),
      (error) => error instanceof ReallyMeJoseError && error.code === ReallyMeJoseSdkErrorCode.INVALID_INPUT);
    assert.equal(reads, 0);
    assert.deepEqual(storage.slice(1, 65), new Uint8Array(64));
    assert.equal(storage[0], 1);
    assert.equal(storage[65], 1);
  } finally { software.dispose(); }
});
