// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";

// Native borrow lifetimes, custody and authenticated output types are not
// expressible as protobuf field types. Check the retained Rust signatures
// against the compiler and require a binding on the corresponding message.
export function adapterProofs(schema, header) {
  const bindings = new Map();
  const pending = [];
  for (const line of schema.split("\n")) {
    const adapter = /^ *\/\/ Rust adapter: ([\w/]+)\.rs#(\w+)$/u.exec(line);
    if (adapter) pending.push([adapter[1], adapter[2]]);
    if (line.trimStart().startsWith("//") || pending.length === 0) continue;
    const message = /^ *(?:message )?(Jose\w+) /u.exec(line)?.[1];
    for (const [file, name] of pending.splice(0)) {
      if (bindings.has(name)) throw new TypeError("ambiguous Rust adapter");
      bindings.set(name, { file, message });
    }
  }
  const proofs = new Map();
  function bind(message, name, signature) {
    const target = bindings.get(name);
    if (!target || target.message !== message) throw new TypeError("misplaced native operation binding");
    const file = target.file;
    const alias = name.split("_").map(part => part[0].toUpperCase() + part.slice(1)).join("") + "Signature";
    const proof = `type ${alias} = ${signature};\nconst _: ${alias} = self::${name};\n`;
    proofs.set(file, (proofs.get(file) ?? header) + proof);
  }
  const bytes = "Zeroizing<Vec<u8>>";
  for (const [suite, error] of [["eddsa", "JwsEddsaError"], ["es256", "JwsEs256Error"]]) {
    bind("JoseJwsSignRequest", `sign_${suite}_jws`, `fn(&[u8], &str) -> Result<String, ${error}>`);
    for (const [suffix, result] of [["", "()"], ["_and_decode_payload", bytes],
      ["_and_decode_authenticated_parts", "crate::jws::AuthenticatedCompactJws"]]) {
      bind("JoseJwsVerifyRequest", `verify_${suite}_jws${suffix}`, `fn(&str, &[u8]) -> Result<${result}, ${error}>`);
    }
  }
  bind("JoseSignatureSignRequest", "sign_p256_jose_prehash",
    "fn(&[u8], &[u8]) -> Result<[u8; ES256_JOSE_SIGNATURE_LEN], JwsEs256Error>");
  bind("JoseSignatureVerifyRequest", "verify_p256_jose_prehash",
    "fn(&[u8], &[u8], &[u8]) -> Result<(), JwsEs256Error>");
  bind("JoseSignatureSuiteInfoRequest", "algorithm_from_jwt_alg", "fn(&str) -> Result<Algorithm, JwtError>");
  bind("JoseJwtDecodeUnsignedRequest", "decode_unsigned_jwt_claims_json", `fn(&str) -> Result<${bytes}, JwtError>`);
  bind("JoseJwtVerifyRequest", "decode_verify_jwt_claims_json_signature_only_with_header_validation",
    `fn(&str, &Jwk, &[u8], &JwtHeaderValidationOptions<'_>) -> Result<${bytes}, JwtError>`);
  bind("JoseJwtVerifyRequest", "decode_verify_jwt_claims_json_with_claims_validation_and_header_validation",
    `fn(&str, &Jwk, &[u8], u64, JwtClaimsValidationPolicy<'_>, &JwtHeaderValidationOptions<'_>) -> Result<${bytes}, JwtError>`);
  bind("JoseJweDeriveKeyRequest", "derive_ecdh_es_content_encryption_key",
    `fn(&[u8], &CompactJweProtectedHeader) -> Result<${bytes}, JweError>`);
  bind("JoseJwkThumbprintSha256Request", "thumbprint_sha256",
    "fn(&JwkThumbprintMembers<'_>) -> Result<Zeroizing<[u8; SHA256_DIGEST_BYTES]>, JwkThumbprintErrorReason>");
  bind("JoseJwkThumbprintSha256Request", "thumbprint_sha256_from_json",
    "fn(&Value) -> Result<Zeroizing<[u8; 32]>, JwkThumbprintErrorReason>");
  bind("JoseJwsTransportComposeRequest", "compose_compact_jws_unauthenticated",
    "fn(&ComposeCompactJwsRequest<'_>) -> Result<UnauthenticatedCompactJws, Error>");
  bind("JoseJwsTransportFrameRequest", "frame_compact_jws_unauthenticated",
    "for<'a> fn(&FrameCompactJwsRequest<'a, '_>) -> Result<UnauthenticatedCompactJwsView<'a>, Error>");
  bind("JoseJwsSignWithProviderRequest", "external_jws_algorithm", "fn(&str) -> JoseWireResult<JoseExternalJwsAlgorithm>");
  bind("JoseJwsInspectRequest", "inspect_compact_jws", "fn(&JoseJwsInspectRequest) -> JoseWireResult<JoseInspectedCompactJws>");
  bind("JoseJwsInspectRequest", "compact_jws_signing_parts", "fn(&str) -> JoseWireResult<[&str; 2]>");
  bind("JoseJwsEncodeX509ProtectedHeaderRequest", "encode_x509_protected_header",
    "fn(&JoseJwsEncodeX509ProtectedHeaderRequest) -> JoseWireResult<JoseJwsX509ProtectedHeaderResult>");
  bind("JoseError", "jose_error", "fn(JoseWireError) -> JoseError");
  bind("JoseError", "jose_error_bytes", `fn(JoseWireError) -> ${bytes}`);
  bind("JoseOperationResponse", "decode_operation_response_v1",
    "fn(&[u8], JoseOperationKind) -> JoseWireResult<JoseOperationResponse>");

  const outputs = new Map();
  for (const [file, input] of proofs) {
    const formatted = spawnSync("rustfmt", ["--edition", "2021", "--emit", "stdout"], { input, encoding: "utf8" });
    if (formatted.status !== 0) throw new TypeError("native proof formatting failed");
    outputs.set(`crates/jose/src/${file}.adapters.rs`, formatted.stdout);
  }
  return outputs;
}
