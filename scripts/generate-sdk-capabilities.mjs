// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// A capability stays local. Only the signing input and the signature cross
// this boundary, never a private key, process handle or provider instance.
export function sdkCapabilities(document, schema, header) {
  const messages = document.file.filter(file => file.package === "reallyme.jose.v1")
    .flatMap(file => file.messageType ?? []);
  function member(message, name, type) {
    const field = messages.find(item => item.name === message)?.field.find(item => item.name === name);
    const wire = field?.typeName ?? field?.type;
    if (!field || wire !== type || field.label !== "LABEL_OPTIONAL" || field.oneofIndex !== undefined ||
        !/^[a-z][a-zA-Z0-9]*$/u.test(field.jsonName)) throw new TypeError("invalid signer binding");
    return field.jsonName;
  }
  const key = member("JoseExternalSignatureInput", "public_key", "TYPE_BYTES");
  const algorithm = member("JoseExternalSignaturePrepareResult", "algorithm", ".reallyme.jose.v1.JoseSignatureAlgorithm");
  member("JoseExternalSignaturePrepareResult", "signing_input", "TYPE_BYTES");
  const signature = member("JoseExternalSignatureCompleteRequest", "signature", "TYPE_BYTES");
  const encoding = member("JoseExternalSignatureCompleteRequest", "encoding", ".reallyme.jose.v1.JoseSignatureEncoding");
  const functions = [...schema.matchAll(/^\/\/ WASM transport: ([a-z][a-zA-Z0-9]+) = (protobuf|protojson)$/gmu)];
  if (functions.length !== 2 || new Set(functions.map(match => match[1])).size !== 2 ||
      new Set(functions.map(match => match[2])).size !== 2) throw new TypeError("invalid WASM transport binding");
  const methods = functions.map(match => match[1]);
  const wasm = header + `export type ReallyMeJoseWasmInitOutput = Readonly<{ memory: unknown }>;

export declare function initSync(module: { module: Uint8Array }): ReallyMeJoseWasmInitOutput;
${methods.map(name => "export declare function " + name + "(request: Uint8Array): Uint8Array;").join("\n")}
`;
  const ts = `export type ReallyMeJoseWasmProvider = Readonly<{
${methods.map(name => "  " + name + ": (request: Uint8Array) => unknown;").join("\n")}
}>;

type Signature = Readonly<Pick<JoseExternalSignatureCompleteRequest, "${signature}" | "${encoding}">>;

/** Sign the full message and transfer ownership of the signature to JOSE. */
export interface ReallyMeJoseSignatureProvider {
  readonly ${algorithm}: JoseSignatureAlgorithm;
  readonly ${key}: Uint8Array;
  sign(message: Uint8Array): Signature | Promise<Signature>;
}
`;
  const swift = `/// Sign the full message and transfer ownership of the signature to JOSE.
public protocol ReallyMeJOSESignatureProvider {
  var ${algorithm}: ReallyMeJOSESignatureAlgorithm { get }
  var ${encoding}: ReallyMeProtoJoseSignatureEncoding { get }
  var ${key}: [UInt8] { get }
  func sign(message: [UInt8]) throws(ReallyMeJOSEError) -> [UInt8]
}
`;
  const kotlin = `/** Sign the full message and transfer ownership of the signature to JOSE. */
public interface ReallyMeJoseSignatureProvider {
    public val ${algorithm}: ReallyMeJoseSignatureAlgorithm
    public val ${encoding}: JoseSignatureEncoding
    public val ${key}: ByteArray

    public fun sign(message: ByteArray): ByteArray
}
`;
  return { wasm, ts, swift, kotlin };
}
