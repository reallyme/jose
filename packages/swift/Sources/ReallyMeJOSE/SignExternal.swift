// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeJOSEProto

extension ReallyMeJOSE {
  /// Signs exact protected-header and payload bytes with an explicitly selected key owner.
  public func signJWS(
    protectedHeaderJSON: [UInt8], payload: [UInt8],
    provider: any ReallyMeJOSESignatureProvider, allowEmbeddedJWK: Bool = false
  ) throws(ReallyMeJOSEError) -> String {
    let algorithm = provider.algorithm
    let publicKey = provider.publicKey
    try requireAggregateInput([protectedHeaderJSON.count, payload.count, publicKey.count])
    var jws = ReallyMeProtoJoseJwsSignWithProviderRequest()
    jws.algorithm = try externalAlgorithm(algorithm)
    jws.protectedHeaderJson = ReallyMeJOSEMemory.ownedData(protectedHeaderJSON)
    jws.payload = ReallyMeJOSEMemory.ownedData(payload)
    jws.allowEmbeddedJwk = allowEmbeddedJWK
    var input = ReallyMeProtoJoseExternalSignatureInput()
    input.operation = .jws(jws)
    input.publicKey = ReallyMeJOSEMemory.ownedData(publicKey)
    defer { clearSensitiveFields(&input) }
    return try signExternal(&input, algorithm: algorithm, provider: provider)
  }

  /// Binds the provider's public key to the JWK before requesting a signature.
  public func signJWT(
    claimsJSON: [UInt8], jwkJSON: [UInt8], provider: any ReallyMeJOSESignatureProvider,
    headerOptions: ReallyMeJOSEJWTHeaderOptions? = nil
  ) throws(ReallyMeJOSEError) -> String {
    let algorithm = provider.algorithm
    let publicKey = provider.publicKey
    try requireAggregateInput([
      claimsJSON.count, jwkJSON.count, publicKey.count, headerOptions?.type?.utf8.count ?? 0,
    ])
    var jwt = ReallyMeProtoJoseJwtSignWithProviderRequest()
    jwt.claimsJson = ReallyMeJOSEMemory.ownedData(claimsJSON)
    jwt.jwkJson = ReallyMeJOSEMemory.ownedData(jwkJSON)
    if let headerOptions {
      guard headerOptions.type != "" else {
        throw .jose(branch: .primitive, reason: .jwtInvalidHeader)
      }
      var options = ReallyMeProtoJoseJwtHeaderEncodeOptions()
      if let type = headerOptions.type { options.typ = type }
      jwt.headerOptions = options
    }
    var input = ReallyMeProtoJoseExternalSignatureInput()
    input.operation = .jwt(jwt)
    input.publicKey = ReallyMeJOSEMemory.ownedData(publicKey)
    defer { clearSensitiveFields(&input) }
    return try signExternal(&input, algorithm: algorithm, provider: provider)
  }

  private func signExternal(
    _ input: inout ReallyMeProtoJoseExternalSignatureInput,
    algorithm: ReallyMeJOSESignatureAlgorithm, provider: any ReallyMeJOSESignatureProvider
  ) throws(ReallyMeJOSEError) -> String {
    let encoding = provider.encoding
    var prepare = ReallyMeProtoJoseExternalSignaturePrepareRequest()
    prepare.input = input
    var request = ReallyMeProtoJoseOperationRequest()
    request.operation = .externalSignaturePrepare(prepare)
    var response = try execute(&request)
    defer { clearSensitiveFields(&response) }
    guard
      case .externalSignaturePrepare(var selected)? = ReallyMeJOSEMemory.take(&response.response),
      selected.unknownFields.data.isEmpty
    else { throw .malformedProviderResponse }
    defer { clearSensitiveFields(&selected) }
    var signingInput: [UInt8]
    switch ReallyMeJOSEMemory.take(&selected.outcome) {
    case .result(var result):
      defer { clearSensitiveFields(&result) }
      guard result.unknownFields.data.isEmpty,
        result.algorithm == protoSignatureAlgorithm(algorithm),
        !result.signingInput.isEmpty
      else { throw .malformedProviderResponse }
      signingInput = Array(result.signingInput)
    case .error(let error): throw try sdkError(error)
    case nil: throw .malformedProviderResponse
    }
    defer { ReallyMeJOSEMemory.clearOwned(&signingInput) }
    var signature = try provider.sign(message: signingInput)
    defer { ReallyMeJOSEMemory.clearOwned(&signature) }
    var complete = ReallyMeProtoJoseExternalSignatureCompleteRequest()
    complete.input = input
    complete.signature = ReallyMeJOSEMemory.ownedData(signature)
    complete.encoding = encoding
    request.operation = .externalSignatureComplete(complete)
    var result = try execute(&request)
    defer { clearSensitiveFields(&result) }
    guard
      case .externalSignatureComplete(var completion)? = ReallyMeJOSEMemory.take(&result.response),
      completion.unknownFields.data.isEmpty
    else { throw .malformedProviderResponse }
    defer { clearSensitiveFields(&completion) }
    switch ReallyMeJOSEMemory.take(&completion.outcome) {
    case .result(let compact):
      guard compact.unknownFields.data.isEmpty, !compact.compact.isEmpty else {
        throw .malformedProviderResponse
      }
      result.response = nil
      return compact.compact
    case .error(let error): throw try sdkError(error)
    case nil: throw .malformedProviderResponse
    }
  }
}

private func externalAlgorithm(_ value: ReallyMeJOSESignatureAlgorithm)
  throws(ReallyMeJOSEError) -> ReallyMeProtoJoseExternalJwsAlgorithm
{
  switch value {
  case .edDSA: .eddsa
  case .es256: .es256
  case .es256k: .es256K
  default: throw .jose(branch: .provider, reason: .providerUnsupported)
  }
}
