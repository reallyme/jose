// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeJOSEProto
import SwiftProtobuf

/// Typed Swift facade over the canonical Rust JOSE operation contract.
public struct ReallyMeJOSE: Sendable {
  private let provider: any ReallyMeJOSENativeProvider

  public init(nativeLibrary: ReallyMeJOSENativeLibrary) throws(ReallyMeJOSEError) {
    provider = try ReallyMeJOSERustProvider(library: nativeLibrary)
  }

  #if REALLYME_JOSE_LINKED_FFI
    public init() throws(ReallyMeJOSEError) {
      provider = try ReallyMeJOSERustProvider()
    }
  #endif

  public func signJWS(
    algorithm: ReallyMeJOSESignatureAlgorithm,
    privateKey: [UInt8],
    payload: [UInt8]
  ) throws(ReallyMeJOSEError) -> String {
    try requireAggregateInput([privateKey.count, payload.count])
    var operation = ReallyMeProtoJoseJwsSignRequest()
    operation.algorithm = protoSignatureAlgorithm(algorithm)
    operation.privateKey = ReallyMeJOSEMemory.ownedData(privateKey)
    operation.payload = ReallyMeJOSEMemory.ownedData(payload)
    var request = ReallyMeProtoJoseOperationRequest()
    request.operation = .jwsSign(operation)
    var response = try execute(&request)
    guard case .jwsSign(let selected)? = response.response,
      selected.unknownFields.data.isEmpty
    else {
      throw ReallyMeJOSEError.malformedProviderResponse
    }
    switch selected.outcome {
    case .result(let result):
      guard result.unknownFields.data.isEmpty else {
        throw ReallyMeJOSEError.malformedProviderResponse
      }
      response.response = nil
      return result.compact
    case .error(let error):
      throw try sdkError(error)
    case nil:
      throw ReallyMeJOSEError.malformedProviderResponse
    }
  }

  public func verifyJWS(
    algorithm: ReallyMeJOSESignatureAlgorithm,
    compact: String,
    publicKey: [UInt8]
  ) throws(ReallyMeJOSEError) {
    try requireAggregateInput([compact.utf8.count, publicKey.count])
    var operation = ReallyMeProtoJoseJwsVerifyRequest()
    operation.algorithm = protoSignatureAlgorithm(algorithm)
    operation.compact = compact
    operation.publicKey = ReallyMeJOSEMemory.ownedData(publicKey)
    var request = ReallyMeProtoJoseOperationRequest()
    request.operation = .jwsVerify(operation)
    var response = try execute(&request)
    defer { clearSensitiveFields(&response) }
    var responseCase = ReallyMeJOSEMemory.take(&response.response)
    guard case .jwsVerify(var selected)? = responseCase else {
      throw ReallyMeJOSEError.malformedProviderResponse
    }
    responseCase = nil
    defer { clearSensitiveFields(&selected) }
    guard selected.unknownFields.data.isEmpty else {
      throw ReallyMeJOSEError.malformedProviderResponse
    }
    var outcome = ReallyMeJOSEMemory.take(&selected.outcome)
    if case .result? = outcome {
      guard case .result(var result)? = ReallyMeJOSEMemory.take(&outcome) else {
        throw ReallyMeJOSEError.malformedProviderResponse
      }
      defer { clearSensitiveFields(&result) }
      guard result.unknownFields.data.isEmpty else {
        throw ReallyMeJOSEError.malformedProviderResponse
      }
      return
    }
    if case .error? = outcome {
      guard case .error(let error)? = ReallyMeJOSEMemory.take(&outcome) else {
        throw ReallyMeJOSEError.malformedProviderResponse
      }
      throw try sdkError(error)
    }
    throw ReallyMeJOSEError.malformedProviderResponse
  }

  public func encodeUnsignedJWT(claimsJSON: [UInt8]) throws(ReallyMeJOSEError) -> String {
    try requireAggregateInput([claimsJSON.count])
    var operation = ReallyMeProtoJoseJwtEncodeUnsignedRequest()
    operation.claimsJson = ReallyMeJOSEMemory.ownedData(claimsJSON)
    var request = ReallyMeProtoJoseOperationRequest()
    request.operation = .jwtEncodeUnsigned(operation)
    let response = try execute(&request)
    guard case .jwtEncodeUnsigned(let selected)? = response.response,
      selected.unknownFields.data.isEmpty
    else {
      throw ReallyMeJOSEError.malformedProviderResponse
    }
    switch selected.outcome {
    case .result(let result):
      guard result.unknownFields.data.isEmpty else {
        throw ReallyMeJOSEError.malformedProviderResponse
      }
      return result.compact
    case .error(let error): throw try sdkError(error)
    case nil: throw ReallyMeJOSEError.malformedProviderResponse
    }
  }

  public func decodeUnsignedJWT(_ compact: String) throws(ReallyMeJOSEError) -> [UInt8] {
    try requireAggregateInput([compact.utf8.count])
    var operation = ReallyMeProtoJoseJwtDecodeUnsignedRequest()
    operation.compact = compact
    var request = ReallyMeProtoJoseOperationRequest()
    request.operation = .jwtDecodeUnsigned(operation)
    var response = try execute(&request)
    defer { clearSensitiveFields(&response) }
    var responseCase = ReallyMeJOSEMemory.take(&response.response)
    guard case .jwtDecodeUnsigned(var selected)? = responseCase else {
      throw ReallyMeJOSEError.malformedProviderResponse
    }
    responseCase = nil
    defer { clearSensitiveFields(&selected) }
    guard selected.unknownFields.data.isEmpty else {
      throw ReallyMeJOSEError.malformedProviderResponse
    }
    var outcome = ReallyMeJOSEMemory.take(&selected.outcome)
    if case .result? = outcome {
      guard case .result(var result)? = ReallyMeJOSEMemory.take(&outcome) else {
        throw ReallyMeJOSEError.malformedProviderResponse
      }
      defer { clearSensitiveFields(&result) }
      guard result.unknownFields.data.isEmpty else {
        throw ReallyMeJOSEError.malformedProviderResponse
      }
      return [UInt8](result.claimsJson)
    }
    if case .error? = outcome {
      guard case .error(let error)? = ReallyMeJOSEMemory.take(&outcome) else {
        throw ReallyMeJOSEError.malformedProviderResponse
      }
      throw try sdkError(error)
    }
    throw ReallyMeJOSEError.malformedProviderResponse
  }

  public func signJWT(
    claimsJSON: [UInt8],
    jwkJSON: [UInt8],
    privateKey: [UInt8],
    headerOptions: ReallyMeJOSEJWTHeaderOptions? = nil
  ) throws(ReallyMeJOSEError) -> String {
    try requireAggregateInput([
      claimsJSON.count, jwkJSON.count, privateKey.count, headerOptions?.type?.utf8.count ?? 0,
    ])
    if headerOptions?.type == "" { throw .jose(reason: .jwtInvalidHeader) }
    var operation = ReallyMeProtoJoseJwtSignRequest()
    operation.claimsJson = ReallyMeJOSEMemory.ownedData(claimsJSON)
    operation.jwkJson = ReallyMeJOSEMemory.ownedData(jwkJSON)
    operation.privateKey = ReallyMeJOSEMemory.ownedData(privateKey)
    if let headerOptions {
      var options = ReallyMeProtoJoseJwtHeaderEncodeOptions()
      if let type = headerOptions.type { options.typ = type }
      operation.headerOptions = options
    }
    var request = ReallyMeProtoJoseOperationRequest()
    request.operation = .jwtSign(operation)
    let response = try execute(&request)
    guard case .jwtSign(let selected)? = response.response,
      selected.unknownFields.data.isEmpty
    else {
      throw ReallyMeJOSEError.malformedProviderResponse
    }
    switch selected.outcome {
    case .result(let result):
      guard result.unknownFields.data.isEmpty else {
        throw ReallyMeJOSEError.malformedProviderResponse
      }
      return result.compact
    case .error(let error): throw try sdkError(error)
    case nil: throw ReallyMeJOSEError.malformedProviderResponse
    }
  }

  public func verifyJWT(
    compact: String,
    jwkJSON: [UInt8],
    publicKey: [UInt8],
    headerPolicy: ReallyMeJOSEJWTHeaderPolicy? = nil,
    verification: ReallyMeJOSEJWTVerification
  ) throws(ReallyMeJOSEError) -> [UInt8] {
    var lengths = [compact.utf8.count, jwkJSON.count, publicKey.count]
    if let headerPolicy {
      lengths.append(contentsOf: headerPolicy.acceptedTypValues.map(\.utf8.count))
    }
    if case .claims(let policy) = verification {
      lengths.append(policy.expectedAudience.utf8.count)
      if let issuer = policy.expectedIssuer { lengths.append(issuer.utf8.count) }
      if let subject = policy.expectedSubject { lengths.append(subject.utf8.count) }
    }
    try requireAggregateInput(lengths)
    let verification = try protoJWTVerification(verification)
    let convertedHeader: ReallyMeProtoJoseJwtHeaderValidationPolicy?
    if let headerPolicy {
      convertedHeader = try protoJWTHeaderPolicy(headerPolicy)
    } else {
      convertedHeader = nil
    }
    var operation = ReallyMeProtoJoseJwtVerifyRequest()
    operation.compact = compact
    operation.jwkJson = ReallyMeJOSEMemory.ownedData(jwkJSON)
    operation.publicKey = ReallyMeJOSEMemory.ownedData(publicKey)
    operation.verification = verification
    if let convertedHeader { operation.headerPolicy = convertedHeader }
    var request = ReallyMeProtoJoseOperationRequest()
    request.operation = .jwtVerify(operation)
    var response = try execute(&request)
    defer { clearSensitiveFields(&response) }
    var responseCase = ReallyMeJOSEMemory.take(&response.response)
    guard case .jwtVerify(var selected)? = responseCase else {
      throw ReallyMeJOSEError.malformedProviderResponse
    }
    responseCase = nil
    defer { clearSensitiveFields(&selected) }
    guard selected.unknownFields.data.isEmpty else {
      throw ReallyMeJOSEError.malformedProviderResponse
    }
    var outcome = ReallyMeJOSEMemory.take(&selected.outcome)
    if case .result? = outcome {
      guard case .result(var result)? = ReallyMeJOSEMemory.take(&outcome) else {
        throw ReallyMeJOSEError.malformedProviderResponse
      }
      defer { clearSensitiveFields(&result) }
      guard result.unknownFields.data.isEmpty else {
        throw ReallyMeJOSEError.malformedProviderResponse
      }
      return [UInt8](result.claimsJson)
    }
    if case .error? = outcome {
      guard case .error(let error)? = ReallyMeJOSEMemory.take(&outcome) else {
        throw ReallyMeJOSEError.malformedProviderResponse
      }
      throw try sdkError(error)
    }
    throw ReallyMeJOSEError.malformedProviderResponse
  }

  public func encryptJWE(
    keyManagementAlgorithm: ReallyMeJOSEJWEKeyManagementAlgorithm,
    contentEncryptionAlgorithm: ReallyMeJOSEJWEContentEncryptionAlgorithm,
    key: [UInt8],
    plaintext: [UInt8],
    keyIdentifier: String? = nil,
    agreementPartyUInfo: [UInt8]? = nil,
    agreementPartyVInfo: [UInt8]? = nil,
    type: String? = nil,
    contentType: String? = nil,
    compressionAlgorithm: ReallyMeJOSEJWECompressionAlgorithm? = nil
  ) throws(ReallyMeJOSEError) -> String {
    try requireAggregateInput([
      key.count, plaintext.count, keyIdentifier?.utf8.count ?? 0,
      agreementPartyUInfo?.count ?? 0, agreementPartyVInfo?.count ?? 0,
      type?.utf8.count ?? 0, contentType?.utf8.count ?? 0,
    ])
    var operation = ReallyMeProtoJoseJweEncryptRequest()
    operation.keyManagementAlgorithm = protoKeyManagementAlgorithm(keyManagementAlgorithm)
    operation.contentEncryptionAlgorithm = protoContentEncryptionAlgorithm(
      contentEncryptionAlgorithm)
    operation.key = ReallyMeJOSEMemory.ownedData(key)
    operation.plaintext = ReallyMeJOSEMemory.ownedData(plaintext)
    if let keyIdentifier { operation.kid = keyIdentifier }
    if let agreementPartyUInfo { operation.apu = ReallyMeJOSEMemory.ownedData(agreementPartyUInfo) }
    if let agreementPartyVInfo { operation.apv = ReallyMeJOSEMemory.ownedData(agreementPartyVInfo) }
    if let type { operation.typ = type }
    if let contentType { operation.cty = contentType }
    if let compressionAlgorithm {
      operation.compressionAlgorithm = protoCompressionAlgorithm(compressionAlgorithm)
    }
    var request = ReallyMeProtoJoseOperationRequest()
    request.operation = .jweEncrypt(operation)
    let response = try execute(&request)
    guard case .jweEncrypt(let selected)? = response.response,
      selected.unknownFields.data.isEmpty
    else {
      throw ReallyMeJOSEError.malformedProviderResponse
    }
    switch selected.outcome {
    case .result(let result):
      guard result.unknownFields.data.isEmpty else {
        throw ReallyMeJOSEError.malformedProviderResponse
      }
      return result.compact
    case .error(let error): throw try sdkError(error)
    case nil: throw ReallyMeJOSEError.malformedProviderResponse
    }
  }

  public func decryptJWE(
    compact: String,
    keyManagementAlgorithm: ReallyMeJOSEJWEKeyManagementAlgorithm,
    contentEncryptionAlgorithm: ReallyMeJOSEJWEContentEncryptionAlgorithm,
    key: [UInt8],
    headerPolicy: ReallyMeJOSEJWEHeaderPolicy? = nil
  ) throws(ReallyMeJOSEError) -> [UInt8] {
    try requireAggregateInput([
      compact.utf8.count,
      key.count,
      headerPolicy?.expectedKeyIdentifier?.utf8.count ?? 0,
      headerPolicy?.expectedType?.utf8.count ?? 0,
      headerPolicy?.expectedContentType?.utf8.count ?? 0,
      headerPolicy?.expectedAgreementPartyUInfo?.count ?? 0,
      headerPolicy?.expectedAgreementPartyVInfo?.count ?? 0,
      headerPolicy?.allowedCompressionAlgorithms.count ?? 0,
    ])
    var operation = ReallyMeProtoJoseJweDecryptRequest()
    operation.compact = compact
    operation.keyManagementAlgorithm = protoKeyManagementAlgorithm(keyManagementAlgorithm)
    operation.contentEncryptionAlgorithm = protoContentEncryptionAlgorithm(
      contentEncryptionAlgorithm)
    operation.key = ReallyMeJOSEMemory.ownedData(key)
    if let headerPolicy { operation.headerPolicy = protoJWEHeaderPolicy(headerPolicy) }
    var request = ReallyMeProtoJoseOperationRequest()
    request.operation = .jweDecrypt(operation)
    var response = try execute(&request)
    defer { clearSensitiveFields(&response) }
    var responseCase = ReallyMeJOSEMemory.take(&response.response)
    guard case .jweDecrypt(var selected)? = responseCase else {
      throw ReallyMeJOSEError.malformedProviderResponse
    }
    responseCase = nil
    defer { clearSensitiveFields(&selected) }
    guard selected.unknownFields.data.isEmpty else {
      throw ReallyMeJOSEError.malformedProviderResponse
    }
    var outcome = ReallyMeJOSEMemory.take(&selected.outcome)
    if case .result? = outcome {
      guard case .result(var result)? = ReallyMeJOSEMemory.take(&outcome) else {
        throw ReallyMeJOSEError.malformedProviderResponse
      }
      defer { clearSensitiveFields(&result) }
      guard result.unknownFields.data.isEmpty else {
        throw ReallyMeJOSEError.malformedProviderResponse
      }
      return [UInt8](result.plaintext)
    }
    if case .error? = outcome {
      guard case .error(let error)? = ReallyMeJOSEMemory.take(&outcome) else {
        throw ReallyMeJOSEError.malformedProviderResponse
      }
      throw try sdkError(error)
    }
    throw ReallyMeJOSEError.malformedProviderResponse
  }

  /// Explicit wire-level API. The caller owns and must clear returned bytes.
  public func executeWireRequest(_ request: [UInt8]) throws(ReallyMeJOSEError) -> [UInt8] {
    try provider.executeBinary(request)
  }

  /// Explicit generated-ProtoJSON request API returning canonical binary response bytes.
  public func executeWireJSONRequest(_ request: [UInt8]) throws(ReallyMeJOSEError) -> [UInt8] {
    try provider.executeJSON(request)
  }

  func execute(
    _ request: inout ReallyMeProtoJoseOperationRequest
  ) throws(ReallyMeJOSEError) -> ReallyMeProtoJoseOperationResponse {
    defer { wipeRequest(&request) }
    var requestBytes: [UInt8]
    do {
      requestBytes = try request.serializedBytes()
    } catch {
      throw ReallyMeJOSEError.malformedProviderResponse
    }
    defer { provider.clearOwned(&requestBytes) }
    var responseBytes = try provider.executeBinary(requestBytes)
    defer { provider.clearOwned(&responseBytes) }
    var response: ReallyMeProtoJoseOperationResponse
    do {
      var options = BinaryDecodingOptions()
      options.messageDepthLimit = JoseContractValues.protoRecursionDepth
      response = try ReallyMeProtoJoseOperationResponse(
        serializedBytes: responseBytes,
        options: options
      )
    } catch {
      throw ReallyMeJOSEError.malformedProviderResponse
    }
    var returnResponse = false
    defer {
      if !returnResponse {
        clearSensitiveFields(&response)
      }
    }
    guard response.contractVersion == .v2,
      response.unknownFields.data.isEmpty
    else {
      throw ReallyMeJOSEError.malformedProviderResponse
    }
    if case .boundaryError(let error)? = response.response {
      throw try sdkError(error)
    }
    returnResponse = true
    return response
  }

  func requireAggregateInput(_ lengths: [Int]) throws(ReallyMeJOSEError) {
    var aggregate = 0
    for length in lengths {
      let (sum, overflow) = aggregate.addingReportingOverflow(length)
      guard overflow == false, sum <= provider.maximumBinaryRequestBytes else {
        throw ReallyMeJOSEError.jose(
          reason: .commonResourceLimitExceeded
        )
      }
      aggregate = sum
    }
  }
}
