// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeCrypto
import ReallyMeJOSEProto

/// Process-local signer for the schema's external-signature operations.
/// Sign the full message, hashing once for EC, and transfer the signature to JOSE.
public protocol ReallyMeJOSESignatureProvider {
  var algorithm: ReallyMeJOSESignatureAlgorithm { get }
  var encoding: ReallyMeProtoJoseSignatureEncoding { get }
  var publicKey: [UInt8] { get }
  func sign(message: [UInt8]) throws(ReallyMeJOSEError) -> [UInt8]
}

/// Published Crypto SDK adapter. Closing it clears local storage without deleting platform keys.
public final class ReallyMeJOSECryptoSignatureProvider: ReallyMeJOSESignatureProvider,
  CustomReflectable
{
  public let algorithm: ReallyMeJOSESignatureAlgorithm
  public var encoding: ReallyMeProtoJoseSignatureEncoding {
    algorithm == .es256 ? .der : .fixedWidth
  }
  private let lock = NSLock()
  private let crypto: ReallyMeCrypto
  private let platformKey: Bool
  private var key: Data
  private var boundPublicKey: [UInt8]
  private var closed = false

  public var publicKey: [UInt8] {
    lock.lock()
    defer { lock.unlock() }
    return boundPublicKey
  }

  public init(
    algorithm: ReallyMeJOSESignatureAlgorithm, privateKey: [UInt8],
    crypto: ReallyMeCrypto = ReallyMeCrypto()
  ) throws(ReallyMeJOSEError) {
    let slhSeedBytes = postQuantumSignature(algorithm)?.slhSeedBytes
    let secretKeyBytes = slhSeedBytes.map { $0 * 4 } ?? 32
    guard privateKey.count == secretKeyBytes else {
      throw .jose(branch: .primitive, reason: .jwtInvalidJwk)
    }
    do {
      let suite = try cryptoAlgorithm(algorithm)
      var pair =
        try slhSeedBytes.map {
          try deriveSlhDsaKeyPair(suite, secretKey: privateKey, seedBytes: $0, crypto: crypto)
        } ?? crypto.deriveKeyPair(suite, secretKey: privateKey)
      let publicKey = pair.publicKey
      var returnedSecret = pair.secretKey
      // Drop the pair's alias before clearing its returned private-key copy.
      pair = ReallyMeSignatureKeyPair(publicKey: [], secretKey: [])
      ReallyMeJOSEMemory.clearOwned(&returnedSecret)
      self.boundPublicKey = publicKey
    } catch {
      throw .jose(branch: .provider, reason: .providerUnsupported)
    }
    self.algorithm = algorithm
    self.crypto = crypto
    platformKey = false
    key = ReallyMeJOSEMemory.ownedData(privateKey)
  }

  /// Adopts an existing Secure Enclave signing handle; private material remains in the keychain.
  public init(secureEnclaveHandle: [UInt8]) throws(ReallyMeJOSEError) {
    guard secureEnclaveHandle.count <= JoseContractValues.compactBytes else {
      throw .jose(branch: .primitive, reason: .commonResourceLimitExceeded)
    }
    do {
      boundPublicKey = try ReallyMeP256SecureEnclaveEcdsa.derivePublicKey(
        privateKeyHandle: secureEnclaveHandle)
    } catch {
      throw .jose(branch: .provider, reason: .providerUnsupported)
    }
    algorithm = .es256
    crypto = ReallyMeCrypto()
    platformKey = true
    key = ReallyMeJOSEMemory.ownedData(secureEnclaveHandle)
  }

  public func sign(message: [UInt8]) throws(ReallyMeJOSEError) -> [UInt8] {
    lock.lock()
    defer { lock.unlock() }
    guard !closed else { throw .jose(branch: .provider, reason: .providerUnsupported) }
    var keyBytes = Array(key)
    defer { ReallyMeJOSEMemory.clearOwned(&keyBytes) }
    do {
      if platformKey {
        return try ReallyMeP256SecureEnclaveEcdsa.sign(message: message, privateKeyHandle: keyBytes)
      }
      return try crypto.sign(cryptoAlgorithm(algorithm), message: message, secretKey: keyBytes)
    } catch {
      throw .jose(branch: .provider, reason: .providerUnsupported)
    }
  }

  public func close() {
    lock.lock()
    defer { lock.unlock() }
    closed = true
    ReallyMeJOSEMemory.clearOwned(&key)
    ReallyMeJOSEMemory.clearOwned(&boundPublicKey)
  }

  deinit { close() }
  public var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .class) }
}

private func cryptoAlgorithm(_ algorithm: ReallyMeJOSESignatureAlgorithm)
  throws(ReallyMeJOSEError) -> ReallyMeSignatureAlgorithm
{
  switch algorithm {
  case .edDSA: return .ed25519
  case .es256: return .ecdsaP256Sha256
  case .es256k: return .ecdsaSecp256k1Sha256
  default:
    guard let suite = postQuantumSignature(algorithm),
      let selected = ReallyMeSignatureAlgorithm(rawValue: suite.name)
    else { throw .jose(branch: .provider, reason: .providerUnsupported) }
    return selected
  }
}

private func deriveSlhDsaKeyPair(
  _ algorithm: ReallyMeSignatureAlgorithm, secretKey: [UInt8], seedBytes: Int,
  crypto: ReallyMeCrypto
) throws(ReallyMeCryptoError) -> ReallyMeSignatureKeyPair {
  guard let library = crypto.providers.rustCAbiLibrary else { throw .providerFailure }
  var skSeed = Array(secretKey.prefix(seedBytes))
  var skPrf = Array(secretKey.dropFirst(seedBytes).prefix(seedBytes))
  var pkSeed = Array(secretKey.dropFirst(seedBytes * 2).prefix(seedBytes))
  defer {
    ReallyMeJOSEMemory.clearOwned(&skSeed)
    ReallyMeJOSEMemory.clearOwned(&skPrf)
    ReallyMeJOSEMemory.clearOwned(&pkSeed)
  }
  var pair = try ReallyMeCrypto.deriveSlhDsaKeyPair(
    algorithm, skSeed: skSeed, skPrf: skPrf, pkSeed: pkSeed, rustCAbiLibrary: library)
  // Reject a supplied root that does not match the FIPS 205 seed components.
  guard secretKey.suffix(seedBytes * 2).elementsEqual(pair.publicKey) else {
    var returnedKey = pair.secretKey
    pair = ReallyMeSignatureKeyPair(publicKey: [], secretKey: [])
    ReallyMeJOSEMemory.clearOwned(&returnedKey)
    throw .invalidInput
  }
  return pair
}
