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
    let secretKeyBytes = 32
    guard privateKey.count == secretKeyBytes else {
      throw .jose(branch: .primitive, reason: .jwtInvalidJwk)
    }
    do {
      var pair = try crypto.deriveKeyPair(cryptoAlgorithm(algorithm), secretKey: privateKey)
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
  -> ReallyMeSignatureAlgorithm
{
  switch algorithm {
  case .edDSA: .ed25519
  case .es256: .ecdsaP256Sha256
  case .es256k: .ecdsaSecp256k1Sha256
  }
}
