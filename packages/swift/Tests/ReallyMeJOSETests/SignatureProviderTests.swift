// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeCodec
import ReallyMeCrypto
import ReallyMeJOSEProto
import Testing

@testable import ReallyMeJOSE

private let providerAlgorithms: [(ReallyMeJOSESignatureAlgorithm, ReallyMeJwkAlgorithm, String)] = [
  (.edDSA, .ed25519, "EdDSA"), (.es256, .p256, "ES256"), (.es256k, .secp256k1, "ES256K"),
]

// Crypto permits one installation per process. Parallel tests share its outcome.
private let codecInstallation = Result<Void, Error> {
  try ReallyMeCryptoCodecProvider.install(ReallyMeCodec())
}

private func publicJWK(
  _ provider: ReallyMeJOSECryptoSignatureProvider, _ curve: ReallyMeJwkAlgorithm
) throws -> [UInt8] {
  try codecInstallation.get()
  return Array(
    try ReallyMeJwk.toJcs(ReallyMeJwk.toJwk(algorithm: curve, publicKey: provider.publicKey)).utf8)
}

// Base64URL decoding here only inspects public test fixtures.
private func decoded(_ value: Substring) -> Data? {
  let text = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(
    of: "_", with: "/")
  let padding = (4 - text.count % 4) % 4
  return Data(base64Encoded: text + String(repeating: "=", count: padding))
}

@Test func cryptoSDKProvidersMatchRawJWTAndPreserveExactJWSBytes() throws {
  let jose = try configuredJOSE()
  var secret = [UInt8](repeating: 23, count: 32)
  defer { ReallyMeJOSEMemory.clearOwned(&secret) }
  let claims = Array("{ \"sub\":\"synthetic\", \"aud\":\"test\" }".utf8)
  for (algorithm, curve, label) in providerAlgorithms {
    let provider = try ReallyMeJOSECryptoSignatureProvider(algorithm: algorithm, privateKey: secret)
    defer { provider.close() }
    let jwk = try publicJWK(provider, curve)
    let compact = try jose.signJWT(claimsJSON: claims, jwkJSON: jwk, provider: provider)
    let original = try jose.signJWT(claimsJSON: claims, jwkJSON: jwk, privateKey: secret)
    #expect(compact == original)
    let verified = try jose.verifyJWT(
      compact: compact, jwkJSON: jwk, publicKey: provider.publicKey,
      verification: .signatureOnly)
    #expect(verified == claims)
    let header = Array("{ \"typ\":\"JWT\", \"alg\":\"\(label)\" }".utf8)
    let jws = try jose.signJWS(protectedHeaderJSON: header, payload: claims, provider: provider)
    let members = jws.split(separator: ".", omittingEmptySubsequences: false)
    #expect(members.count == 3)
    #expect(decoded(members[0]) == Data(header))
    #expect(decoded(members[1]) == Data(claims))
    _ = try jose.verifyJWT(
      compact: jws, jwkJSON: jwk, publicKey: provider.publicKey, verification: .signatureOnly)
  }
}

@Test func mlDsaCryptoProvidersSignAkpJwts() throws {
  let jose = try configuredJOSE()
  var secret = [UInt8](repeating: 0, count: 32)
  defer { ReallyMeJOSEMemory.clearOwned(&secret) }
  let claims = Array("{\"sub\":\"synthetic\"}".utf8)
  let suites: [(ReallyMeJOSESignatureAlgorithm, ReallyMeJwkAlgorithm, Int)] = [
    (.mlDsa44, .mlDsa44, 3_227), (.mlDsa65, .mlDsa65, 4_412), (.mlDsa87, .mlDsa87, 6_170),
  ]
  for (algorithm, jwkAlgorithm, encodedSignatureBytes) in suites {
    let provider = try ReallyMeJOSECryptoSignatureProvider(algorithm: algorithm, privateKey: secret)
    defer { provider.close() }
    var root = URL(fileURLWithPath: #filePath)
    for _ in 0..<5 { root.deleteLastPathComponent() }
    let vector = root.appendingPathComponent(
      "vectors/rfc9964-\(jwkAlgorithm.rawValue.suffix(2)).jws")
    let published = try String(contentsOf: vector, encoding: .ascii).trimmingCharacters(
      in: .newlines)
    try jose.verifyJWS(algorithm: algorithm, compact: published, publicKey: provider.publicKey)
    let jwk = try publicJWK(provider, jwkAlgorithm)
    let compact = try jose.signJWT(claimsJSON: claims, jwkJSON: jwk, provider: provider)
    let rawKeyCompact = try jose.signJWT(claimsJSON: claims, jwkJSON: jwk, privateKey: secret)
    #expect(compact == rawKeyCompact)
    #expect(compact.split(separator: ".").last?.utf8.count == encodedSignatureBytes)
    let result = try jose.verifyJWT(
      compact: compact, jwkJSON: jwk, publicKey: provider.publicKey,
      verification: .signatureOnly)
    #expect(result == claims)
    let rawJWS = try jose.signJWS(algorithm: algorithm, privateKey: secret, payload: claims)
    let encoded = try #require(rawJWS.split(separator: ".").first)
    let header = try #require(decoded(encoded))
    let jws = try jose.signJWS(
      protectedHeaderJSON: Array(header), payload: claims, provider: provider)
    try jose.verifyJWS(algorithm: algorithm, compact: jws, publicKey: provider.publicKey)
    #expect(jws == rawJWS)
  }
}

@Test func slhDsaCryptoProvidersSignWithAnExpandedFipsKey() throws {
  let jose = try configuredJOSE()
  let crypto = ReallyMeCrypto()
  let library = try #require(crypto.providers.rustCAbiLibrary)
  let claims = Array("{\"sub\":\"synthetic\"}".utf8)
  let suites: [(ReallyMeJOSESignatureAlgorithm, ReallyMeSignatureAlgorithm, Int)] = [
    (.slhDsaSha2128f, .slhDsaSha2_128f, 16), (.slhDsaShake256f, .slhDsaShake256f, 32),
  ]
  for (algorithm, cryptoAlgorithm, seedBytes) in suites {
    var skSeed = [UInt8](repeating: 23, count: seedBytes)
    var skPrf = [UInt8](repeating: 24, count: seedBytes)
    var pkSeed = [UInt8](repeating: 25, count: seedBytes)
    defer {
      ReallyMeJOSEMemory.clearOwned(&skSeed)
      ReallyMeJOSEMemory.clearOwned(&skPrf)
      ReallyMeJOSEMemory.clearOwned(&pkSeed)
    }
    var pair = try ReallyMeCrypto.deriveSlhDsaKeyPair(
      cryptoAlgorithm, skSeed: skSeed, skPrf: skPrf, pkSeed: pkSeed, rustCAbiLibrary: library)
    let publicKey = pair.publicKey
    var secret = pair.secretKey
    pair = ReallyMeSignatureKeyPair(publicKey: [], secretKey: [])
    defer { ReallyMeJOSEMemory.clearOwned(&secret) }
    let provider = try ReallyMeJOSECryptoSignatureProvider(algorithm: algorithm, privateKey: secret)
    defer { provider.close() }
    let pub = Data(publicKey).base64EncodedString().replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    let jwk = Array(
      "{\"kty\":\"AKP\",\"alg\":\"\(cryptoAlgorithm.rawValue)\",\"pub\":\"\(pub)\"}".utf8)
    let compact = try jose.signJWT(claimsJSON: claims, jwkJSON: jwk, provider: provider)
    #expect(compact == (try jose.signJWT(claimsJSON: claims, jwkJSON: jwk, privateKey: secret)))
    let result = try jose.verifyJWT(
      compact: compact, jwkJSON: jwk, publicKey: publicKey,
      verification: .signatureOnly)
    #expect(result == claims)
  }
}

private final class CountingSignatureProvider: ReallyMeJOSESignatureProvider {
  let software: ReallyMeJOSECryptoSignatureProvider
  var calls = 0
  var forge = false
  var algorithm: ReallyMeJOSESignatureAlgorithm { software.algorithm }
  var encoding: ReallyMeProtoJoseSignatureEncoding { forge ? .fixedWidth : software.encoding }
  var publicKey: [UInt8] { software.publicKey }
  init(_ software: ReallyMeJOSECryptoSignatureProvider) { self.software = software }
  func sign(message: [UInt8]) throws(ReallyMeJOSEError) -> [UInt8] {
    calls += 1
    if forge { return [UInt8](repeating: 1, count: 64) }
    return try software.sign(message: message)
  }
}

@Test func externalSigningRejectsInvalidInputBeforeProviderAndForgedCompletion() throws {
  let jose = try configuredJOSE()
  let software = try ReallyMeJOSECryptoSignatureProvider(
    algorithm: .es256, privateKey: [UInt8](repeating: 23, count: 32))
  defer { software.close() }
  let provider = CountingSignatureProvider(software)
  let claims = Array("{\"sub\":\"synthetic\"}".utf8)
  #expect(throws: ReallyMeJOSEError.jose(reason: .jwsHeaderMismatch)) {
    _ = try jose.signJWS(
      protectedHeaderJSON: Array("{\"alg\":\"none\"}".utf8), payload: claims, provider: provider)
  }
  #expect(provider.calls == 0)
  let other = try ReallyMeJOSECryptoSignatureProvider(
    algorithm: .es256, privateKey: [UInt8](repeating: 24, count: 32))
  defer { other.close() }
  let mismatched = try publicJWK(other, .p256)
  #expect(throws: ReallyMeJOSEError.jose(reason: .jwtSigningKeyMismatch)) {
    _ = try jose.signJWT(claimsJSON: claims, jwkJSON: mismatched, provider: provider)
  }
  #expect(provider.calls == 0)
  provider.forge = true
  let jwk = try publicJWK(software, .p256)
  #expect(throws: ReallyMeJOSEError.jose(reason: .jwtSigningKeyMismatch)) {
    _ = try jose.signJWT(claimsJSON: claims, jwkJSON: jwk, provider: provider)
  }
  #expect(provider.calls == 1)
}

@Test func closedCryptoProviderFailsClosedAndRedactsStorage() throws {
  let secret = [UInt8](repeating: 23, count: 32)
  let provider = try ReallyMeJOSECryptoSignatureProvider(algorithm: .edDSA, privateKey: secret)
  #expect(!String(reflecting: provider).contains("171717171717"))
  #expect(Mirror(reflecting: provider).children.isEmpty)
  provider.close()
  provider.close()
  #expect(throws: ReallyMeJOSEError.jose(reason: .providerUnsupported)) {
    _ = try provider.sign(message: [1])
  }
  #expect(secret == [UInt8](repeating: 23, count: 32))
}

@Test func malformedSecureEnclaveHandleHasNoSoftwareFallback() {
  #expect(throws: ReallyMeJOSEError.jose(reason: .providerUnsupported)) {
    _ = try ReallyMeJOSECryptoSignatureProvider(secureEnclaveHandle: [])
  }
}
