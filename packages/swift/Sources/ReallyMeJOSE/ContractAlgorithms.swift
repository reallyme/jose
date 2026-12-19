// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

import ReallyMeJOSEProto

public enum ReallyMeJOSEErrorBranch: Sendable, Equatable, CaseIterable {
  case primitive
  case provider
  case backend

  public init(contract: ReallyMeProtoJoseErrorBranch) throws(ReallyMeJOSEError) {
    switch contract {
    case .primitive: self = .primitive
    case .provider: self = .provider
    case .backend: self = .backend
    default: throw .jose(reason: .backendInternal)
    }
  }
}

func protoErrorBranch(
  _ value: ReallyMeJOSEErrorBranch
) -> ReallyMeProtoJoseErrorBranch {
  switch value {
  case .primitive: .primitive
  case .provider: .provider
  case .backend: .backend
  }
}

func externalAlgorithm(_ value: ReallyMeJOSESignatureAlgorithm) throws(ReallyMeJOSEError)
  -> ReallyMeProtoJoseExternalJwsAlgorithm
{
  switch value {
  case .edDSA: .eddsa
  case .es256: .es256
  case .es256k: .es256K
  case .mlDsa65: .mlDsa65
  case .mlDsa87: .mlDsa87
  case .mlDsa44: .mlDsa44
  default: throw .jose(reason: .providerUnsupported)
  }
}

public enum ReallyMeJOSESignatureAlgorithm: Sendable, Equatable, CaseIterable {
  case edDSA
  case es256
  case es256k
  case mlDsa65
  case mlDsa87
  case mlDsa44
  case slhDsaSha2128s
  case slhDsaSha2128f
  case slhDsaSha2192s
  case slhDsaSha2192f
  case slhDsaSha2256s
  case slhDsaSha2256f
  case slhDsaShake128s
  case slhDsaShake128f
  case slhDsaShake192s
  case slhDsaShake192f
  case slhDsaShake256s
  case slhDsaShake256f

  public init(contract: ReallyMeProtoJoseSignatureAlgorithm) throws(ReallyMeJOSEError) {
    switch contract {
    case .eddsa: self = .edDSA
    case .es256: self = .es256
    case .es256K: self = .es256k
    case .mlDsa65: self = .mlDsa65
    case .mlDsa87: self = .mlDsa87
    case .mlDsa44: self = .mlDsa44
    case .slhDsaSha2128S: self = .slhDsaSha2128s
    case .slhDsaSha2128F: self = .slhDsaSha2128f
    case .slhDsaSha2192S: self = .slhDsaSha2192s
    case .slhDsaSha2192F: self = .slhDsaSha2192f
    case .slhDsaSha2256S: self = .slhDsaSha2256s
    case .slhDsaSha2256F: self = .slhDsaSha2256f
    case .slhDsaShake128S: self = .slhDsaShake128s
    case .slhDsaShake128F: self = .slhDsaShake128f
    case .slhDsaShake192S: self = .slhDsaShake192s
    case .slhDsaShake192F: self = .slhDsaShake192f
    case .slhDsaShake256S: self = .slhDsaShake256s
    case .slhDsaShake256F: self = .slhDsaShake256f
    default: throw .jose(reason: .providerUnsupported)
    }
  }
}

func protoSignatureAlgorithm(
  _ value: ReallyMeJOSESignatureAlgorithm
) -> ReallyMeProtoJoseSignatureAlgorithm {
  switch value {
  case .edDSA: .eddsa
  case .es256: .es256
  case .es256k: .es256K
  case .mlDsa65: .mlDsa65
  case .mlDsa87: .mlDsa87
  case .mlDsa44: .mlDsa44
  case .slhDsaSha2128s: .slhDsaSha2128S
  case .slhDsaSha2128f: .slhDsaSha2128F
  case .slhDsaSha2192s: .slhDsaSha2192S
  case .slhDsaSha2192f: .slhDsaSha2192F
  case .slhDsaSha2256s: .slhDsaSha2256S
  case .slhDsaSha2256f: .slhDsaSha2256F
  case .slhDsaShake128s: .slhDsaShake128S
  case .slhDsaShake128f: .slhDsaShake128F
  case .slhDsaShake192s: .slhDsaShake192S
  case .slhDsaShake192f: .slhDsaShake192F
  case .slhDsaShake256s: .slhDsaShake256S
  case .slhDsaShake256f: .slhDsaShake256F
  }
}

public enum ReallyMeJOSEJWEKeyManagementAlgorithm: Sendable, Equatable, CaseIterable {
  case direct
  case ecdhESP256
  case ecdhESP384
  case ecdhESP521

  public init(contract: ReallyMeProtoJoseJweKeyManagementAlgorithm) throws(ReallyMeJOSEError) {
    switch contract {
    case .direct: self = .direct
    case .ecdhEsP256: self = .ecdhESP256
    case .ecdhEsP384: self = .ecdhESP384
    case .ecdhEsP521: self = .ecdhESP521
    default: throw .jose(reason: .providerUnsupported)
    }
  }
}

func protoKeyManagementAlgorithm(
  _ value: ReallyMeJOSEJWEKeyManagementAlgorithm
) -> ReallyMeProtoJoseJweKeyManagementAlgorithm {
  switch value {
  case .direct: .direct
  case .ecdhESP256: .ecdhEsP256
  case .ecdhESP384: .ecdhEsP384
  case .ecdhESP521: .ecdhEsP521
  }
}

public enum ReallyMeJOSEJWEContentEncryptionAlgorithm: Sendable, Equatable, CaseIterable {
  case a128GCM
  case a192GCM
  case a256GCM

  public init(contract: ReallyMeProtoJoseJweContentEncryptionAlgorithm) throws(ReallyMeJOSEError) {
    switch contract {
    case .a128Gcm: self = .a128GCM
    case .a192Gcm: self = .a192GCM
    case .a256Gcm: self = .a256GCM
    default: throw .jose(reason: .providerUnsupported)
    }
  }
}

func protoContentEncryptionAlgorithm(
  _ value: ReallyMeJOSEJWEContentEncryptionAlgorithm
) -> ReallyMeProtoJoseJweContentEncryptionAlgorithm {
  switch value {
  case .a128GCM: .a128Gcm
  case .a192GCM: .a192Gcm
  case .a256GCM: .a256Gcm
  }
}

public enum ReallyMeJOSEJWECompressionAlgorithm: Sendable, Equatable, CaseIterable {
  case deflate

  public init(contract: ReallyMeProtoJoseJweCompressionAlgorithm) throws(ReallyMeJOSEError) {
    switch contract {
    case .deflate: self = .deflate
    default: throw .jose(reason: .jweUnsupportedCompressionAlgorithm)
    }
  }
}

func protoCompressionAlgorithm(
  _ value: ReallyMeJOSEJWECompressionAlgorithm
) -> ReallyMeProtoJoseJweCompressionAlgorithm {
  switch value {
  case .deflate: .deflate
  }
}

func postQuantumSignature(_ algorithm: ReallyMeJOSESignatureAlgorithm) -> (
  name: String, slhSeedBytes: Int?
)? {
  switch algorithm {
  case .mlDsa65: ("ML-DSA-65", nil)
  case .mlDsa87: ("ML-DSA-87", nil)
  case .mlDsa44: ("ML-DSA-44", nil)
  case .slhDsaSha2128s: ("SLH-DSA-SHA2-128s", 16)
  case .slhDsaSha2128f: ("SLH-DSA-SHA2-128f", 16)
  case .slhDsaSha2192s: ("SLH-DSA-SHA2-192s", 24)
  case .slhDsaSha2192f: ("SLH-DSA-SHA2-192f", 24)
  case .slhDsaSha2256s: ("SLH-DSA-SHA2-256s", 32)
  case .slhDsaSha2256f: ("SLH-DSA-SHA2-256f", 32)
  case .slhDsaShake128s: ("SLH-DSA-SHAKE-128s", 16)
  case .slhDsaShake128f: ("SLH-DSA-SHAKE-128f", 16)
  case .slhDsaShake192s: ("SLH-DSA-SHAKE-192s", 24)
  case .slhDsaShake192f: ("SLH-DSA-SHAKE-192f", 24)
  case .slhDsaShake256s: ("SLH-DSA-SHAKE-256s", 32)
  case .slhDsaShake256f: ("SLH-DSA-SHAKE-256f", 32)
  default: nil
  }
}
