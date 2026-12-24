# ReallyMe JOSE for Swift

`ReallyMeJOSE` provides JWS, JWT, and JWE operations for Swift 6.3, macOS 13,
and iOS 16 or newer.

## Install

```swift
.package(
  url: "https://github.com/reallyme/jose",
  "0.10.1"..<"0.11.0"
)
```

Add the product to your target:

```swift
.product(name: "ReallyMeJOSE", package: "jose")
```

The package includes the checksum-bound native XCFramework. Applications that
encode the operation contract directly can also add:

```swift
.product(name: "ReallyMeJOSEProto", package: "jose")
```

Use `ReallyMeJOSEError` to handle failures. `verifyJWT` requires an explicit
`verification`: `.signatureOnly`, `.claims(ReallyMeJOSEJWTClaimsPolicy(...))`,
or `.temporalOnly(ReallyMeJOSEJWTTemporalPolicy(...))`. Claims validation binds
audience and optional issuer/subject; temporal-only validation does not establish
recipient authorization.

The `signJWS(protectedHeaderJSON:payload:provider:)` and
`signJWT(claimsJSON:jwkJSON:provider:)` overloads accept a
`ReallyMeJOSESignatureProvider`. `ReallyMeJOSECryptoSignatureProvider` uses the
published Crypto 0.6.0 SDK for software keys or an existing Secure Enclave
signing handle. Call `close()` when finished; it clears local storage without
deleting the platform key. JOSE validates inputs and verifies the returned
signature in the shared core. Software keys support EdDSA, ES256, ES256K and
all three RFC 9964 ML-DSA algorithms. Supply a 32-byte seed for ML-DSA.
Secure Enclave keys support ES256.

Use `[UInt8]` for keys, claims, JWK JSON, and plaintext, and clear caller-owned
buffers after use. SDK-owned request and response buffers are cleared. Swift
strings, SwiftProtobuf internals, copy-on-write aliases, and runtime copies
cannot guarantee memory erasure.

## Source-tree testing

From the repository root on macOS:

```sh
scripts/test_swift_source_tree.sh
```

Runtime loading is an explicit integration/testing mode. It requires
`REALLYME_JOSE_SWIFTPM_RUNTIME_FFI=1`, the local `.reallyme-jose-runtime-ffi`
marker, and a native library selected through `REALLYME_JOSE_FFI_LIBRARY_PATH`
or the local debug path. Published packages use the linked XCFramework;
runtime loading does not substitute for an unavailable release artifact.

## License

Licensed under either the [MIT License](../../LICENSE-MIT) or the
[Apache License, Version 2.0](../../LICENSE-APACHE), at your option. See
[NOTICE](../../NOTICE).
