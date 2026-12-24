// swift-tools-version: 6.3
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import PackageDescription

let ffiArtifactChecksum = "6887633255a028a3f69603917955e5bcbd6719f858c2a8b2cb3d0eee0c9c1af5"
let ffiArtifactVersion = "0.10.1"
// Release preparation binds the candidate XCFramework's checksum and artifact version.
let ffiReleaseVersion = "0.10.1"
let ffiArtifactLocalPathOverride = ""
// Source-tree CI exercises runtime loading before testing the linked release
// artifact. Require a repository-local marker as a second gate so an inherited
// environment variable cannot silently remove the public binary target.
let packageRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
let runtimeFfiOverrideMarkerPath = "\(packageRoot)/.reallyme-jose-runtime-ffi"
let runtimeFfiOverrideRequested =
  ProcessInfo.processInfo.environment["REALLYME_JOSE_SWIFTPM_RUNTIME_FFI"] == "1"
let useRuntimeFfiProvider =
  runtimeFfiOverrideRequested
  && FileManager.default.fileExists(atPath: runtimeFfiOverrideMarkerPath)

var joseDependencies: [Target.Dependency] = [
  "CReallyMeJOSE",
  "ReallyMeJOSEProto",
  .product(name: "SwiftProtobuf", package: "swift-protobuf"),
  .product(name: "ReallyMeCrypto", package: "crypto"),
]
var joseSettings: [SwiftSetting] = []
var joseTestSettings: [SwiftSetting] = []
// Use the reviewed C header for type checking even when the release
// artifact supplies only the static library at link time.
var packageTargets: [Target] = [
  .systemLibrary(name: "CReallyMeJOSE", path: "crates/ffi/include")
]

if !useRuntimeFfiProvider {
  joseDependencies.append("ReallyMeJOSEFFI")
  joseSettings.append(.define("REALLYME_JOSE_LINKED_FFI"))
  joseTestSettings.append(.define("REALLYME_JOSE_LINKED_FFI"))
  if ffiArtifactLocalPathOverride.isEmpty {
    packageTargets.append(
      .binaryTarget(
        name: "ReallyMeJOSEFFI",
        url:
          "https://github.com/reallyme/jose/releases/download/v\(ffiArtifactVersion)/ReallyMeJOSEFFI.xcframework.zip",
        checksum: ffiArtifactChecksum
      )
    )
  } else {
    packageTargets.append(
      .binaryTarget(name: "ReallyMeJOSEFFI", path: ffiArtifactLocalPathOverride))
  }
}

packageTargets.append(
  .target(
    name: "ReallyMeJOSE",
    dependencies: joseDependencies,
    path: "packages/swift/Sources/ReallyMeJOSE",
    swiftSettings: joseSettings
  )
)
packageTargets.append(
  .target(
    name: "ReallyMeJOSEProto",
    dependencies: [.product(name: "SwiftProtobuf", package: "swift-protobuf")],
    path: "gen/swift"
  )
)
packageTargets.append(
  .testTarget(
    name: "ReallyMeJOSETests",
    dependencies: [
      "ReallyMeJOSE", .product(name: "ReallyMeCrypto", package: "crypto"),
      .product(name: "ReallyMeCodec", package: "codec"),
    ],
    path: "packages/swift/Tests/ReallyMeJOSETests",
    swiftSettings: joseTestSettings
  )
)

let package = Package(
  name: "reallyme-jose",
  platforms: [.macOS(.v13), .iOS(.v16)],
  products: [
    .library(name: "ReallyMeJOSE", targets: ["ReallyMeJOSE"]),
    .library(name: "ReallyMeJOSEProto", targets: ["ReallyMeJOSEProto"]),
  ],
  dependencies: [
    .package(url: "https://github.com/apple/swift-protobuf.git", from: "1.44.0"),
    .package(url: "https://github.com/reallyme/crypto.git", "0.6.1"..<"0.7.0"),
    .package(url: "https://github.com/reallyme/codec", "0.5.2"..<"0.6.0"),
  ],
  targets: packageTargets
)
