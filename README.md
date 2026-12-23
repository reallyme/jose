<div align="center">

# ReallyMe JOSE

**JSON Object Signing and Encryption for Identity**

[![Rust CI](https://github.com/reallyme/jose/actions/workflows/ci.yml/badge.svg)](https://github.com/reallyme/jose/actions/workflows/ci.yml)
[![reallyme-jose](https://img.shields.io/crates/v/reallyme-jose?label=reallyme-jose&color=2563eb)](https://crates.io/crates/reallyme-jose)
[![Maven Central](https://img.shields.io/maven-central/v/me.really/jose?label=maven)](https://central.sonatype.com/artifact/me.really/jose)
[![npm](https://img.shields.io/npm/v/@reallyme/jose?label=npm&color=2563eb)](https://www.npmjs.com/package/@reallyme/jose)
[![Security Policy](https://img.shields.io/badge/security-policy-0f766e)](SECURITY.md)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](LICENSE-MIT)

</div>

`reallyme-jose` is a focused JOSE layer for identity systems that need compact
JWS, JWT, and JWE handling without broad algorithm negotiation. It builds on
`reallyme-codec` and `reallyme-crypto` to provide strict protected-header
validation, explicit algorithm/key binding, typed non-PII errors, and portable
conformance vectors for SDK and protocol implementations.

## Crates

This repository publishes two Rust crates:

- `reallyme-jose`: the ergonomic Rust SDK crate for compact JWS, JWT, and JWE;
- `reallyme-jose-proto`: checked-in Buffa protobuf bindings for the versioned
  JOSE wire boundary.

The workspace also builds the non-publishable `reallyme-jose-ffi` native
adapter for supported platform packages. Its versioned C ABI accepts the same
binary protobuf or generated ProtoJSON requests and returns only canonical V2
binary responses. The checked-in C header, Rust-exported limits, panic
firewall, pointer/alias validation, and cleanup function are part of that ABI.

The repository also contains the `ReallyMeJOSE` Swift 6.3 package for macOS 13
and iOS 16. Its typed JWS, JWT, and JWE facade uses the same canonical operation
contract through a checksum-bound XCFramework. The separately selectable
`ReallyMeJOSEProto` SwiftPM product exposes the generated operation messages for
applications that intentionally integrate at the wire boundary; the typed
facade remains the primary SDK product.

The `me.really:jose` Kotlin/JVM package exposes the equivalent typed facade to
Java 21 and Kotlin 2.4 callers. It reaches the same C ABI through JNI, loads
integrity-checked platform resources from an owner-restricted directory, and
keeps generated Java/Kotlin protobuf messages behind the supported API.

The separate `me.really:jose-android` AAR supports API 26 and newer with
`arm64-v8a`, `armeabi-v7a`, `x86_64`, and `x86` native libraries. Its build
binds every library to the source commit and verifies the completed archive;
CI also executes the minified release consumer on an Android emulator.

The `@reallyme/jose` TypeScript package exposes the same typed facade through
the canonical operation contract compiled to WebAssembly. Provider setup is
explicit, untrusted boundary values are validated before dispatch, and the
package clears its owned byte arrays for keys, plaintext, claims, and wire
responses after use. The protobuf writer and JavaScript runtime can retain
additional copies, so this is best-effort erasure.

Swift, Kotlin/JVM, the minified Android consumer, and TypeScript/WASM execute
the same 104 checked-in JWS, JWT, JWE, and panva conformance cases as Rust. Their
wire APIs additionally test byte-identical binary
protobuf/ProtoJSON responses and exact typed negative mappings.

The TypeScript/WASM lane implements 98 of those cases. The P-384 and P-521
ECDH-ES cases are retained in its matrix and must return the typed
`providerUnsupported` result; there is no silent provider fallback.

Package publication is split into unprivileged preflight and credentialed
promotion workflows. Dispatch each package preflight with the version and full
`source_sha` while `main` points at the release commit. The preflights require
successful Required CI for that SHA. Use the version and full source SHA or
the `gh workflow run` command from that ecosystem's successful preflight
summary. The publish workflows promote the exact preflight
artifacts and verify their digests or native inventory before upload.

When a push to `main` changes the workspace `Cargo.lock`, successful Required
CI automatically dispatches the Swift, Kotlin/Android, and npm package
preflights for that version and commit. The version must be coordinated across
the release manifests. A new publication requires an unused version. If `main`
advances before dispatch, use the current release commit and its CI evidence.
Publication uses the same gated promotion workflows for automatic and manual
preflights.

The crates.io preflight discovers the previous published version of each Rust
crate for its public API compatibility check.

The Android lane tests a minified consumer against the staged AAR. Maven
preflight reuses that publication and verifies the hashes of all five JVM
native producers before assembling both packages. Wait for a qualifying CI run
that retains the Android publication before dispatching Maven preflight.

Maintainers can build the equivalent signed Central Portal deployment bundle
locally. The script verifies one successful Kotlin/Android preflight for the
exact current commit and package version, downloads and verifies all producer
native digests, builds the Android libraries, tests both packages, and writes
the repository-layout archive beneath `build/maven-central-upload/out`:

Provide `MAVEN_SIGNING_PASSWORD` through a secret manager or a concealed shell
prompt before running these commands.

```sh
export MAVEN_SIGNING_KEY_ID='<long GPG key ID or fingerprint>'
export MAVEN_SIGNING_PASSWORD
export KOTLIN_NATIVE_RESOURCES_DIR="$PWD/build/kotlin-native-resources"
export ANDROID_NDK_HOME="${ANDROID_HOME}/ndk/30.0.16248370"
scripts/maven-central-bundle.local.sh
```

The current commit must be available on `main` before the script can dispatch a
missing preflight. It never uploads the resulting bundle to Maven Central.

The Rust SDK provides borrowed application interfaces. The protobuf crate is
published separately because Cargo requires optional normal dependencies to
exist in the registry. Both supported runtime lanes include the generated
contract, which defines public operations, policies, algorithms, errors, and
limits. Native and generated APIs share semantic implementations.

CI pins the release-readiness v0.10.0 checkout at
`c493a43b743d8a6439a7eb5a2776cab0fafb6410`. The separately pinned
`prepare-readiness` action verifies the generator inputs and installs the
approved tools outside the checkout. The checker regenerates the bindings
and compares the complete output inventory and bytes. Missing evidence or
a mismatch blocks release.

For local checks, use Node 26 and the same checker revision in
`.release-readiness`. Check out the action revision pinned in
`.github/workflows/readiness.yml` separately at `../release-readiness`.
Run the following from the JOSE root in Bash on macOS arm64 or Linux x86-64
with Swift 6.2 or later and rustup installed. Keep the temporary directory
until the checks finish.

```bash
set -euo pipefail
npm ci --prefix .release-readiness --include=dev --ignore-scripts --no-audit --no-fund
tools="$(mktemp -d)"
GITHUB_REPOSITORY=reallyme/jose RUNNER_TEMP="$tools" GITHUB_ENV="$tools/environment" \
  bash ../release-readiness/.github/actions/prepare-readiness/prepare.sh
while IFS= read -r setting; do export "$setting"; done < "$tools/environment"
RELEASE_READINESS_PUBLIC_REPO=true node .release-readiness/scripts/run-consumer-check.mjs
```

Package preflight checks dependency ranges in the staged publication, along
with dependency freshness, security advisories, and CI action and tool pins.
With cargo-audit 0.23.0 and cargo-outdated 0.20.0 installed, run the freshness
check locally before preparing a candidate:

```sh
node .release-readiness/scripts/run-consumer-check.mjs --check-dependencies
```

In the same shell, check the public CI wiring and generated bindings locally.

```sh
RELEASE_READINESS_PUBLIC_REPO=true node .release-readiness/scripts/run-consumer-check.mjs --check-workflows
RELEASE_READINESS_PUBLIC_REPO=true RELEASE_VERSION=0.10.0 \
  node .release-readiness/scripts/run-consumer-check.mjs \
  --generated-freshness --release-packages --policy-only
```

Release readiness requires the declared crates.io versions and rejects path or
Git overrides. Local sibling dependency substitutions must be removed before
running the release contract so the checked graph matches the dependencies that
consumers receive.

Consumers can pick up compatible Crypto and Codec releases when they refresh
their own dependency resolution. The committed lockfiles record the graph used
to build and test JOSE. The Swift XCFramework, JVM and Android native libraries,
and npm Wasm binary include compiled Rust dependencies. A Rust dependency fix
in those artifacts requires a JOSE rebuild and a new SDK release.

The protobuf boundary exists so FFI, WASM, Swift, Kotlin, TypeScript, and
out-of-process adapters can share one generated byte contract around the same
Rust dispatch and error semantics. It is not a second JOSE implementation and
does not define an RPC service, transport, endpoint, framing protocol, or
service-discovery model. Those concerns belong to the embedding application.

## Install

```toml
[dependencies]
reallyme-jose = "^0.10.0"
```

```sh
npm install "@reallyme/jose@^0.10.0"
```

## Supported JOSE Surface

`reallyme-jose` supports a deliberately small JOSE profile:

- built-in compact JWS for `ES256`, `EdDSA`, and [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)
  `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`. ML-DSA uses the exact JWS
  signing input and an empty context. Supply a 32-byte seed for signing
  and the decoded AKP `pub` bytes for verification;
- unsigned JWT parsing, plus signed JWT verification with algorithm/key binding,
  temporal policy, and `typ` policy;
- JWT signing and verification for `ES256`, `ES256K`, `EdDSA`, all three ML-DSA
  parameter sets, and all twelve pure SLH-DSA parameter sets. Post-quantum JWTs
  bind fixed-width signatures to public AKP keys. The `alg` value uses the
  exact Crypto identifier, such as `SLH-DSA-SHAKE-256f`. Peers must support the
  selected identifier. `ES256K` uses the low-S secp256k1 policy in `reallyme-crypto`;
- compact JWE encryption and decryption for `dir` and `ECDH-ES`;
- AES-GCM content encryption with `A128GCM`, `A192GCM`, and `A256GCM`;
- ECDH-ES over P-256, P-384, and P-521 in the native lane;
- opt-in compact-JWE compression with raw DEFLATE (`zip = "DEF"`).

The profile follows RFC 7515, RFC 7516, RFC 7518, RFC 7519, and RFC 8725.
It binds the `EdDSA` identifier to Ed25519, but does not yet accept RFC 9864's
fully specified `Ed25519` identifier. Algorithm identifiers map explicitly to
ReallyMe crypto primitives;
caller-supplied JOSE headers never select arbitrary algorithms or keys. `EdDSA`
identifies Ed25519 only; signed JWT verification checks the JWK algorithm and
curve binding.

Unsigned JWT decoding is parsing only. It enforces the `alg = "none"` compact
shape but does not authenticate the sender, so verifier-grade paths must use
the signed JWT verification helpers.

JOSE computes SHA-256 JWK thumbprints over required members. For AKP these
are `alg`, `kty`, and `pub` in that order. Keep `priv` out of public JWKs.
This crate uses the `reallyme-crypto` JWK representation for algorithm,
curve, and `kid` binding, and rejects untrusted key-indirection headers in
compact JWS/JWT/JWE inputs.

ES256 verification accepts both low-S and high-S ECDSA signatures that are
otherwise valid JOSE signatures. That is RFC 7515-compatible; applications that
deduplicate by token hash should canonicalize at a higher layer rather than
assuming every issuer emits one unique compact serialization. Face ID and Secure
Enclave protected P-256 keys may emit canonical signatures in practice, but this
verifier does not depend on that signer behavior: replay protection, audit
identity, and cache keys should be bound to the challenge, nonce, `jti`, payload
hash, and key identity rather than raw compact-token or signature bytes.
JWT-only ES256K verification is intentionally stricter: the secp256k1 backend
enforces low-S and rejects otherwise valid high-S signatures.

Signed JWT temporal validation accepts only positive, integral NumericDate
seconds. Fractional, negative, and zero values fail closed even though RFC
7519's NumericDate syntax is broader. Expiration remains exclusive after clock
skew is applied: a token is expired when `now - skew >= exp`. Verification
time must be positive, and clock/issued-at skew may not exceed 300 seconds.

Direct-key JWE encryption generates a fresh 96-bit IV for every message, but a
stateless encryptor cannot count all uses of a caller-owned CEK. Applications
must maintain an AES-GCM per-key invocation budget and rotate the CEK before the
applicable NIST SP 800-38D limit is reached.
The native ABI's owned-response calls execute once per request. JNI and
the linked Swift provider use them. The runtime-loaded Swift provider also
uses them with compatible native libraries. Legacy caller-owned sizing and
write calls each consume an AES-GCM invocation.

Compact-JWE compression is disabled by default. Encryption compresses with the
raw DEFLATE format before AES-GCM encryption and serializes `zip = "DEF"` in the
protected header. Decryption authenticates the complete compact JWE before it
inflates plaintext, rejects trailing compressed data, and enforces a 1 MiB
decompressed-plaintext ceiling. The live compressed and decompressed plaintext
owners are zeroized on drop. Codec workspaces and allocator copies created
during growth may retain data; strict erasure requirements should leave `DEF`
disabled. Callers must opt in to `DEF` through the protected-header
policy; an empty allowlist rejects every `zip` value.

Compression changes the ciphertext length and can expose secret-dependent size
information when attacker-controlled and confidential values share a
plaintext. Do not enable it for such mixed-origin content. Protocol adapters
must negotiate compression before calling the primitive. In OpenID4VCI 1.0,
issuers that enable this primitive advertise `zip_values_supported: ["DEF"]`;
absence of that metadata means the request must remain uncompressed.

ECDH-ES protected headers use a deliberately minimal `epk` profile. Only
`kty`, `crv`, `x`, and `y` are accepted. Additional standalone-JWK metadata
such as `kid`, `use`, or `alg`, private `d`, and zero-stripped coordinates fail
closed. The coordinates must use the full curve width required by RFC 7518.
The random source passed to compact-JWE encryption supplies the AES-GCM IV;
ephemeral ECDH keypairs are generated independently by the cryptographic
backend's CSPRNG.

Decoded claims can be returned as `serde_json::Value` or caller-owned types for
normal Rust SDK ergonomics. Those deserialized values are not zeroizing owners,
so privacy-sensitive callers should keep claim lifetimes short or use the
claims-JSON byte helpers when they need explicit zeroization at the JOSE
boundary.

The wasm feature lane uses package-owned Rust cryptographic implementations and
executes the applicable portable JOSE vectors under a JavaScript WASM host. The
host supplies secure randomness through the Web Crypto integration; public-key
validation and shared-secret calculation remain inside `reallyme-crypto`.

The following JOSE features are not part of this profile and fail closed:

- RSA JWS and RSA JWE algorithms;
- AES Key Wrap and PBES2 key management;
- JWE JSON serialization;
- `b64`, `crit`, `jku`, and `x5u` protected-header parameters, plus every `zip`
  value other than the explicitly enabled `DEF` algorithm.

Embedded `jwk` headers are rejected by default. JWE also rejects embedded
`x5c`. An explicit signed-JWT header policy can tolerate `jwk` or `x5c`
presence, but ignores their contents: key selection and verification still use
the caller-supplied JWK and public key. Compact JWS accepts non-critical `x5c`
and JAdES metadata without interpreting it so callers can obtain the exact
signed header from an authenticated-parts verification API. Profile-aware
callers must bind that returned metadata to the supplied verification key.

## Wire Boundary

The `wire` module provides a transport-neutral,
Codec-style operation execution lane. Its byte-level flow is:

1. Encode one `JoseOperationRequest`, whose `oneof` selects the operation.
2. Pass those bytes to the versioned `execute_operation_v1` entrypoint.
3. Decode `JoseOperationResponse`, require contract version V2, require the
   response variant to match the submitted operation, and then handle its
   generated `result` or `error` outcome.

Malformed requests return a canonical response with a typed `boundary_error`.
After an operation is selected, success and failure remain nested under that
operation, so callers never infer result meaning from opaque bytes. The
`execute_operation_json_v1` entrypoint changes request decoding only and returns
the same binary `JoseOperationResponse` as `execute_operation_v1`.

The canonical versioned entrypoints are the only executable wire surface.
FFI, JNI, Swift, Kotlin, Android, and TypeScript/WASM adapters consume the same
generated V2 response. The `_v1` function suffix refers to native function ABI;
the response contract version is checked separately.

Wire errors preserve both the branch (`primitive`, `provider`, or `backend`) and
the exact `JoseErrorReason`. Malformed protobuf, malformed JSON, unsupported
algorithms, provider failures, invalid keys, invalid lengths, authentication
failures, and invalid signatures are kept distinct at this boundary.

The same JOSE operation failure carries the same protobuf branch and
`JoseErrorReason` through Swift, TypeScript/WASM, and Kotlin/JNI. Each SDK
surfaces it through its public error type. A distinction belongs in
`JoseErrorReason` when consumers of the shared operation response need it.

SDK setup and provider-response failures use `JoseSdkErrorCode` locally.
A distinct code gives callers a specific diagnosis or recovery action.
TypeScript preserves its string `code` and exposes the protobuf value as
`schemaCode`. Swift and JVM errors expose the protobuf value as `code`.

| SDK | Provider setup failures |
| --- | --- |
| TypeScript/WASM | Explicit installation is required. A missing provider reports `PROVIDER_NOT_INSTALLED`, and setup failures report `PROVIDER_FAILURE`. |
| Swift | The native loader distinguishes unsupported platform, missing library, load failure, missing symbol, and incompatible ABI. For `nativeSymbolMissing`, check the library's exports. |
| Kotlin/Java and Android | The native loader reports setup failures through `NativeProviderFailure` with `PROVIDER_FAILURE`. |

SDK signing providers are explicit, process-local capabilities. The shared core
validates JWS/JWT inputs, prepares exact signing bytes, and verifies the returned
signature against the bound public key before composing output. Preparation is
unauthenticated. Codec encoding and JOSE policy remain in the shared Rust core.

| Signing adapter | Key custody | Algorithms |
| --- | --- | --- |
| Swift Crypto 0.6.0 | Owned software key or existing Secure Enclave handle | EdDSA, ES256, ES256K, ML-DSA for JWS and JWT, SLH-DSA for JWTs, ES256 for Secure Enclave |
| Kotlin Crypto 0.6.0 | Owned software key or existing Android hardware Keystore handle | EdDSA, ES256, ES256K, ML-DSA for JWS and JWT, SLH-DSA for JWTs, ES256 for Keystore |
| npm Crypto 0.6.0 | Owned software key or caller-supplied asynchronous provider | EdDSA, ES256, ES256K, ML-DSA for JWS and JWT, SLH-DSA for JWTs |

ML-DSA signing imports a 32-byte FIPS 204 seed. SLH-DSA signing imports the
expanded FIPS 205 private key `SK.seed || SK.prf || PK.seed || PK.root` and uses
the empty context. Kotlin and TypeScript applications must initialize their
Crypto native or WASM provider before importing a post-quantum key.

Platform handles never enter the JOSE wire request. Provider failure does not
select a fallback key or backend. Existing raw-key operations retain their
behavior. No WebCrypto signing provider is supplied by Crypto 0.6.0.

JWT wire header policy is presence-sensitive: an omitted policy requires an
explicit `typ: JWT` header. To accept tokens from a legacy issuer that omits
`typ`, set `allow_missing_typ` in an explicit policy.

JWT verification requires one `verification.mode`: `signature_only`, `claims`,
or `temporal_only`. Time-validating modes require a valid current time and
bounded skew. JWT signing uses optional `header_options`: absence defaults to
`typ: JWT`, a present message without `typ` omits it, and an empty `typ` is invalid.

JWE decrypt requests can carry a presence-sensitive protected-header policy.
Adapters can require `kid` and bind exact `kid`, `typ`, `cty`, `apu`, and `apv`
values. The wrapper messages distinguish an omitted expectation from an
explicitly expected empty string or byte sequence, which is required for
protocol context binding.

Owned wire output buffers use `Zeroizing<Vec<u8>>`. Responses can carry claims
JSON or decrypted plaintext, so adapters must treat returned bytes as sensitive
until they are handed to the next owner or destroyed.

Private EC operations reserve cleanup stack space beyond live caller frames:
64 KiB for native P-256 and 192 KiB for native P-384/P-521 or WASM P-256.
Cleanup does not cover caller-owned buffers, ABI-preserved registers, WASM host
registers, or aborted executions; those remain the caller's responsibility.

Compact JOSE tokens are limited to 1 MiB. Binary operation requests, including
protobuf overhead, are also limited to 1 MiB, so usable payload space depends
on headers, keys, and encoding expansion.

The JSON adapter has a 1.5 MiB text limit and, after decoding,
also rejects any message whose protobuf encoding would exceed the binary message
limit. This prevents JSON expansion from bypassing the binary resource budget;
the binary lane avoids JSON escaping and base64 expansion for large byte fields.

The canonical schema is shipped by `reallyme-jose-proto` under
`crates/proto/proto`; generated bindings are checked in under
`crates/proto/src/generated`. Refresh them with:

```sh
node scripts/generate-jose-proto.mjs
```

`api::contract` exposes generated protobuf types and Buffa enum wrappers.
The Rust runtime accepts compatible ReallyMe Buffa releases from 0.1.5.
The generators remain pinned for reproducible bindings.
The generator configures cleanup, guarded JSON, and borrowed views in
`buf.gen.yaml`.
`api::execute` executes generated requests; `api::execute_with_providers` accepts
caller-scoped signing and JWE capabilities through nonzero handles. The contract
also represents raw P-256 signatures, standalone ECDH-ES derivation, temporal-only
JWT verification, claim parsing, suite metadata, and supported contract limits.

The protobuf and Rust crates are released together. While the project remains
pre-1.0, a new minor release may intentionally change the schema; consumers
should keep both crates and generated adapters on the same release line.
V2 intentionally removes legacy presence/policy fields and redundant per-area
error codes. Their numbers and names are reserved. All SDKs and native/WASM
binaries must be rebuilt together; old response versions fail closed. The
repository checks compatibility against the frozen V2 descriptor and checks
schema reachability and generated-code freshness. See the
[protobuf contract](crates/proto/README.md) for migration details.

## Release Checks

Install the repository privacy hooks after cloning with
`python3 scripts/install_repository_hooks.py`. Python 3.11 or newer and Git are
required. The installer preserves existing hook setups and installs guards in
the shared local Git directory so branch switches and linked worktrees retain
protection. The guards reject force-added ignored files, staged ignore-policy
bypasses, and local-only paths in outgoing branch or tag history. They never
delete local files.

`python3 scripts/check_repository_privacy.py index` checks the exact staged
snapshot and working ignore rules. The command
`python3 scripts/check_repository_privacy.py history HEAD` checks candidate
ancestry using each commit's ignore rules while
applying protected local-only names throughout. Later build-directory exclusions
do not retroactively remove legitimate historical source layouts.

Release validators inspect archive entries, including nested packages, against
repository ignore rules. Package adapters can admit explicitly reviewed compiler
outputs for npm, Swift, Maven, native libraries, and Rust crates. These capabilities
never permit Git tracking, protected private paths, specific ignore rules, or
unexpected files within build directories. Repository
privacy runs in CI and in the required release-readiness lane. Local hooks can
be bypassed by Git options; protected remote branches, required checks, and
controlled publication credentials are also necessary. CI cannot prevent an
unprotected branch from being uploaded before a check runs.

Artifact uploads enforce the same release inventories and private-path checks.
Remote build caches are disabled; dependency caches and unreviewed build output
remain on the runner that created them. Local `npm publish` and the Maven Central
bundle script use the same package validation as CI.

The release path is Rust-first. CI runs formatting, linting, tests, native and
wasm feature-lane checks, dependency policy, advisory audit, release-readiness
checks, protobuf lint and generated-code freshness, package inspection, and fuzz
target builds. The policy lane also runs for documentation-only changes.
GitHub aggregates the applicable lanes in the `Required CI` check and reports
the contributor agreement separately.

Fuzz harnesses live in [fuzz](fuzz/) and cover compact JWS, JWT, and JWE parser
boundaries plus the protobuf/JSON process boundary.

## Formal Verification

The [Formal Verification workflow](.github/workflows/formal-verification.yml)
runs Kani against Rust production code used for JWS and JWT verification, JWE
decryption, protobuf dispatch, and native C ABI validation. It runs only on
explicit manual dispatch for the selected revision; automatic Required CI does
not invoke the proof solvers.
The temporal harnesses cover the full `u64` domain for verification time,
skew policy, and decoded NumericDates, including missing required claims,
zero timestamps, exclusive expiration, inclusive future-time boundaries,
and overflow rejection. The signed verification harnesses check that dispatch
requires agreement between the selected header and key algorithms and that
`alg: none` is rejected across the missing-type and embedded-key policy flags.

The signed-payload harness checks that JWS and JWT pass the original caller
key to signature verification and release payload bytes only after header
authorization and successful verification. Header harnesses check the JWS
algorithm match, forbidden member decisions, JWT media-type and embedded-key
policy decisions, and JWT key-identifier and key-byte comparisons. The
harnesses model parsed headers and cryptographic outcomes. Conformance tests
exercise compact parsing, media-type matching, JWK compatibility, key
normalization, and the signature backends.

Two claims-release harnesses exercise the public JWT claims-bytes entry
point. The first checks that authentication and claims decoding succeed
before policy evaluation. It models compact parsing, header authorization,
signature verification, and claims decoding. The second supplies
authenticated bytes and a fixed decoded claims set through modeled field
lookups. It varies verification time and policy choices symbolically and
checks that the original bytes are returned only after the production
temporal, audience, issuer, and subject checks pass. Integration tests
exercise compact JWTs signed with real keys through the same entry point.

The JWE harnesses check that a failed content-cipher operation can neither
release plaintext nor invoke the decompressor, and that every successful
decompression append fits the output ceiling without integer wraparound.
The ordering proof treats AEAD and DEFLATE outcomes as inputs. Integration
tests exercise the real AES-GCM backends and decoder.

The key-management harnesses check that built-in resolvers agree with the
protected `alg`, both direct CEK modes require an empty encrypted-key segment,
and `epk`, `apu`, and `apv` obey the selected mode's structural rules. They
also check every candidate key length against the selected AES-GCM suite.
Integration tests cover caller-supplied provider outputs and exercise the
ECDH-ES KDF for each suite.

The ephemeral-key harnesses check the required public JWK members, binding
to the resolver's curve, and exact widths for both decoded coordinates.
Agreement runs only after validation succeeds. The harnesses model parsed
members and decoded lengths. Integration tests exercise JSON and Base64URL
decoding, SEC1 point validation, and the curve backends.

The protobuf harnesses check that dispatch preserves the selected operation
on success and error and that only the matching consumer accepts an
operation-scoped response. The dispatch harnesses run the production dispatcher
and response validator with symbolic adapter outcomes. Separate harnesses check
that only V2 passes decoded response-version validation, only EdDSA, ES256, and the
three ML-DSA parameter sets pass JWS selector validation, and the binary unknown-field budget rejects an
unrecognized selector before reading its value. Wire tests exercise the
binary and ProtoJSON routes and unknown binary fields alongside known ones.

The native C ABI harnesses check the three caller address ranges over the
full machine-word domain. They verify that both operation entry points
reject invalid pointer, length, or overlap metadata before borrowing or
writing any caller memory, and that cleanup rejects invalid ranges before
borrowing them. The harnesses model addresses and exclude the panic
firewall and cryptographic execution. The C caller supplies live storage,
correct pointer provenance, and exclusive access to writable ranges.

For responses within the ABI limit, the FFI response writer reports the
exact encoded size for every capacity. The full machine-word proof checks
that a short buffer never reaches the output borrow and a fitting buffer
contributes only the reported prefix. A separate harness uses real
buffers of up to four bytes to verify the copied prefix and the unchanged
remainder. ABI tests cover larger buffers through both entry points.

JWE size harnesses verify fixed-width SEC1 coordinate extraction, the
Base64URL coordinate width and JSON-safe alphabet, the AES-GCM output-width
check, and checked compact sizing. The generated protobuf response is length-delimited,
and the envelope harness bounds its size for every permitted compact length.
The FFI tests run real encryption for direct keys and ECDH-ES on P-256, P-384,
and P-521 across the three AES-GCM suites, with and without DEFLATE. Two
successful encryptions of the same request report the same encoded size.
Independent failures, including unavailable entropy, can change the outcome
and therefore the encoded size.

The owned-response harnesses check that a valid call executes once and
transfers the original allocation, that rejected execution preserves the
owner slot, and that release clears the slot before returning the allocation
to Rust. The cleanup harness checks the allocation after the destructor's wipe
and before deallocation. It verifies that every byte, including spare
capacity, is zero, using symbolic bytes and lengths within a four-byte
allocation. Callers
must release the unique live owner after all borrowed views end. Platform
tests exercise the C exports and the Swift and JNI copy paths.

With [Kani 0.68.0](https://github.com/model-checking/kani/releases/tag/kani-0.68.0)
installed and set up, run the harnesses with:

```sh
cargo kani --package reallyme-jose --lib --no-default-features --features native,wire -Z stubbing
cargo kani --package reallyme-jose-ffi --lib --no-default-features --features native -Z stubbing
```

CI requires each harness to pass and every cover property to be reachable.

## Independent Vector Audit

Committed conformance vectors are checked by `tools/vector-audit`, a standalone
Rust binary that does not depend on `reallyme-jose`, `reallyme-crypto`, or
`reallyme-codec`. It validates the vector manifest, compact JOSE structure,
JWS/JWT signatures, unsigned JWT claims, and JWE AES-GCM fixtures with
independent crates. For ECDH-ES fixtures it checks decryption using the recorded
derived CEK; it does not independently recompute ECDH or Concat-KDF. The panva
fixtures provide a separate implementation anchor for that agreement path.

The `panva-jose` vectors add a small native and WASM interop anchor for ES256,
EdDSA, ES256 JWT, and ECDH-ES P-256/A128GCM. They are not intended to replace
the broader local negative and round-trip corpus.

## References

- [RFC 7515: JSON Web Signature](https://www.rfc-editor.org/rfc/rfc7515.html)
- [RFC 7516: JSON Web Encryption](https://www.rfc-editor.org/rfc/rfc7516.html)
- [RFC 7518: JSON Web Algorithms](https://www.rfc-editor.org/rfc/rfc7518.html)
- [RFC 7519: JSON Web Token](https://www.rfc-editor.org/rfc/rfc7519.html)
- [RFC 8725: JSON Web Token Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725.html)
- [RFC 9864: Fully-Specified Algorithms for JOSE and COSE](https://www.rfc-editor.org/rfc/rfc9864.html)

## License

Licensed under either the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.

Third-party components retain their own licenses and notices.

## Copyright And Trademarks

Copyright © 2026 by ReallyMe Technologies Limited.

ReallyMe<sup>®</sup> is a registered trademark of ReallyMe LLC.
