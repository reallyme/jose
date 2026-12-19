// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

type ExternalJwsAlgorithmSignature = fn(&str) -> JoseWireResult<JoseExternalJwsAlgorithm>;
const _: ExternalJwsAlgorithmSignature = self::external_jws_algorithm;
type InspectCompactJwsSignature =
    fn(&JoseJwsInspectRequest) -> JoseWireResult<JoseInspectedCompactJws>;
const _: InspectCompactJwsSignature = self::inspect_compact_jws;
type CompactJwsSigningPartsSignature = fn(&str) -> JoseWireResult<[&str; 2]>;
const _: CompactJwsSigningPartsSignature = self::compact_jws_signing_parts;
