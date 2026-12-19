// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

type AlgorithmFromJwtAlgSignature = fn(&str) -> Result<Algorithm, JwtError>;
const _: AlgorithmFromJwtAlgSignature = self::algorithm_from_jwt_alg;
