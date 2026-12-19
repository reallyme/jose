// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

type ComposeCompactJwsUnauthenticatedSignature =
    fn(&ComposeCompactJwsRequest<'_>) -> Result<UnauthenticatedCompactJws, Error>;
const _: ComposeCompactJwsUnauthenticatedSignature = self::compose_compact_jws_unauthenticated;
