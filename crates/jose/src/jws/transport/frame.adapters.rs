// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

type FrameCompactJwsUnauthenticatedSignature =
    for<'a> fn(&FrameCompactJwsRequest<'a, '_>) -> Result<UnauthenticatedCompactJwsView<'a>, Error>;
const _: FrameCompactJwsUnauthenticatedSignature = self::frame_compact_jws_unauthenticated;
