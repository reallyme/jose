// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

import ReallyMeJOSEProto

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseOperationResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseOperationRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}
