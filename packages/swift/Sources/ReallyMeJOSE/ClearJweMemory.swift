// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

import ReallyMeJOSEProto

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJweEncryptRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJweDecryptRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJweHeaderValidationPolicy) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwePlaintextResult) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJweEncryptResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJweDecryptResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJweProtectedHeader) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJweDeriveKeyRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJweEncryptWithProviderRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwePolicy) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJweDecryptWithProviderRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJweDeriveKeyResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJweEncryptWithProviderResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJweDecryptWithProviderResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}
