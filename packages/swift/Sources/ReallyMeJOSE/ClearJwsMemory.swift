// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

import ReallyMeJOSEProto

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwsTransportMemberPolicy) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwsTransportPolicy) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwsTransportFrameBudgets) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwsTransportComposeBudgets) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwsTransportFrameRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwsTransportFrameResult) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwsTransportComposeRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwsTransportCompactResult) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwsTransportFrameResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwsTransportComposeResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwsSignWithProviderRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwsEncodeX509ProtectedHeaderRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwsX509ProtectedHeaderResult) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwsEncodeX509ProtectedHeaderResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwsInspectRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwsInspectResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwsVerifyWithProviderRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwsSignRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwsVerifyRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwsSignResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwsVerifyResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}
