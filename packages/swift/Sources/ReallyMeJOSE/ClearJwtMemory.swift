// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

import ReallyMeJOSEProto

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtEncodeUnsignedRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtDecodeUnsignedRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtClaimsResult) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtSignRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtHeaderEncodeOptions) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtVerifyRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtVerificationPolicy) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtSignatureOnlyPolicy) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtTemporalOnlyPolicy) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtTemporalOptions) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtHeaderValidationPolicy) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtTemporalValidationPolicy) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtEncodeUnsignedResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtDecodeUnsignedResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtSignResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtVerifyResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtSignWithProviderRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtSignWithProviderResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtRegisteredClaims) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtAudience) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtClaimsParseRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtClaimsParseResult) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwtClaimsParseResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}
