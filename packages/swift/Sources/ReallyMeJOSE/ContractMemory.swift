// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

import ReallyMeJOSEProto

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseError) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJosePrimitiveError) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseProviderError) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseBackendError) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseInspectedCompactJws) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseCompactResult) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseVerifyResult) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseExpectedString) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseExpectedBytes) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseSignatureSignRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseSignatureVerifyRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseSignatureResult) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseValidationResult) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseSignatureSuiteInfoRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseSignatureSuiteInfoResult) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseExternalSignatureInput) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseExternalSignaturePrepareRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseExternalSignaturePrepareResult) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseExternalSignaturePrepareResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseExternalSignatureCompleteRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseSecretBytes) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseContractInfoRequest) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseContractInfoResult) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseSignatureSignResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseSignatureVerifyResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseSignatureSuiteInfoResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseContractInfoResponse) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwkThumbprintSha256Request) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwkThumbprintAkpMembers) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwkThumbprintEcMembers) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwkThumbprintOkpMembers) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwkThumbprintRsaMembers) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwkThumbprintOctMembers) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwkThumbprintSha256Result) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}

func clearSensitiveFields(_ message: inout ReallyMeProtoJoseJwkThumbprintSha256Response) {
  message.reallyMeClearSensitiveFields { ReallyMeJOSEMemory.clearOwned(&$0) }
}
