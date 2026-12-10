// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.jose

import com.google.protobuf.ByteString
import com.google.protobuf.UnsafeByteOperations
import me.really.jose.v1.JoseCompactResult
import me.really.jose.v1.JoseError
import me.really.jose.v1.JoseExpectedBytes
import me.really.jose.v1.JoseExpectedString
import me.really.jose.v1.JoseJweCompressionAlgorithm
import me.really.jose.v1.JoseJweDecryptResponse
import me.really.jose.v1.JoseJweEncryptResponse
import me.really.jose.v1.JoseJweHeaderValidationPolicy
import me.really.jose.v1.JoseJwsSignResponse
import me.really.jose.v1.JoseJwsVerifyResponse
import me.really.jose.v1.JoseJwtDecodeUnsignedResponse
import me.really.jose.v1.JoseJwtEncodeUnsignedResponse
import me.really.jose.v1.JoseJwtHeaderValidationPolicy
import me.really.jose.v1.JoseJwtSignResponse
import me.really.jose.v1.JoseJwtTemporalValidationPolicy
import me.really.jose.v1.JoseJwtVerifyResponse

internal inline fun <T> withOwned(vararg values: ByteArray, action: (List<ByteArray>) -> T): T {
    val maximum = ReallyMeJoseRustNativeProvider.binaryRequestLimit()
    var remaining = maximum
    for (value in values) {
        if (value.size > remaining) throw resourceLimit()
        remaining -= value.size
    }
    val owned = ArrayList<ByteArray>(values.size)
    return try {
        for (value in values) owned.add(value.copyOf())
        action(owned)
    } finally {
        owned.forEach { it.fill(0) }
    }
}

internal fun wrap(value: ByteArray): ByteString = UnsafeByteOperations.unsafeWrap(value)

internal fun utf8Length(value: String): Int {
    // Encoding to a temporary array both copies metadata and silently replaces
    // unpaired surrogates. Count valid code points before protobuf sees them.
    var length = 0
    var index = 0
    while (index < value.length) {
        val codeUnit = value[index]
        val width =
            when {
                codeUnit <= '\u007f' -> 1
                codeUnit <= '\u07ff' -> 2
                Character.isHighSurrogate(codeUnit) -> {
                    index = Math.addExact(index, 1)
                    if (index >= value.length || !Character.isLowSurrogate(value[index])) {
                        throw ReallyMeJoseException.InvalidInput()
                    }
                    4
                }
                Character.isLowSurrogate(codeUnit) -> throw ReallyMeJoseException.InvalidInput()
                else -> 3
            }
        length =
            try {
                Math.addExact(length, width)
            } catch (_: ArithmeticException) {
                throw resourceLimit()
            }
        index = Math.addExact(index, 1)
    }
    return length
}

internal fun compact(result: JoseCompactResult): String {
    requireClean(result)
    return result.compact
}

internal fun sdkError(error: JoseError): ReallyMeJoseException.JoseFailure {
    requireClean(error)
    val branch: ReallyMeJoseErrorBranch
    val reasonCode: Int
    when (error.errorCase) {
        JoseError.ErrorCase.PRIMITIVE -> {
            requireClean(error.primitive)
            branch = ReallyMeJoseErrorBranch.PRIMITIVE
            reasonCode = error.primitive.reasonValue
        }
        JoseError.ErrorCase.PROVIDER -> {
            requireClean(error.provider)
            branch = ReallyMeJoseErrorBranch.PROVIDER
            reasonCode = error.provider.reasonValue
        }
        JoseError.ErrorCase.BACKEND -> {
            requireClean(error.backend)
            branch = ReallyMeJoseErrorBranch.BACKEND
            reasonCode = error.backend.reasonValue
        }
        else -> malformed()
    }
    val reason = ReallyMeJoseErrorReason.fromCode(reasonCode) ?: malformed()
    if (reason.branch != branch) malformed()
    return ReallyMeJoseException.JoseFailure(branch, reason)
}

internal fun resourceLimit(): ReallyMeJoseException.JoseFailure =
    ReallyMeJoseException.JoseFailure(
        ReallyMeJoseErrorBranch.PRIMITIVE,
        ReallyMeJoseErrorReason.COMMON_RESOURCE_LIMIT_EXCEEDED,
    )

internal fun malformed(): Nothing = throw ReallyMeJoseException.MalformedProviderResponse()

internal fun requireClean(message: com.google.protobuf.MessageLite) {
    val clean =
        when (message) {
            is me.really.jose.v1.JoseExternalSignaturePrepareResult -> !message.reallyMeHasUnknownFieldsForValidation()
            is me.really.jose.v1.JoseExternalSignaturePrepareResponse ->
                !message
                    .reallyMeHasUnknownFieldsForValidation()
            is JoseCompactResult -> !message.reallyMeHasUnknownFieldsForValidation()
            is me.really.jose.v1.JoseVerifyResult -> !message.reallyMeHasUnknownFieldsForValidation()
            is me.really.jose.v1.JoseJwtClaimsResult -> !message.reallyMeHasUnknownFieldsForValidation()
            is me.really.jose.v1.JoseJwePlaintextResult -> !message.reallyMeHasUnknownFieldsForValidation()
            is JoseError -> !message.reallyMeHasUnknownFieldsForValidation()
            is me.really.jose.v1.JosePrimitiveError -> !message.reallyMeHasUnknownFieldsForValidation()
            is me.really.jose.v1.JoseProviderError -> !message.reallyMeHasUnknownFieldsForValidation()
            is me.really.jose.v1.JoseBackendError -> !message.reallyMeHasUnknownFieldsForValidation()
            is JoseJwsSignResponse -> !message.reallyMeHasUnknownFieldsForValidation()
            is JoseJwsVerifyResponse -> !message.reallyMeHasUnknownFieldsForValidation()
            is JoseJwtEncodeUnsignedResponse -> !message.reallyMeHasUnknownFieldsForValidation()
            is JoseJwtDecodeUnsignedResponse -> !message.reallyMeHasUnknownFieldsForValidation()
            is JoseJwtSignResponse -> !message.reallyMeHasUnknownFieldsForValidation()
            is JoseJwtVerifyResponse -> !message.reallyMeHasUnknownFieldsForValidation()
            is JoseJweEncryptResponse -> !message.reallyMeHasUnknownFieldsForValidation()
            is JoseJweDecryptResponse -> !message.reallyMeHasUnknownFieldsForValidation()
            else -> false
        }
    if (!clean) malformed()
}

internal fun protoJwtHeaderPolicy(value: ReallyMeJoseJwtHeaderPolicy): JoseJwtHeaderValidationPolicy {
    if (value.acceptedTypeValues.size > JoseContractValues.ACCEPTED_TYPE_VALUES) {
        throw ReallyMeJoseException.JoseFailure(
            ReallyMeJoseErrorBranch.PRIMITIVE,
            ReallyMeJoseErrorReason.COMMON_RESOURCE_LIMIT_EXCEEDED,
        )
    }
    for (type in value.acceptedTypeValues) utf8Length(type)
    return JoseJwtHeaderValidationPolicy
        .newBuilder()
        .setAllowMissingTyp(value.allowMissingType)
        .setAllowEmbeddedKeyHeader(value.allowEmbeddedKeyHeader)
        .addAllAcceptedTypValues(value.acceptedTypeValues)
        .build()
}

internal fun protoJwtClaimsPolicy(value: ReallyMeJoseJwtClaimsPolicy): JoseJwtTemporalValidationPolicy {
    // Protobuf uint64 setters accept signed Long bit patterns. Reject negative
    // times before serialization can reinterpret them as far-future dates.
    if (value.nowUnix <= 0) {
        throw ReallyMeJoseException.JoseFailure(
            ReallyMeJoseErrorBranch.PRIMITIVE,
            ReallyMeJoseErrorReason.JWT_INVALID_VERIFICATION_TIME,
        )
    }
    if (value.clockSkewSeconds < 0 || value.maximumFutureIssuedAtSkewSeconds < 0) {
        throw ReallyMeJoseException.JoseFailure(
            ReallyMeJoseErrorBranch.PRIMITIVE,
            ReallyMeJoseErrorReason.JWT_INVALID_VERIFICATION_POLICY,
        )
    }
    if (value.expectedIssuer?.isEmpty() == true || value.expectedSubject?.isEmpty() == true) {
        throw ReallyMeJoseException.JoseFailure(
            ReallyMeJoseErrorBranch.PRIMITIVE,
            ReallyMeJoseErrorReason.JWT_INVALID_VERIFICATION_POLICY,
        )
    }
    utf8Length(value.expectedAudience)
    value.expectedIssuer?.let { utf8Length(it) }
    value.expectedSubject?.let { utf8Length(it) }
    val builder =
        JoseJwtTemporalValidationPolicy
            .newBuilder()
            .setRequireExp(value.requireExpiration)
            .setRequireNbf(value.requireNotBefore)
            .setRequireIat(value.requireIssuedAt)
            .setClockSkewSeconds(value.clockSkewSeconds)
            .setMaxFutureIatSkewSeconds(value.maximumFutureIssuedAtSkewSeconds)
            .setNowUnix(value.nowUnix)
            .setExpectedAudience(value.expectedAudience)
    value.expectedIssuer?.let {
        builder.setExpectedIssuerConstraint(JoseExpectedString.newBuilder().setValue(it).build())
    }
    value.expectedSubject?.let {
        builder.setExpectedSubjectConstraint(JoseExpectedString.newBuilder().setValue(it).build())
    }
    return builder.build()
}

internal fun protoJweHeaderPolicy(
    value: ReallyMeJoseJweHeaderPolicy,
    owned: MutableList<ByteArray>,
): JoseJweHeaderValidationPolicy {
    value.expectedKeyIdentifier?.let { utf8Length(it) }
    value.expectedType?.let { utf8Length(it) }
    value.expectedContentType?.let { utf8Length(it) }
    val builder =
        JoseJweHeaderValidationPolicy
            .newBuilder()
            .setRequireKid(value.requireKeyIdentifier)
            .addAllAllowedCompressionAlgorithms(
                value.allowedCompressionAlgorithms.map(::protoCompressionAlgorithm),
            )
    if (value.expectedKeyIdentifier != null) {
        builder.setExpectedKid(JoseExpectedString.newBuilder().setValue(value.expectedKeyIdentifier).build())
    }
    if (value.expectedType != null) {
        builder.setExpectedTyp(JoseExpectedString.newBuilder().setValue(value.expectedType).build())
    }
    if (value.expectedContentType != null) {
        builder.setExpectedCty(JoseExpectedString.newBuilder().setValue(value.expectedContentType).build())
    }
    value.agreementPartyUInfoCopy()?.let { bytes ->
        owned.add(bytes)
        builder.setExpectedApu(JoseExpectedBytes.newBuilder().setValue(wrap(bytes)).build())
    }
    value.agreementPartyVInfoCopy()?.let { bytes ->
        owned.add(bytes)
        builder.setExpectedApv(JoseExpectedBytes.newBuilder().setValue(wrap(bytes)).build())
    }
    return builder.build()
}

internal fun protoJwtVerification(value: ReallyMeJoseJwtVerification): me.really.jose.v1.JoseJwtVerificationPolicy {
    val builder =
        me.really.jose.v1.JoseJwtVerificationPolicy
            .newBuilder()
    when (value) {
        ReallyMeJoseJwtVerification.SignatureOnly ->
            builder
                .setSignatureOnly(
                    me.really.jose.v1.JoseJwtSignatureOnlyPolicy
                        .getDefaultInstance(),
                )
        is ReallyMeJoseJwtVerification.Claims -> builder.setClaims(protoJwtClaimsPolicy(value.policy))
        is ReallyMeJoseJwtVerification.TemporalOnly -> {
            val policy = value.policy
            if (policy.nowUnix <= 0) {
                throw ReallyMeJoseException
                    .JoseFailure(
                        ReallyMeJoseErrorBranch.PRIMITIVE,
                        ReallyMeJoseErrorReason.JWT_INVALID_VERIFICATION_TIME,
                    )
            }
            if (policy.clockSkewSeconds < 0 || policy.maximumFutureIssuedAtSkewSeconds < 0) {
                throw ReallyMeJoseException
                    .JoseFailure(
                        ReallyMeJoseErrorBranch.PRIMITIVE,
                        ReallyMeJoseErrorReason.JWT_INVALID_VERIFICATION_POLICY,
                    )
            }
            val options =
                me.really.jose.v1.JoseJwtTemporalOptions
                    .newBuilder()
                    .setRequireExp(policy.requireExpiration)
                    .setRequireNbf(policy.requireNotBefore)
                    .setRequireIat(policy.requireIssuedAt)
                    .setClockSkewSeconds(policy.clockSkewSeconds)
                    .setMaxFutureIatSkewSeconds(policy.maximumFutureIssuedAtSkewSeconds)
            builder
                .setTemporalOnly(
                    me.really.jose.v1.JoseJwtTemporalOnlyPolicy
                        .newBuilder()
                        .setOptions(options)
                        .setNowUnix(policy.nowUnix),
                )
        }
    }
    return builder.build()
}
