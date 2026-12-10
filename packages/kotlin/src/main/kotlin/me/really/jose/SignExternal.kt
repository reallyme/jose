// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.jose

import me.really.jose.v1.JoseExternalJwsAlgorithm
import me.really.jose.v1.JoseExternalSignatureCompleteRequest
import me.really.jose.v1.JoseExternalSignatureInput
import me.really.jose.v1.JoseExternalSignaturePrepareRequest
import me.really.jose.v1.JoseExternalSignaturePrepareResponse
import me.really.jose.v1.JoseJwsSignResponse
import me.really.jose.v1.JoseJwsSignWithProviderRequest
import me.really.jose.v1.JoseJwtHeaderEncodeOptions
import me.really.jose.v1.JoseJwtSignWithProviderRequest
import me.really.jose.v1.JoseOperationRequest
import me.really.jose.v1.JoseOperationResponse

internal fun signExternalJws(
    header: ByteArray,
    payload: ByteArray,
    provider: ReallyMeJoseSignatureProvider,
    embedded: Boolean,
): String =
    withOwned(header, payload, providerValue { provider.publicKey }) { owned ->
        val algorithm = providerValue { provider.algorithm }
        val jws =
            JoseJwsSignWithProviderRequest
                .newBuilder()
                .setProtectedHeaderJson(wrap(owned[0]))
                .setPayload(wrap(owned[1]))
                .setAllowEmbeddedJwk(embedded)
                .setAlgorithm(externalAlgorithm(algorithm))
                .build()
        val input =
            JoseExternalSignatureInput
                .newBuilder()
                .setJws(jws)
                .setPublicKey(wrap(owned[2]))
                .build()
        signExternal(input, algorithm, provider)
    }

internal fun signExternalJwt(
    claims: ByteArray,
    jwk: ByteArray,
    provider: ReallyMeJoseSignatureProvider,
    header: ReallyMeJoseJwtHeaderOptions?,
): String =
    withOwned(claims, jwk, providerValue { provider.publicKey }) { owned ->
        val algorithm = providerValue { provider.algorithm }
        val jwt =
            JoseJwtSignWithProviderRequest
                .newBuilder()
                .setClaimsJson(wrap(owned[0]))
                .setJwkJson(wrap(owned[1]))
        if (header != null) {
            if (header.type == "") throw ReallyMeJoseException.InvalidInput()
            val options = JoseJwtHeaderEncodeOptions.newBuilder()
            header.type?.let {
                utf8Length(it)
                options.setTyp(it)
            }
            jwt.setHeaderOptions(options)
        }
        val input =
            JoseExternalSignatureInput
                .newBuilder()
                .setJwt(jwt)
                .setPublicKey(wrap(owned[2]))
                .build()
        signExternal(input, algorithm, provider)
    }

private fun signExternal(
    input: JoseExternalSignatureInput,
    algorithm: ReallyMeJoseSignatureAlgorithm,
    provider: ReallyMeJoseSignatureProvider,
): String {
    val encoding = providerValue { provider.encoding }
    val prepare = JoseExternalSignaturePrepareRequest.newBuilder().setInput(input).build()
    val prepareRequest = JoseOperationRequest.newBuilder().setExternalSignaturePrepare(prepare).build()
    val message =
        ReallyMeJose.execute(prepareRequest) { response ->
            if (response.responseCase != JoseOperationResponse.ResponseCase.EXTERNAL_SIGNATURE_PREPARE) malformed()
            val selected = response.externalSignaturePrepare
            requireClean(selected)
            when (selected.outcomeCase) {
                JoseExternalSignaturePrepareResponse.OutcomeCase.RESULT -> {
                    val result = selected.result
                    requireClean(result)
                    if (result.algorithm != protoSignatureAlgorithm(algorithm) ||
                        result.signingInput.isEmpty
                    ) {
                        malformed()
                    }
                    result.signingInput.toByteArray()
                }
                JoseExternalSignaturePrepareResponse.OutcomeCase.ERROR -> throw sdkError(selected.error)
                else -> malformed()
            }
        }
    try {
        val signature = providerValue { provider.sign(message) }
        try {
            val complete =
                JoseExternalSignatureCompleteRequest
                    .newBuilder()
                    .setInput(input)
                    .setSignature(wrap(signature))
                    .setEncoding(encoding)
                    .build()
            return ReallyMeJose
                .execute(JoseOperationRequest.newBuilder().setExternalSignatureComplete(complete).build()) { response ->
                    if (response.responseCase !=
                        JoseOperationResponse.ResponseCase.EXTERNAL_SIGNATURE_COMPLETE
                    ) {
                        malformed()
                    }
                    val selected = response.externalSignatureComplete
                    requireClean(selected)
                    when (selected.outcomeCase) {
                        JoseJwsSignResponse.OutcomeCase.RESULT -> compact(selected.result)
                        JoseJwsSignResponse.OutcomeCase.ERROR -> throw sdkError(selected.error)
                        else -> malformed()
                    }
                }
        } finally {
            signature.fill(0)
        }
    } finally {
        message.fill(0)
    }
}

private inline fun <T : Any> providerValue(action: () -> T?): T =
    try {
        action() ?: throw providerFailure()
    } catch (_: Exception) {
        throw providerFailure()
    }

private fun externalAlgorithm(value: ReallyMeJoseSignatureAlgorithm): JoseExternalJwsAlgorithm =
    when (value) {
        ReallyMeJoseSignatureAlgorithm.ED_DSA -> JoseExternalJwsAlgorithm.JOSE_EXTERNAL_JWS_ALGORITHM_EDDSA
        ReallyMeJoseSignatureAlgorithm.ES256 -> JoseExternalJwsAlgorithm.JOSE_EXTERNAL_JWS_ALGORITHM_ES256
        ReallyMeJoseSignatureAlgorithm.ES256K -> JoseExternalJwsAlgorithm.JOSE_EXTERNAL_JWS_ALGORITHM_ES256K
        else -> throw providerFailure()
    }
