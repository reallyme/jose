// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.jose

import me.really.crypto.ReallyMeJwk
import me.really.crypto.ReallyMeJwkAlgorithm
import me.really.crypto.ReallyMeRustNativeProvider
import me.really.crypto.ReallyMeSignatureAlgorithm
import me.really.crypto.ReallyMeSlhDsa
import me.really.jose.v1.JoseSignatureEncoding
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class SignatureProviderTest {
    @Test
    fun cryptoProvidersPreserveExactJwsAndMatchRawJwtForEveryAlgorithm() {
        val algorithms =
            listOf(
                Triple(ReallyMeJoseSignatureAlgorithm.ED_DSA, ReallyMeJwkAlgorithm.ED25519, "EdDSA"),
                Triple(ReallyMeJoseSignatureAlgorithm.ES256, ReallyMeJwkAlgorithm.P256, "ES256"),
                Triple(ReallyMeJoseSignatureAlgorithm.ES256K, ReallyMeJwkAlgorithm.SECP256K1, "ES256K"),
            )
        val secret = ByteArray(32) { 23 }
        val claims = """{ "sub":"synthetic", "aud":"test" }""".toByteArray()
        try {
            for ((algorithm, curve, label) in algorithms) {
                ReallyMeJoseCryptoSignatureProvider.software(algorithm, secret).use { provider ->
                    val jwk = ReallyMeJwk.toJcs(ReallyMeJwk.toJwk(curve, provider.publicKey)).toByteArray()
                    val compact = ReallyMeJose.signJwt(claims, jwk, provider)
                    assertEquals(ReallyMeJose.signJwt(claims, jwk, secret), compact)
                    assertContentEquals(
                        claims,
                        ReallyMeJose.verifyJwt(
                            compact,
                            jwk,
                            provider.publicKey,
                            verification = ReallyMeJoseJwtVerification.SignatureOnly,
                        ),
                    )
                    val header = """{ "typ":"JWT", "alg":"$label" }""".toByteArray()
                    val jws = ReallyMeJose.signJws(header, claims, provider)
                    val members = jws.split('.')
                    assertEquals(3, members.size)
                    assertContentEquals(header, Base64.getUrlDecoder().decode(members[0]))
                    assertContentEquals(claims, Base64.getUrlDecoder().decode(members[1]))
                    assertContentEquals(
                        claims,
                        ReallyMeJose.verifyJwt(
                            jws,
                            jwk,
                            provider.publicKey,
                            verification = ReallyMeJoseJwtVerification.SignatureOnly,
                        ),
                    )
                }
            }
            assertTrue(secret.all { it == 23.toByte() })
        } finally {
            secret.fill(0)
            claims.fill(0)
        }
    }

    @Test
    fun mlDsaCryptoProvidersSignAkpJwts() {
        ReallyMeRustNativeProvider.loadBundledLibrary()
        val suites =
            listOf(
                Triple(ReallyMeJoseSignatureAlgorithm.ML_DSA_44, ReallyMeJwkAlgorithm.ML_DSA_44, 2_420),
                Triple(ReallyMeJoseSignatureAlgorithm.ML_DSA_65, ReallyMeJwkAlgorithm.ML_DSA_65, 3_309),
                Triple(ReallyMeJoseSignatureAlgorithm.ML_DSA_87, ReallyMeJwkAlgorithm.ML_DSA_87, 4_627),
            )
        val secret = ByteArray(32)
        val claims = """{"sub":"synthetic"}""".toByteArray()
        try {
            for ((algorithm, jwkAlgorithm, signatureBytes) in suites) {
                ReallyMeJoseCryptoSignatureProvider.software(algorithm, secret).use { provider ->
                    val path = "/rfc9964-${jwkAlgorithm.algorithmName.takeLast(2)}.jws"
                    val stream = requireNotNull(javaClass.getResourceAsStream(path))
                    val published = stream.bufferedReader(Charsets.US_ASCII).use { it.readText().trimEnd() }
                    ReallyMeJose.verifyJws(algorithm, published, provider.publicKey)
                    val jwk = ReallyMeJwk.toJcs(ReallyMeJwk.toJwk(jwkAlgorithm, provider.publicKey)).toByteArray()
                    val compact = ReallyMeJose.signJwt(claims, jwk, provider)
                    assertEquals(ReallyMeJose.signJwt(claims, jwk, secret), compact)
                    assertEquals(signatureBytes, Base64.getUrlDecoder().decode(compact.substringAfterLast('.')).size)
                    assertContentEquals(
                        claims,
                        ReallyMeJose.verifyJwt(
                            compact,
                            jwk,
                            provider.publicKey,
                            verification = ReallyMeJoseJwtVerification.SignatureOnly,
                        ),
                    )
                    val rawJws = ReallyMeJose.signJws(algorithm, secret, claims)
                    val header = Base64.getUrlDecoder().decode(rawJws.substringBefore('.'))
                    val jws = ReallyMeJose.signJws(header, claims, provider)
                    ReallyMeJose.verifyJws(algorithm, jws, provider.publicKey)
                    assertEquals(rawJws, jws)
                }
            }
        } finally {
            secret.fill(0)
        }
    }

    @Test
    fun slhDsaCryptoProvidersSignWithAnExpandedFipsKey() {
        ReallyMeRustNativeProvider.loadBundledLibrary()
        val claims = """{"sub":"synthetic"}""".toByteArray()
        val suites =
            listOf(
                Triple(
                    ReallyMeJoseSignatureAlgorithm.SLH_DSA_SHA2_128F,
                    ReallyMeSignatureAlgorithm.SLH_DSA_SHA2_128F,
                    16,
                ),
                Triple(
                    ReallyMeJoseSignatureAlgorithm.SLH_DSA_SHAKE_256F,
                    ReallyMeSignatureAlgorithm.SLH_DSA_SHAKE_256F,
                    32,
                ),
            )
        for ((algorithm, cryptoAlgorithm, seedBytes) in suites) {
            val skSeed = ByteArray(seedBytes) { 23 }
            val skPrf = ByteArray(seedBytes) { 24 }
            val pkSeed = ByteArray(seedBytes) { 25 }
            val (publicKey, secretKey) =
                try {
                    ReallyMeSlhDsa.deriveKeyPair(cryptoAlgorithm, skSeed, skPrf, pkSeed)
                } finally {
                    skSeed.fill(0)
                    skPrf.fill(0)
                    pkSeed.fill(0)
                }
            try {
                val pub = Base64.getUrlEncoder().withoutPadding().encodeToString(publicKey)
                val jwk = """{"kty":"AKP","alg":"${cryptoAlgorithm.algorithmName}","pub":"$pub"}""".toByteArray()
                ReallyMeJoseCryptoSignatureProvider.software(algorithm, secretKey).use { provider ->
                    val compact = ReallyMeJose.signJwt(claims, jwk, provider)
                    assertEquals(ReallyMeJose.signJwt(claims, jwk, secretKey), compact)
                    assertContentEquals(
                        claims,
                        ReallyMeJose.verifyJwt(
                            compact,
                            jwk,
                            publicKey,
                            verification = ReallyMeJoseJwtVerification.SignatureOnly,
                        ),
                    )
                }
            } finally {
                secretKey.fill(0)
            }
        }
    }

    @Test
    fun invalidAdmissionAndJwkBindingFailBeforeSigning() {
        ReallyMeJoseCryptoSignatureProvider
            .software(
                ReallyMeJoseSignatureAlgorithm.ES256,
                ByteArray(32) {
                    23
                },
            ).use { software ->
                val provider = RecordingProvider(software)
                val error =
                    assertFailsWith<ReallyMeJoseException.JoseFailure> {
                        ReallyMeJose.signJws("""{"alg":"none"}""".toByteArray(), byteArrayOf(1), provider)
                    }
                assertEquals(ReallyMeJoseErrorReason.JWS_HEADER_MISMATCH, error.reason)
                ReallyMeJoseCryptoSignatureProvider
                    .software(ReallyMeJoseSignatureAlgorithm.ES256, ByteArray(32) { 24 })
                    .use { other ->
                        val jwk =
                            ReallyMeJwk
                                .toJcs(ReallyMeJwk.toJwk(ReallyMeJwkAlgorithm.P256, other.publicKey))
                                .toByteArray()
                        val mismatch =
                            assertFailsWith<ReallyMeJoseException.JoseFailure> {
                                ReallyMeJose.signJwt("{}".toByteArray(), jwk, provider)
                            }
                        assertEquals(ReallyMeJoseErrorReason.JWT_SIGNING_KEY_MISMATCH, mismatch.reason)
                    }
                assertEquals(0, provider.calls)
            }
    }

    @Test
    fun successfulAndFailedSigningClearTransferredArrays() {
        ReallyMeJoseCryptoSignatureProvider
            .software(
                ReallyMeJoseSignatureAlgorithm.ES256,
                ByteArray(32) {
                    23
                },
            ).use { software ->
                val provider = RecordingProvider(software)
                val header = """{"alg":"ES256"}""".toByteArray()
                ReallyMeJose.signJws(header, byteArrayOf(1), provider)
                assertTrue(provider.message.all { it == 0.toByte() })
                assertTrue(provider.signature.all { it == 0.toByte() })
                provider.forge = true
                val forged =
                    assertFailsWith<ReallyMeJoseException.JoseFailure> {
                        ReallyMeJose.signJws(header, byteArrayOf(1), provider)
                    }
                assertEquals(ReallyMeJoseErrorReason.JWS_INVALID_SIGNATURE, forged.reason)
                assertTrue(provider.message.all { it == 0.toByte() })
                assertTrue(provider.signature.all { it == 0.toByte() })
                provider.reject = true
                assertFailsWith<ReallyMeJoseException.JoseFailure> {
                    ReallyMeJose.signJws(header, byteArrayOf(1), provider)
                }
                assertTrue(provider.message.all { it == 0.toByte() })
            }
    }

    @Test
    fun closedKeyOwnerRejectsSigningWithoutClearingCallersKey() {
        val secret = ByteArray(32) { 23 }
        val provider = ReallyMeJoseCryptoSignatureProvider.software(ReallyMeJoseSignatureAlgorithm.ED_DSA, secret)
        assertTrue(provider.toString().contains("<redacted>"))
        provider.close()
        provider.close()
        assertFailsWith<ReallyMeJoseException.JoseFailure> { provider.sign(byteArrayOf(1)) }
        assertTrue(secret.all { it == 23.toByte() })
        secret.fill(0)
    }

    @Test
    fun providerMetadataFailuresExposeOnlyTypedRedactedErrors() {
        ReallyMeJoseCryptoSignatureProvider
            .software(
                ReallyMeJoseSignatureAlgorithm.ES256,
                ByteArray(32) {
                    23
                },
            ).use { software ->
                val providers =
                    listOf(
                        object : ReallyMeJoseSignatureProvider by software {
                            override val algorithm: ReallyMeJoseSignatureAlgorithm
                                get() = throw IllegalStateException("synthetic backend detail")
                        },
                        object : ReallyMeJoseSignatureProvider by software {
                            override val publicKey: ByteArray
                                get() = throw IllegalStateException("synthetic backend detail")
                        },
                        object : ReallyMeJoseSignatureProvider by software {
                            override val encoding: JoseSignatureEncoding
                                get() = throw IllegalStateException("synthetic backend detail")
                        },
                    )
                for (provider in providers) {
                    val failure =
                        assertFailsWith<ReallyMeJoseException.JoseFailure> {
                            ReallyMeJose.signJws("""{"alg":"ES256"}""".toByteArray(), byteArrayOf(1), provider)
                        }
                    assertEquals(ReallyMeJoseErrorReason.PROVIDER_UNSUPPORTED, failure.reason)
                    assertEquals(null, failure.cause)
                    assertTrue(!failure.toString().contains("synthetic backend detail"))
                }
                val p256Jwk =
                    ReallyMeJwk
                        .toJcs(ReallyMeJwk.toJwk(ReallyMeJwkAlgorithm.P256, software.publicKey))
                        .toByteArray()
                val emptyTyp =
                    assertFailsWith<ReallyMeJoseException.JoseFailure> {
                        ReallyMeJose.signJwt(
                            """{"sub":"synthetic"}""".toByteArray(),
                            p256Jwk,
                            software,
                            ReallyMeJoseJwtHeaderOptions(type = ""),
                        )
                    }
                assertEquals(ReallyMeJoseErrorReason.JWT_INVALID_HEADER, emptyTyp.reason)

                val joseErrorProvider =
                    object : ReallyMeJoseSignatureProvider by software {
                        override fun sign(message: ByteArray): ByteArray =
                            throw ReallyMeJoseException.JoseFailure(ReallyMeJoseErrorReason.PROVIDER_UNAVAILABLE)
                    }
                val propagated =
                    assertFailsWith<ReallyMeJoseException.JoseFailure> {
                        ReallyMeJose.signJws("""{"alg":"ES256"}""".toByteArray(), byteArrayOf(1), joseErrorProvider)
                    }
                assertEquals(ReallyMeJoseErrorReason.PROVIDER_UNAVAILABLE, propagated.reason)
            }
        val policy = ReallyMeJoseJweHeaderPolicy(expectedAgreementPartyUInfo = byteArrayOf(1, 2, 3))
        policy.close()
        assertFailsWith<ReallyMeJoseException.InvalidInput> {
            policy.agreementPartyUInfoCopy()
        }
        assertFailsWith<ReallyMeJoseException.InvalidInput> {
            policy.agreementPartyVInfoCopy()
        }
    }

    private class RecordingProvider(val software: ReallyMeJoseCryptoSignatureProvider) : ReallyMeJoseSignatureProvider {
        var calls = 0
        var forge = false
        var reject = false
        var message = byteArrayOf()
        var signature = byteArrayOf()
        override val algorithm get() = software.algorithm
        override val publicKey get() = software.publicKey
        override val encoding
            get() = if (forge) JoseSignatureEncoding.JOSE_SIGNATURE_ENCODING_FIXED_WIDTH else software.encoding

        override fun sign(message: ByteArray): ByteArray {
            calls++
            this.message = message
            if (reject) throw IllegalStateException("synthetic private backend detail")
            signature = if (forge) ByteArray(64) { 1 } else software.sign(message)
            return signature
        }
    }
}
