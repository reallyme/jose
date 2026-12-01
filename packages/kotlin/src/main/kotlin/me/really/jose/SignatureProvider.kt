// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.jose

import me.really.crypto.ReallyMeCrypto
import me.really.crypto.ReallyMeSignatureAlgorithm
import me.really.jose.v1.JoseSignatureEncoding

/** Process-local signer. Sign the full message and transfer signature ownership to JOSE. */
public interface ReallyMeJoseSignatureProvider {
    public val algorithm: ReallyMeJoseSignatureAlgorithm
    public val encoding: JoseSignatureEncoding
    public val publicKey: ByteArray
    public fun sign(message: ByteArray): ByteArray
}

/** Published Crypto SDK adapter. close() clears its owned key and prevents further signing. */
public class ReallyMeJoseCryptoSignatureProvider private constructor(
    override val algorithm: ReallyMeJoseSignatureAlgorithm,
    private val secret: ByteArray,
    private val boundPublicKey: ByteArray,
) : ReallyMeJoseSignatureProvider, AutoCloseable {
    private var closed: Boolean = false
    override val encoding: JoseSignatureEncoding
        get() = if (algorithm == ReallyMeJoseSignatureAlgorithm.ES256) {
            JoseSignatureEncoding.JOSE_SIGNATURE_ENCODING_DER
        } else {
            JoseSignatureEncoding.JOSE_SIGNATURE_ENCODING_FIXED_WIDTH
        }

    override val publicKey: ByteArray
        @Synchronized get() = boundPublicKey.copyOf()

    @Synchronized
    override fun sign(message: ByteArray): ByteArray {
        if (closed) throw providerFailure()
        return try {
            ReallyMeCrypto.sign(cryptoAlgorithm(algorithm), message, secret)
        } catch (_: Exception) {
            throw providerFailure()
        }
    }

    @Synchronized
    override fun close() {
        closed = true
        secret.fill(0)
        boundPublicKey.fill(0)
    }

    override fun toString(): String = "ReallyMeJoseCryptoSignatureProvider(<redacted>)"

    public companion object {
        /** Imports a private key; the caller retains responsibility for its original array. */
        @JvmStatic
        public fun software(
            algorithm: ReallyMeJoseSignatureAlgorithm,
            privateKey: ByteArray,
        ): ReallyMeJoseCryptoSignatureProvider {
            val secretKeyBytes = 32
            if (privateKey.size != secretKeyBytes) throw ReallyMeJoseException.InvalidInput()
            val secret = privateKey.copyOf()
            try {
                val pair = ReallyMeCrypto.deriveKeyPair(cryptoAlgorithm(algorithm), secret)
                val publicKey = try { pair.publicKey.copyOf() } finally {
                    pair.secretKey.fill(0)
                    pair.publicKey.fill(0)
                }
                return ReallyMeJoseCryptoSignatureProvider(algorithm, secret, publicKey)
            } catch (_: Exception) {
                secret.fill(0)
                throw providerFailure()
            }
        }
    }
}

internal fun providerFailure(): ReallyMeJoseException.JoseFailure = ReallyMeJoseException.JoseFailure(
    ReallyMeJoseErrorBranch.PROVIDER, ReallyMeJoseErrorReason.PROVIDER_UNSUPPORTED,
)

private fun cryptoAlgorithm(algorithm: ReallyMeJoseSignatureAlgorithm): ReallyMeSignatureAlgorithm =
    when (algorithm) {
        ReallyMeJoseSignatureAlgorithm.ED_DSA -> ReallyMeSignatureAlgorithm.ED25519
        ReallyMeJoseSignatureAlgorithm.ES256 -> ReallyMeSignatureAlgorithm.ECDSA_P256_SHA256
        ReallyMeJoseSignatureAlgorithm.ES256K -> ReallyMeSignatureAlgorithm.ECDSA_SECP256K1_SHA256
    }
