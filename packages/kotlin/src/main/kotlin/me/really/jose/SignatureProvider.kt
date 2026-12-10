// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.jose

import me.really.crypto.ReallyMeCrypto
import me.really.crypto.ReallyMeSignatureAlgorithm
import me.really.crypto.ReallyMeSignatureKeyPair
import me.really.crypto.ReallyMeSlhDsa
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
) : ReallyMeJoseSignatureProvider,
    AutoCloseable {
    private var closed: Boolean = false
    override val encoding: JoseSignatureEncoding
        get() =
            if (algorithm == ReallyMeJoseSignatureAlgorithm.ES256) {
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
        /**
         * Imports a private key; the caller retains responsibility for its original array.
         * ML-DSA uses a FIPS 204 seed. SLH-DSA uses the expanded FIPS 205 private key.
         * Both families require the application's Crypto native provider to be loaded first.
         */
        @JvmStatic
        public fun software(
            algorithm: ReallyMeJoseSignatureAlgorithm,
            privateKey: ByteArray,
        ): ReallyMeJoseCryptoSignatureProvider {
            val slhSeedBytes = postQuantumSignature(algorithm)?.slhSeedBytes
            val secretKeyBytes = slhSeedBytes?.let { Math.multiplyExact(it, 4) } ?: 32
            if (privateKey.size != secretKeyBytes) throw ReallyMeJoseException.InvalidInput()
            val secret = privateKey.copyOf()
            try {
                val suite = cryptoAlgorithm(algorithm)
                val pair =
                    if (slhSeedBytes == null) {
                        ReallyMeCrypto.deriveKeyPair(suite, secret)
                    } else {
                        deriveSlhDsaKeyPair(suite, secret, slhSeedBytes)
                    }
                val publicKey =
                    try {
                        pair.publicKey.copyOf()
                    } finally {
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

internal fun providerFailure(): ReallyMeJoseException.JoseFailure =
    ReallyMeJoseException.JoseFailure(
        ReallyMeJoseErrorBranch.PROVIDER,
        ReallyMeJoseErrorReason.PROVIDER_UNSUPPORTED,
    )

private fun cryptoAlgorithm(algorithm: ReallyMeJoseSignatureAlgorithm): ReallyMeSignatureAlgorithm =
    when (algorithm) {
        ReallyMeJoseSignatureAlgorithm.ED_DSA -> ReallyMeSignatureAlgorithm.ED25519
        ReallyMeJoseSignatureAlgorithm.ES256 -> ReallyMeSignatureAlgorithm.ECDSA_P256_SHA256
        ReallyMeJoseSignatureAlgorithm.ES256K -> ReallyMeSignatureAlgorithm.ECDSA_SECP256K1_SHA256
        else -> {
            val name = postQuantumSignature(algorithm)?.name ?: throw providerFailure()
            ReallyMeSignatureAlgorithm.entries.firstOrNull { it.algorithmName == name } ?: throw providerFailure()
        }
    }

private fun deriveSlhDsaKeyPair(
    algorithm: ReallyMeSignatureAlgorithm,
    secretKey: ByteArray,
    seedBytes: Int,
): ReallyMeSignatureKeyPair {
    val publicKeyOffset = Math.multiplyExact(seedBytes, 2)
    val rootOffset = Math.addExact(publicKeyOffset, seedBytes)
    val skSeed = secretKey.copyOfRange(0, seedBytes)
    val skPrf = secretKey.copyOfRange(seedBytes, publicKeyOffset)
    val pkSeed = secretKey.copyOfRange(publicKeyOffset, rootOffset)
    try {
        val (publicKey, expandedKey) = ReallyMeSlhDsa.deriveKeyPair(algorithm, skSeed, skPrf, pkSeed)
        // A copied expanded key may contain a root that does not match the seeds.
        if (!publicKey.indices.all { publicKey[it] == secretKey[Math.addExact(publicKeyOffset, it)] }) {
            expandedKey.fill(0)
            publicKey.fill(0)
            throw ReallyMeJoseException.InvalidInput()
        }
        return ReallyMeSignatureKeyPair(publicKey, expandedKey)
    } finally {
        skSeed.fill(0)
        skPrf.fill(0)
        pkSeed.fill(0)
    }
}
