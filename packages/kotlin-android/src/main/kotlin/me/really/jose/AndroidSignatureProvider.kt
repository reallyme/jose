// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.jose

import me.really.crypto.ReallyMeAndroidPlatformKeys
import me.really.jose.v1.JoseSignatureEncoding

/** Uses an existing hardware-resident Android Keystore signing key without exporting it. */
public class ReallyMeJoseAndroidSignatureProvider private constructor(
    private val handle: ByteArray,
    private val boundPublicKey: ByteArray,
) : ReallyMeJoseSignatureProvider,
    AutoCloseable {
    private var closed: Boolean = false
    override val algorithm: ReallyMeJoseSignatureAlgorithm = ReallyMeJoseSignatureAlgorithm.ES256
    override val encoding: JoseSignatureEncoding = JoseSignatureEncoding.JOSE_SIGNATURE_ENCODING_DER
    override val publicKey: ByteArray
        @Synchronized get() = boundPublicKey.copyOf()

    @Synchronized
    override fun sign(message: ByteArray): ByteArray {
        if (closed) throw providerFailure()
        return try {
            ReallyMeAndroidPlatformKeys.sign(message, handle)
        } catch (_: Exception) {
            throw providerFailure()
        }
    }

    /** Clears the local handle; key deletion remains an explicit operation in Crypto. */
    @Synchronized
    override fun close() {
        closed = true
        handle.fill(0)
        boundPublicKey.fill(0)
    }

    override fun toString(): String = "ReallyMeJoseAndroidSignatureProvider(<redacted>)"

    public companion object {
        @JvmStatic
        public fun fromHandle(privateKeyHandle: ByteArray): ReallyMeJoseAndroidSignatureProvider {
            if (privateKeyHandle.size > ReallyMeJoseRustNativeProvider.binaryRequestLimit()) throw resourceLimit()
            val handle = privateKeyHandle.copyOf()
            return try {
                ReallyMeJoseAndroidSignatureProvider(handle, ReallyMeAndroidPlatformKeys.getPublicKey(handle))
            } catch (_: Exception) {
                handle.fill(0)
                throw providerFailure()
            }
        }
    }
}
