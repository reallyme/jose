// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Derived from the protobuf contract. Change the schema and regenerate.

package me.really.jose

import me.really.jose.v1.JoseSignatureEncoding

/** Sign the full message and transfer ownership of the signature to JOSE. */
public interface ReallyMeJoseSignatureProvider {
    public val algorithm: ReallyMeJoseSignatureAlgorithm
    public val encoding: JoseSignatureEncoding
    public val publicKey: ByteArray

    public fun sign(message: ByteArray): ByteArray
}

public class ReallyMeJoseJwtHeaderPolicy(
    public val allowMissingType: Boolean,
    public val allowEmbeddedKeyHeader: Boolean,
    acceptedTypeValues: List<String>,
) {
    public val acceptedTypeValues: List<String> = acceptedTypeValues.toList()
}

public class ReallyMeJoseJwtClaimsPolicy(
    public val requireExpiration: Boolean,
    public val requireNotBefore: Boolean,
    public val requireIssuedAt: Boolean,
    public val clockSkewSeconds: Long,
    public val maximumFutureIssuedAtSkewSeconds: Long,
    public val nowUnix: Long,
    public val expectedAudience: String,
    public val expectedIssuer: String? = null,
    public val expectedSubject: String? = null,
)

public class ReallyMeJoseJweHeaderPolicy(
    public val requireKeyIdentifier: Boolean = false,
    public val expectedKeyIdentifier: String? = null,
    public val expectedType: String? = null,
    public val expectedContentType: String? = null,
    expectedAgreementPartyUInfo: ByteArray? = null,
    expectedAgreementPartyVInfo: ByteArray? = null,
    allowedCompressionAlgorithms: List<ReallyMeJoseJweCompressionAlgorithm> = emptyList(),
) : AutoCloseable {
    private val ownedAgreementPartyUInfo: ByteArray? = expectedAgreementPartyUInfo?.copyOf()
    private val ownedAgreementPartyVInfo: ByteArray? = expectedAgreementPartyVInfo?.copyOf()
    private var closed: Boolean = false
    public val allowedCompressionAlgorithms: List<ReallyMeJoseJweCompressionAlgorithm> =
        allowedCompressionAlgorithms.toList()

    @Synchronized
    internal fun agreementPartyUInfoCopy(): ByteArray? {
        if (closed) throw ReallyMeJoseException.InvalidInput()
        return ownedAgreementPartyUInfo?.copyOf()
    }

    @Synchronized
    internal fun agreementPartyVInfoCopy(): ByteArray? {
        if (closed) throw ReallyMeJoseException.InvalidInput()
        return ownedAgreementPartyVInfo?.copyOf()
    }

    /** Clears the policy's owned party-information copies. */
    @Synchronized
    override fun close() {
        closed = true
        ownedAgreementPartyUInfo?.fill(0)
        ownedAgreementPartyVInfo?.fill(0)
    }
}

public class ReallyMeJoseJwtHeaderOptions(public val type: String? = null) {
    override fun toString(): String = "ReallyMeJoseJwtHeaderOptions{<redacted>}"
}
