// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.jose

import com.google.protobuf.ByteString
import com.google.protobuf.UnsafeByteOperations
import me.really.jose.v1.JoseJwePlaintextResult
import me.really.jose.v1.JoseSdkErrorCode
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.attribute.AclEntry
import java.nio.file.attribute.AclEntryFlag
import java.nio.file.attribute.AclEntryPermission
import java.nio.file.attribute.AclEntryType
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermissions
import java.nio.file.attribute.UserPrincipal
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class NativeProviderSecurityTest {
    @Test
    fun protobufResponseBytesAliasTheWipedJniBufferUntilExtraction() {
        val message =
            JoseJwePlaintextResult
                .newBuilder()
                .setPlaintext(ByteString.copyFrom(ByteArray(16_384) { 0x5a }))
                .build()
        val encoded = message.toByteArray()
        val input = UnsafeByteOperations.unsafeWrap(encoded).newCodedInput()
        input.enableAliasing(true)
        val parsed = JoseJwePlaintextResult.parseFrom(input)
        val extracted = parsed.plaintext.toByteArray()
        encoded.fill(0)
        assertEquals(0, parsed.plaintext.byteAt(0).toInt())
        assertEquals(0x5a, extracted[0].toInt())
        extracted.fill(0)
    }

    @Test
    fun explicitLoadingCannotClaimToReplaceAnActiveProvider() {
        ReallyMeJoseRustNativeProvider.requireLoaded()
        val originalLimit = ReallyMeJoseRustNativeProvider.binaryRequestLimit()
        val other = Files.createTempFile("jose-provider", ".bin")
        try {
            val failure =
                assertFailsWith<ReallyMeJoseException.NativeProviderFailure> {
                    ReallyMeJoseRustNativeProvider.loadLibrary(other.toString())
                }
            assertEquals(JoseSdkErrorCode.JOSE_SDK_ERROR_CODE_PROVIDER_FAILURE, failure.code)
            assertEquals(originalLimit, ReallyMeJoseRustNativeProvider.binaryRequestLimit())
        } finally {
            Files.deleteIfExists(other)
        }
    }

    @Test
    fun providerLoadingAndContractValidationFailClosed() {
        val invalid =
            assertFailsWith<ReallyMeJoseException.InvalidInput> {
                ReallyMeJoseRustNativeProvider.loadLibrary("")
            }
        assertEquals(JoseSdkErrorCode.JOSE_SDK_ERROR_CODE_INVALID_INPUT, invalid.code)
        val unavailable =
            assertFailsWith<ReallyMeJoseException.NativeProviderFailure> {
                ReallyMeJoseRustNativeProvider.loadLibrary("/tmp/reallyme-jose-missing-library.dylib")
            }
        assertEquals(JoseSdkErrorCode.JOSE_SDK_ERROR_CODE_PROVIDER_FAILURE, unavailable.code)
        val malformed =
            assertFailsWith<ReallyMeJoseException.MalformedProviderResponse> {
                sdkError(
                    me.really.jose.v1.JoseError
                        .getDefaultInstance(),
                )
            }
        assertEquals(JoseSdkErrorCode.JOSE_SDK_ERROR_CODE_MALFORMED_PROVIDER_RESPONSE, malformed.code)
        assertTrue(ReallyMeJoseRustNativeProvider.isCompatibleAbiVersion(1))
        assertFalse(ReallyMeJoseRustNativeProvider.isCompatibleAbiVersion(0))
        assertTrue(ReallyMeJoseRustNativeProvider.isValidNativeLimit(1))
        assertFalse(ReallyMeJoseRustNativeProvider.isValidNativeLimit(0))
        assertFalse(ReallyMeJoseRustNativeProvider.isValidNativeLimit(-1))
        assertFalse(
            ReallyMeJoseRustNativeProvider.isValidNativeLimit(Int.MAX_VALUE.toLong() + 1),
        )
    }

    @Test
    fun platformSelectionAndDigestMetadataAreStrict() {
        assertNull(
            ReallyMeJoseRustNativeProvider.platformNativeResource(
                osName = "Linux",
                osArch = "aarch64",
                androidRuntime = true,
            ),
        )
        assertEquals(
            ReallyMeJoseRustNativeProvider.NativeResource(
                fileName = "libreallyme_jose_ffi.so",
                path = "/me/really/jose/native/linux-aarch64/libreallyme_jose_ffi.so",
                digestPath = "/me/really/jose/native/linux-aarch64/libreallyme_jose_ffi.so.sha256",
            ),
            ReallyMeJoseRustNativeProvider.platformNativeResource(
                osName = "Linux",
                osArch = "aarch64",
                androidRuntime = false,
            ),
        )

        val digestHex = "ab".repeat(32)
        val expected =
            ReallyMeJoseRustNativeProvider.parseDigestMetadata(
                "$digestHex 4096\n".toByteArray(Charsets.US_ASCII),
            )
        assertEquals(4096L, expected?.size)
        assertContentEquals(ByteArray(32) { 0xab.toByte() }, expected?.sha256)
        assertNull(
            ReallyMeJoseRustNativeProvider.parseDigestMetadata(
                "${digestHex.uppercase()} 4096\n".toByteArray(Charsets.US_ASCII),
            ),
        )
        assertNull(
            ReallyMeJoseRustNativeProvider.parseDigestMetadata(
                "$digestHex 134217729\n".toByteArray(Charsets.US_ASCII),
            ),
        )
    }

    @Test
    fun extractionRejectsUnsafePosixRootAndCreatesPrivateDirectory() {
        val root = Files.createTempDirectory("reallyme-jose-loader-test-")
        val posix =
            Files.getFileAttributeView(
                root,
                PosixFileAttributeView::class.java,
                LinkOption.NOFOLLOW_LINKS,
            )
        if (posix == null) {
            Files.deleteIfExists(root)
            return
        }

        var extracted: java.nio.file.Path? = null
        try {
            Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("rwxrwxrwx"))
            assertNull(ReallyMeJoseRustNativeProvider.createPrivateExtractionDirectory(root.toString()))

            Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("rwx------"))
            extracted = ReallyMeJoseRustNativeProvider.createPrivateExtractionDirectory(root.toString())
            assertEquals(
                PosixFilePermissions.fromString("rwx------"),
                extracted?.let { Files.getPosixFilePermissions(it, LinkOption.NOFOLLOW_LINKS) },
            )
        } finally {
            extracted?.let { Files.deleteIfExists(it) }
            Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("rwx------"))
            Files.deleteIfExists(root)
        }
    }

    @Test
    fun extractionRejectsWritableAncestorEvenWhenRootIsPrivate() {
        val parent = Files.createTempDirectory("reallyme-jose-loader-parent-")
        val posix =
            Files.getFileAttributeView(
                parent,
                PosixFileAttributeView::class.java,
                LinkOption.NOFOLLOW_LINKS,
            )
        if (posix == null) {
            Files.deleteIfExists(parent)
            return
        }
        val child = Files.createDirectory(parent.resolve("private"))
        try {
            Files.setPosixFilePermissions(child, PosixFilePermissions.fromString("rwx------"))
            Files.setPosixFilePermissions(parent, PosixFilePermissions.fromString("rwxrwxrwx"))
            assertNull(
                ReallyMeJoseRustNativeProvider.createPrivateExtractionDirectory(child.toString()),
            )
        } finally {
            Files.setPosixFilePermissions(parent, PosixFilePermissions.fromString("rwx------"))
            Files.deleteIfExists(child)
            Files.deleteIfExists(parent)
        }
    }

    @Test
    fun defaultTemporaryDirectorySupportsPrivateNativeExtraction() {
        val extracted =
            assertNotNull(
                ReallyMeJoseRustNativeProvider.createPrivateExtractionDirectory(),
            )
        try {
            assertTrue(Files.isDirectory(extracted, LinkOption.NOFOLLOW_LINKS))
        } finally {
            Files.deleteIfExists(extracted)
        }
    }

    @Test
    fun windowsAncestorAclAllowsSiblingCreationButForbidsReplacement() {
        val currentUser = UserPrincipal { "CurrentUser" }
        val untrusted = UserPrincipal { "OtherUser" }

        fun entry(permission: AclEntryPermission): AclEntry =
            AclEntry
                .newBuilder()
                .setType(AclEntryType.ALLOW)
                .setPrincipal(untrusted)
                .setPermissions(permission)
                .build()

        val addSibling = entry(AclEntryPermission.ADD_SUBDIRECTORY)
        assertFalse(NativeExtractionPolicy.isUntrustedAclMutation(addSibling, currentUser, false))
        assertTrue(NativeExtractionPolicy.isUntrustedAclMutation(addSibling, currentUser, true))
        for (permission in listOf(
            AclEntryPermission.ADD_FILE,
            AclEntryPermission.DELETE,
            AclEntryPermission.DELETE_CHILD,
            AclEntryPermission.WRITE_ACL,
            AclEntryPermission.WRITE_ATTRIBUTES,
            AclEntryPermission.WRITE_DATA,
            AclEntryPermission.WRITE_OWNER,
        )) {
            assertTrue(NativeExtractionPolicy.isUntrustedAclMutation(entry(permission), currentUser, false))
        }
        val inheritedOnly =
            AclEntry
                .newBuilder()
                .setType(AclEntryType.ALLOW)
                .setPrincipal(untrusted)
                .setPermissions(AclEntryPermission.DELETE_CHILD)
                .setFlags(AclEntryFlag.INHERIT_ONLY)
                .build()
        assertFalse(NativeExtractionPolicy.isUntrustedAclMutation(inheritedOnly, currentUser, false))
        assertFalse(NativeExtractionPolicy.isUntrustedAclMutation(inheritedOnly, currentUser, true))

        val inheritableOnRoot =
            AclEntry
                .newBuilder()
                .setType(AclEntryType.ALLOW)
                .setPrincipal(untrusted)
                .setPermissions(AclEntryPermission.WRITE_DATA)
                .setFlags(AclEntryFlag.INHERIT_ONLY, AclEntryFlag.DIRECTORY_INHERIT)
                .build()
        assertFalse(NativeExtractionPolicy.isUntrustedAclMutation(inheritableOnRoot, currentUser, false))
        assertTrue(NativeExtractionPolicy.isUntrustedAclMutation(inheritableOnRoot, currentUser, true))

        val fileInheritableOnRoot =
            AclEntry
                .newBuilder()
                .setType(AclEntryType.ALLOW)
                .setPrincipal(untrusted)
                .setPermissions(AclEntryPermission.WRITE_DATA)
                .setFlags(AclEntryFlag.INHERIT_ONLY, AclEntryFlag.FILE_INHERIT)
                .build()
        assertTrue(NativeExtractionPolicy.isUntrustedAclMutation(fileInheritableOnRoot, currentUser, true))
    }

    @Test
    fun windowsAclTrustRequiresTheResolvedIdentityOrAnExactSystemPrincipal() {
        val currentUser = UserPrincipal { "DOMAIN\\CurrentUser" }
        assertTrue(NativeExtractionPolicy.isTrustedAclPrincipal(currentUser, currentUser))
        val trusted =
            listOf(
                "NT SERVICE\\TrustedInstaller",
                "NT AUTHORITY\\SYSTEM",
                "BUILTIN\\Administrators",
                "S-1-5-18",
                "S-1-5-32-544",
            )
        for (accountName in trusted) {
            assertTrue(NativeExtractionPolicy.isTrustedAclPrincipal(UserPrincipal { accountName }, currentUser))
        }
        val untrusted =
            listOf(
                "OtherUser\\TrustedInstaller",
                "OTHER\\CurrentUser",
                "CurrentUser",
                "S-1-5-18-1",
                "other S-1-5-18",
            )
        for (accountName in untrusted) {
            val other =
                object : UserPrincipal {
                    override fun getName(): String = accountName

                    override fun toString(): String = "S-1-5-18"
                }
            assertFalse(NativeExtractionPolicy.isTrustedAclPrincipal(other, currentUser))
        }
        val localizedAdmins = UserPrincipal { "VORDEFINIERT\\Administratoren" }
        assertFalse(NativeExtractionPolicy.isTrustedAclPrincipal(localizedAdmins, currentUser))
        assertTrue(
            NativeExtractionPolicy.isTrustedAclPrincipal(
                localizedAdmins,
                currentUser,
                setOf(localizedAdmins),
            ),
        )
    }
}
