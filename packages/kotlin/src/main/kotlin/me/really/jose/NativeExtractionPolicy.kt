// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.jose

import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.AclEntry
import java.nio.file.attribute.AclEntryFlag
import java.nio.file.attribute.AclEntryPermission
import java.nio.file.attribute.AclEntryType
import java.nio.file.attribute.AclFileAttributeView
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermissions
import java.nio.file.attribute.UserPrincipal
import java.util.EnumSet
import java.util.Locale

internal object NativeExtractionPolicy {
    private const val POSIX_GROUP_WRITE: Int = 0x10
    private const val POSIX_OTHER_WRITE: Int = 0x02
    private const val POSIX_STICKY: Int = 0x200
    private val aclRootMutationPermissions: Set<AclEntryPermission> =
        EnumSet.of(
            AclEntryPermission.ADD_FILE,
            AclEntryPermission.ADD_SUBDIRECTORY,
            AclEntryPermission.APPEND_DATA,
            AclEntryPermission.DELETE,
            AclEntryPermission.DELETE_CHILD,
            AclEntryPermission.WRITE_ACL,
            AclEntryPermission.WRITE_ATTRIBUTES,
            AclEntryPermission.WRITE_DATA,
            AclEntryPermission.WRITE_NAMED_ATTRS,
            AclEntryPermission.WRITE_OWNER,
        )
    private val aclAncestorReplacementPermissions: Set<AclEntryPermission> =
        EnumSet.of(
            AclEntryPermission.ADD_FILE,
            AclEntryPermission.DELETE,
            AclEntryPermission.DELETE_CHILD,
            AclEntryPermission.WRITE_ACL,
            AclEntryPermission.WRITE_ATTRIBUTES,
            AclEntryPermission.WRITE_DATA,
            AclEntryPermission.WRITE_NAMED_ATTRS,
            AclEntryPermission.WRITE_OWNER,
        )

    internal fun createPrivateExtractionDirectory(
        configuredRoot: String? = System.getProperty("java.io.tmpdir"),
    ): Path? {
        return try {
            val rootValue = configuredRoot ?: return null
            // Resolve every ancestor before checking permissions. NOFOLLOW_LINKS
            // only checks the final component and leaves a writable ancestor
            // available for replacement before the native library is loaded.
            val root = Path.of(rootValue).toRealPath()
            if (!Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) {
                return null
            }
            val posixView =
                Files.getFileAttributeView(
                    root,
                    PosixFileAttributeView::class.java,
                    LinkOption.NOFOLLOW_LINKS,
                )
            if (posixView != null) {
                val currentUser = System.getProperty("user.name") ?: return null
                if (!hasSecurePosixAncestors(root, currentUser)) {
                    return null
                }
                Files.createTempDirectory(
                    root,
                    "reallyme-jose-native-",
                    PosixFilePermissions.asFileAttribute(
                        PosixFilePermissions.fromString("rwx------"),
                    ),
                )
            } else {
                val account = System.getProperty("user.name")?.takeIf { it.isNotBlank() } ?: return null
                val currentUser = root.fileSystem.userPrincipalLookupService.lookupPrincipalByName(account)
                if (!hasSecureAclAncestors(root, currentUser)) {
                    return null
                }
                val directory = Files.createTempDirectory(root, "reallyme-jose-native-")
                if (!restrictAclToOwner(directory, writable = true)) {
                    deleteExtractionFiles(directory.resolve("unused"), directory)
                    return null
                }
                directory
            }
        } catch (_: IOException) {
            null
        } catch (_: UnsupportedOperationException) {
            null
        } catch (_: SecurityException) {
            null
        }
    }

    internal fun isSecurePosixTempMode(mode: Int): Boolean {
        val writableByAnotherPrincipal =
            mode and (POSIX_GROUP_WRITE or POSIX_OTHER_WRITE) != 0
        return !writableByAnotherPrincipal || mode and POSIX_STICKY != 0
    }

    internal fun isTrustedPosixTempOwner(owner: String, currentUser: String): Boolean =
        owner == currentUser || owner == "root" || owner == "0"

    private fun hasSecurePosixAncestors(root: Path, currentUser: String): Boolean {
        var ancestor: Path? = root
        while (ancestor != null) {
            val view =
                Files.getFileAttributeView(
                    ancestor,
                    PosixFileAttributeView::class.java,
                    LinkOption.NOFOLLOW_LINKS,
                ) ?: return false
            val mode =
                Files.getAttribute(
                    ancestor,
                    "unix:mode",
                    LinkOption.NOFOLLOW_LINKS,
                ) as? Int ?: return false
            if (!Files.isDirectory(ancestor, LinkOption.NOFOLLOW_LINKS) ||
                !isSecurePosixTempMode(mode) ||
                !isTrustedPosixTempOwner(view.readAttributes().owner().name, currentUser)
            ) {
                return false
            }
            ancestor = ancestor.parent
        }
        return true
    }

    private fun hasSecureAclAncestors(root: Path, currentUser: UserPrincipal): Boolean {
        val trustedPrincipals = resolveTrustedWindowsPrincipals(root)
        var ancestor: Path? = root
        var isExtractionRoot = true
        while (ancestor != null) {
            val view =
                Files.getFileAttributeView(
                    ancestor,
                    AclFileAttributeView::class.java,
                    LinkOption.NOFOLLOW_LINKS,
                ) ?: return false
            if (!Files.isDirectory(ancestor, LinkOption.NOFOLLOW_LINKS) ||
                !isSecureAclDirectory(view, currentUser, isExtractionRoot, trustedPrincipals)
            ) {
                return false
            }
            isExtractionRoot = false
            ancestor = ancestor.parent
        }
        return true
    }

    private fun resolveTrustedWindowsPrincipals(root: Path): Set<UserPrincipal> {
        val lookup = root.fileSystem.userPrincipalLookupService
        val wellKnownSids =
            listOf(
                "S-1-5-32-544",
                "S-1-5-18",
                "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
            )
        val resolved = LinkedHashSet<UserPrincipal>(wellKnownSids.size)
        for (sid in wellKnownSids) {
            try {
                resolved.add(lookup.lookupPrincipalByName(sid))
            } catch (_: IOException) {
                // Skip unavailable SIDs; name/SID fallback remains active below.
            } catch (_: UnsupportedOperationException) {
                break
            }
        }
        return resolved
    }

    private fun isSecureAclDirectory(
        view: AclFileAttributeView,
        currentUser: UserPrincipal,
        isExtractionRoot: Boolean,
        trustedPrincipals: Set<UserPrincipal>,
    ): Boolean {
        val owner = view.owner
        if (!isTrustedAclPrincipal(owner, currentUser, trustedPrincipals)) {
            return false
        }
        // Windows commonly permits users to create siblings under a profile
        // ancestor. That cannot replace an existing protected path component.
        // The extraction root itself must forbid all untrusted creation because
        // its new child briefly inherits that root's ACL before restriction.
        return view.acl.none { entry ->
            isUntrustedAclMutation(entry, currentUser, isExtractionRoot, trustedPrincipals)
        }
    }

    internal fun isUntrustedAclMutation(
        entry: AclEntry,
        currentUser: UserPrincipal,
        isExtractionRoot: Boolean,
        trustedPrincipals: Set<UserPrincipal> = emptySet(),
    ): Boolean {
        if (entry.type() != AclEntryType.ALLOW) {
            return false
        }
        val flags = entry.flags()
        if (AclEntryFlag.INHERIT_ONLY in flags) {
            // An INHERIT_ONLY ACE on an ancestor does not grant permissions on
            // the ancestor itself. On the extraction root, however, an inheritable
            // ACE propagates onto our newly created child directory before we
            // restrict its ACL.
            val propagatesToChild =
                AclEntryFlag.DIRECTORY_INHERIT in flags || AclEntryFlag.FILE_INHERIT in flags
            if (!isExtractionRoot || !propagatesToChild) {
                return false
            }
        }
        if (isTrustedAclPrincipal(entry.principal(), currentUser, trustedPrincipals)) {
            return false
        }
        val mutatingPermissions =
            if (isExtractionRoot) {
                aclRootMutationPermissions
            } else {
                aclAncestorReplacementPermissions
            }
        return entry.permissions().any { it in mutatingPermissions }
    }

    // A short account name can occur in several domains. Compare filesystem
    // principals directly and never infer trust from a display description.
    internal fun isTrustedAclPrincipal(
        principal: UserPrincipal,
        currentUser: UserPrincipal,
        trustedPrincipals: Set<UserPrincipal> = emptySet(),
    ): Boolean {
        if (principal == currentUser || principal in trustedPrincipals) return true
        return when (principal.name.lowercase(Locale.ROOT)) {
            "builtin\\administrators", "s-1-5-32-544",
            "nt authority\\system", "s-1-5-18",
            "nt service\\trustedinstaller",
            "s-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
            -> true
            else -> false
        }
    }

    internal fun restrictAclToOwner(path: Path, writable: Boolean): Boolean {
        return try {
            val view =
                Files.getFileAttributeView(
                    path,
                    AclFileAttributeView::class.java,
                    LinkOption.NOFOLLOW_LINKS,
                ) ?: return false
            val permissions =
                if (writable) {
                    EnumSet.allOf(AclEntryPermission::class.java)
                } else {
                    EnumSet.of(
                        AclEntryPermission.EXECUTE,
                        AclEntryPermission.READ_ACL,
                        AclEntryPermission.READ_ATTRIBUTES,
                        AclEntryPermission.READ_DATA,
                        AclEntryPermission.READ_NAMED_ATTRS,
                        AclEntryPermission.SYNCHRONIZE,
                    )
                }
            val ownerEntry =
                AclEntry
                    .newBuilder()
                    .setType(AclEntryType.ALLOW)
                    .setPrincipal(view.owner)
                    .setPermissions(permissions)
                    .build()
            view.acl = listOf(ownerEntry)
            true
        } catch (_: IOException) {
            false
        } catch (_: SecurityException) {
            false
        }
    }

    internal fun deleteExtractionFiles(target: Path, directory: Path) {
        try {
            Files.deleteIfExists(target)
        } catch (_: IOException) {
            // Cleanup is best effort; a failed extraction is never loaded.
        } catch (_: SecurityException) {
            // Cleanup is best effort; a failed extraction is never loaded.
        }
        try {
            Files.deleteIfExists(directory)
        } catch (_: IOException) {
            // Cleanup is best effort; a failed extraction is never loaded.
        } catch (_: SecurityException) {
            // Cleanup is best effort; a failed extraction is never loaded.
        }
    }
}
