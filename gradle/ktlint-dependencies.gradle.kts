// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

configurations.matching { it.name == "ktlint" || it.name == "ktlintRuleset" }.configureEach {
    // Keep the isolated lint tool on a patched OpenTelemetry release.
    resolutionStrategy.force(
        "io.opentelemetry:opentelemetry-api:1.69.1",
        "io.opentelemetry:opentelemetry-context:1.69.1",
    )
    resolutionStrategy.dependencySubstitution {
        // The Kotlin analysis API requests the archived LZ4 artifact.
        substitute(module("org.lz4:lz4-java"))
            .using(module("at.yawk.lz4:lz4-java:1.16.0"))
            .because("Use the maintained LZ4 implementation in the isolated ktlint tool")
    }
}
