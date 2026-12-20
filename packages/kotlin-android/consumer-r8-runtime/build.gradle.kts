// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

plugins {
    id("com.android.application")
}

android {
    namespace = "me.really.jose.consumer.r8"
    compileSdk = 37

    defaultConfig {
        applicationId = "me.really.jose.consumer.r8"
        minSdk = 26
        targetSdk = 37
        versionCode = 1
        versionName = "0.10.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_21
        targetCompatibility = JavaVersion.VERSION_21
    }

    sourceSets.getByName("main").assets.directories.add(
        file("../../../vectors").path,
    )

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = false
            signingConfig = signingConfigs.getByName("debug")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "consumer-proguard-rules.pro",
            )
        }
    }
}

val useStagedJose = providers.gradleProperty("reallyme.jose.androidConsumerRepository").isPresent

// Both lanes must exercise the same verified transitive versions. Only the
// staged lane resolves JOSE itself as an external module.
dependencyLocking {
    lockAllConfigurations()
    if (!useStagedJose) {
        ignoredDependencies.add("me.really:jose-android")
    }
}

dependencies {
    implementation("me.really:crypto-android") { version { strictly("[0.6.0,0.7.0)") } }
    if (useStagedJose) {
        implementation("me.really:jose-android:${rootProject.version}")
    } else {
        implementation(project(":"))
    }
}
