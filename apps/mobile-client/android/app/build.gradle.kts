plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

val envKeystorePath: String? = System.getenv("SION_ANDROID_KEYSTORE_PATH")
val envKeystorePassword: String? = System.getenv("SION_ANDROID_KEYSTORE_PASSWORD")
val envKeyAlias: String? = System.getenv("SION_ANDROID_KEY_ALIAS")
val envKeyPassword: String? = System.getenv("SION_ANDROID_KEY_PASSWORD")
val hasReleaseSigning = !envKeystorePath.isNullOrBlank() &&
    !envKeystorePassword.isNullOrBlank() &&
    !envKeyAlias.isNullOrBlank() &&
    !envKeyPassword.isNullOrBlank()
val allowUnsignedFdroid: Boolean =
    (project.findProperty("sionAllowUnsignedFdroid") as String?)?.equals("true", ignoreCase = true) == true

android {
    namespace = "org.nostrcivic.mobile"
    compileSdk = 37

    buildFeatures {
        compose = true
        buildConfig = true
        resValues = true
    }

    defaultConfig {
        applicationId = "org.sira.sion"
        // API 26 supports Android Go (1-2 GB RAM) through modern flagships
        minSdk = 26
        targetSdk = 37
        versionCode = 222
        versionName = "2.2.2"

        ndk {
            abiFilters += listOf("arm64-v8a")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    flavorDimensions += "distribution"
    productFlavors {
        create("civicPlay") {
            dimension = "distribution"
            applicationIdSuffix = ".horizon"
            resValue("string", "app_name", "SiON Horizon")
            buildConfigField("String", "SION_FLAVOUR", "\"civicPlay\"")
            buildConfigField("boolean", "ENABLE_MICRO_RELAY", "false")
            buildConfigField("boolean", "ENABLE_PROPRIETARY_SDKS", "false")
        }
        create("civicFloss") {
            dimension = "distribution"
            applicationIdSuffix = ".floss"
            resValue("string", "app_name", "SiON Node (FLOSS)")
            buildConfigField("String", "SION_FLAVOUR", "\"civicFloss\"")
            buildConfigField("boolean", "ENABLE_MICRO_RELAY", "true")
            buildConfigField("boolean", "ENABLE_PROPRIETARY_SDKS", "false")
        }
        create("civicFullOpen") {
            dimension = "distribution"
            applicationIdSuffix = ".node"
            resValue("string", "app_name", "SiON Node")
            buildConfigField("String", "SION_FLAVOUR", "\"civicFullOpen\"")
            buildConfigField("boolean", "ENABLE_MICRO_RELAY", "true")
            buildConfigField("boolean", "ENABLE_PROPRIETARY_SDKS", "false")
        }
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(envKeystorePath!!)
                storePassword = envKeystorePassword
                keyAlias = envKeyAlias
                keyPassword = envKeyPassword
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }
}

// Fail closed: never silently emit an unsigned release APK or AAB without explicit keystore env vars.
// Exception: F-Droid's buildserver compiles an unsigned civicFloss APK (signed later by F-Droid's key)
// when explicitly opted in via -PsionAllowUnsignedFdroid=true (strictly restricted to assembleCivicFlossRelease).
tasks.matching {
    (it.name.startsWith("assemble") || it.name.startsWith("bundle")) && it.name.endsWith("Release")
}.configureEach {
    doFirst {
        val isFdroidUnsigned = allowUnsignedFdroid && name == "assembleCivicFlossRelease"
        if (!hasReleaseSigning && !isFdroidUnsigned) {
            throw GradleException(
                "Missing Android release signing env vars (SION_ANDROID_KEYSTORE_PATH, " +
                    "SION_ANDROID_KEYSTORE_PASSWORD, SION_ANDROID_KEY_ALIAS, SION_ANDROID_KEY_PASSWORD)"
            )
        }
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2025.05.00"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.9.0")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.credentials:credentials:1.5.0")
    implementation("androidx.profileinstaller:profileinstaller:1.4.1")
    implementation("com.google.zxing:core:3.5.3")
    implementation("androidx.camera:camera-core:1.4.1")
    implementation("androidx.camera:camera-camera2:1.4.1")
    implementation("androidx.camera:camera-lifecycle:1.4.1")
    implementation("androidx.camera:camera-view:1.4.1")
    implementation("net.java.dev.jna:jna:5.15.0@aar")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
