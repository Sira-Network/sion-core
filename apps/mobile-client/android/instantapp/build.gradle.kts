plugins {
    id("com.android.dynamic-feature")
}

android {
    namespace = "org.nostrcivic.instant"
    compileSdk = 37

    defaultConfig {
        minSdk = 26
    }

    flavorDimensions += "distribution"
    productFlavors {
        create("civicPlay") { dimension = "distribution" }
        create("civicFloss") { dimension = "distribution" }
        create("civicFullOpen") { dimension = "distribution" }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(project(":app"))
}
