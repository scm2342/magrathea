plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

// The Go core (mobile/): Nix gives the path of the .aar.
val coreAar = providers.gradleProperty("magrathea.aar").get()
// VERSION of the repository; the version code is major * 1000000 + minor * 1000 + patch.
val appVersion = providers.gradleProperty("magrathea.version").getOrElse("0.10.0")
val appVersionCode = appVersion.substringBefore("-").split(".").map { it.toInt() }
    .let { (major, minor, patch) -> major * 1_000_000 + minor * 1_000 + patch }

android {
    namespace = "io.github.scm2342.magrathea"
    compileSdk = 37
    buildToolsVersion = "37.0.0"
    defaultConfig {
        applicationId = "io.github.scm2342.magrathea" // question 129
        minSdk = 33 // question 125: Android 13
        targetSdk = 37
        versionCode = appVersionCode
        versionName = appVersion
    }
    buildFeatures {
        compose = true
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(files(coreAar))
    // Compose 1.12 (BOM 2026.09.00): Compose 1.13 needs the platform 37.1, androidenv of nixpkgs 26.05 has 37.0.
    implementation(platform("androidx.compose:compose-bom:2026.09.00"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.core:core-ktx:1.19.1")
    // The QR code of the join text: CameraX and ZXing core (Apache 2.0; no Play services, F-Droid).
    implementation("androidx.camera:camera-camera2:1.7.0")
    implementation("androidx.camera:camera-lifecycle:1.7.0")
    implementation("androidx.camera:camera-view:1.7.0")
    implementation("com.google.zxing:core:3.5.4")
}
