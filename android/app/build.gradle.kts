import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.gradle.api.artifacts.result.ResolvedComponentResult
import org.gradle.api.artifacts.result.ResolvedDependencyResult

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

// The Go core (mobile/): Nix gives the path of the .aar; without Nix, android/build-core.sh writes libs/.
val coreAar = providers.gradleProperty("magrathea.aar").getOrElse(file("libs/magrathea-core.aar").path)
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
        // The ABIs of the Go core (nix build .#android-aar): no 32-bit x86 (the libraries of CameraX have it).
        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }
    buildFeatures {
        compose = true
    }
    buildTypes {
        release {
            // No R8: gomobile reaches the Java classes of the core through JNI.
            isMinifyEnabled = false
            // Reproducible builds (F-Droid): no git information in the APK.
            vcsInfo.include = false
        }
    }
    // F-Droid: no dependency metadata block (it is encrypted with a key of Google).
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    // No lint check that reads indexes on the network: the indexes of Google Maven (newer versions, KTX libraries,
    // the version of AGP) and the Google Play SDK Index. These files change upstream: in the Maven lock of Nix
    // (nix/android-deps.json) their hashes become wrong, and a build on a new store fails (the check
    // android-deps-immutable). Dependency updates are a manual step.
    lint {
        disable += setOf(
            "AndroidGradlePluginVersion",
            "GradleDependency",
            "KtxExtensionAvailable",
            "NewerVersionAvailable",
            "OutdatedLibrary",
            "PlaySdkIndexDeprecated",
            "PlaySdkIndexGenericIssues",
            "PlaySdkIndexNonCompliant",
            "PlaySdkIndexVulnerability",
            "RiskyLibrary",
        )
    }
}

dependencies {
    implementation(files(coreAar))
    // Compose 1.12 (BOM 2026.09.00): Compose 1.13 needs the platform 37.1, androidenv of nixpkgs 26.05 has 37.0; AGP
    // stays 9.2.1: AGP 9.5 needs Gradle 9.6, nixpkgs has 9.4.1 (2026-12-14).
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
    // The login with an IdP in a Custom Tab (question 352): not in the WebView, which many IdPs refuse.
    implementation("androidx.browser:browser:1.10.0")
}

// The notices of the Android libraries in the APK: their licenses (Apache-2.0, MIT) require the license text with
// the binary. The task lists the modules of the runtime classpath (the Go core has its own notices,
// Mobile.licenses()) into the asset licenses-android.txt, with the text of each license. Each group must be in
// licensedGroups (a review of its license, from its POM); a new group stops the build. The texts: Apache-2.0 from the
// repository, the others in licenses/<name>.txt.
val licensedGroups = mapOf(
    "androidx." to "Apache-2.0",
    "org.jetbrains." to "Apache-2.0",
    "org.jetbrains" to "Apache-2.0", // org.jetbrains:annotations
    "com.google.zxing" to "Apache-2.0",
    "com.google.guava" to "Apache-2.0",
    "com.google.auto.value" to "Apache-2.0",
    "com.google.code.findbugs" to "Apache-2.0", // jsr305: the POM says Apache-2.0
    "com.google.dagger" to "Apache-2.0",
    "com.google.errorprone" to "Apache-2.0",
    "com.google.j2objc" to "Apache-2.0",
    "jakarta.inject" to "Apache-2.0",
    "javax.inject" to "Apache-2.0",
    "org.jspecify" to "Apache-2.0",
    "org.checkerframework" to "checker-qual-MIT",
)

abstract class AndroidLicenses : DefaultTask() {
    @get:Input abstract val modules: ListProperty<String>
    @get:Input abstract val groups: MapProperty<String, String>
    @get:InputFile abstract val apacheLicense: RegularFileProperty
    @get:InputDirectory abstract val licenseDir: DirectoryProperty
    @get:OutputDirectory abstract val outputDir: DirectoryProperty

    @TaskAction
    fun write() {
        val known = groups.get()
        fun license(m: String) =
            known.entries.firstOrNull { (g, _) -> if (g.endsWith(".")) m.startsWith(g) else m.startsWith("$g:") }?.value
        val unknown = modules.get().filter { license(it) == null }
        if (unknown.isNotEmpty()) {
            throw GradleException("androidLicenses: these modules have no reviewed license (licensedGroups in " +
                "app/build.gradle.kts): ${unknown.joinToString(", ")}")
        }
        val used = modules.get().map { license(it)!! }.toSortedSet()
        val text = buildString {
            append("The notices of the Android libraries in this app\n\n")
            append("The app contains these libraries (group:name:version) with the licenses in brackets. The texts of ")
            append("the licenses follow.\n\n")
            modules.get().forEach { append("$it  (${license(it)})\n") }
            used.forEach { l ->
                val f = if (l == "Apache-2.0") apacheLicense.get().asFile else licenseDir.get().file("$l.txt").asFile
                append("\n").append("=".repeat(100)).append("\n$l\n\n").append(f.readText().trimEnd()).append('\n')
            }
        }
        outputDir.get().file("licenses-android.txt").asFile.writeText(text)
    }
}

fun runtimeModules(root: ResolvedComponentResult): List<String> {
    val seen = mutableSetOf<ResolvedComponentResult>()
    val out = sortedSetOf<String>()
    fun walk(c: ResolvedComponentResult) {
        if (!seen.add(c)) return
        (c.id as? ModuleComponentIdentifier)?.let { out += "${it.group}:${it.module}:${it.version}" }
        c.dependencies.filterIsInstance<ResolvedDependencyResult>().forEach { walk(it.selected) }
    }
    walk(root)
    return out.toList()
}

androidComponents {
    onVariants { variant ->
        val task = tasks.register<AndroidLicenses>("${variant.name}AndroidLicenses") {
            modules.set(variant.runtimeConfiguration.incoming.resolutionResult.rootComponent.map(::runtimeModules))
            groups.set(licensedGroups)
            licenseDir.set(layout.projectDirectory.dir("licenses"))
            // The repository has the text; Nix gives its path (the source of the build is only android/).
            apacheLicense.set(file(providers.gradleProperty("magrathea.apacheLicense").getOrElse("../../LICENSE-APACHE")))
        }
        variant.sources.assets?.addGeneratedSourceDirectory(task, AndroidLicenses::outputDir)
    }
}
