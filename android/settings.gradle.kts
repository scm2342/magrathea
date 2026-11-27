// The Android app of Magrathea (plan 28, ADR-0039). Nix builds it (nix/android.nix); the Go core is an .aar of
// gomobile (nix build .#android-aar), the property magrathea.aar gives its path.
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}
rootProject.name = "magrathea"
include(":app")
