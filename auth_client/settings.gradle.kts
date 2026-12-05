import java.io.File

pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
        gradlePluginPortal()
    }
}
plugins {
    id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0"
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.PREFER_SETTINGS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "auth_client"
include(":app")

val capacitorAndroidDir = File(rootDir, "../vault-ui/node_modules/@capacitor/android/capacitor")
check(File(capacitorAndroidDir, "build.gradle").isFile) { "Run npm ci in vault-ui before building Android." }
include(":capacitor-android")
project(":capacitor-android").projectDir = capacitorAndroidDir
