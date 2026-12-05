import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.compose.compiler)
    alias(libs.plugins.kotlin.serialization)

    id("com.google.gms.google-services")
}

val localProperties = Properties().apply {
    val localFile = rootProject.file("local.properties")
    if (localFile.exists()) {
        localFile.inputStream().use { load(it) }
    }
}

android {
    namespace = "com.aliddell.universalauth"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "com.aliddell.universalauth"
        minSdk = 28
        targetSdk = 37
        versionCode = 1
        versionName = "1.0"

        buildConfigField("String", "BROKER_BASE_URL", "\"http://192.168.1.167:8080\"")
        buildConfigField("String", "BROKER_TOKEN", "\"${localProperties.getProperty("broker.token", "")}\"")
    }

    buildTypes {
        val vaultUrl = localProperties.getProperty("vault.baseUrl")
        fun configString(value: String) = "\"${value.replace("\\", "\\\\").replace("\"", "\\\"")}\""
        getByName("debug") {
            buildConfigField("String", "VAULT_BASE_URL", configString(vaultUrl ?: "http://192.168.1.167:8081"))
        }
        release {
            buildConfigField("String", "VAULT_BASE_URL", configString(vaultUrl ?: "https://192.168.1.167:8081"))
            optimization {
                enable = false
            }
        }
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
}

dependencies {
    implementation(platform(libs.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.viewmodel.ktx)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.compose.material3)
    implementation(libs.compose.ui)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.okhttp)
    implementation(libs.material)
    implementation(libs.androidx.biometric)
    debugImplementation(libs.compose.ui.tooling)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.junit)

    // Firebase
    implementation(platform("com.google.firebase:firebase-bom:34.18.0"))
    implementation("com.google.firebase:firebase-messaging")

    debugImplementation(libs.compose.ui.tooling)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.junit)
}
