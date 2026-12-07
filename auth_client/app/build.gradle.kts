import java.io.File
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
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        val brokerUrl = localProperties.getProperty("broker.baseUrl")
            ?: "http://auth-host.tailf5d85d.ts.net:8080"
        buildConfigField("String", "BROKER_BASE_URL", "\"$brokerUrl\"")
        buildConfigField("String", "BROKER_TOKEN", "\"${localProperties.getProperty("broker.token", "")}\"")
    }

    buildTypes {
        val vaultUrl = localProperties.getProperty("vault.baseUrl")
        fun configString(value: String) = "\"${value.replace("\\", "\\\\").replace("\"", "\\\"")}\""
        getByName("debug") {
            buildConfigField("String", "VAULT_BASE_URL", configString(vaultUrl ?: "http://auth-host.tailf5d85d.ts.net:8081"))
        }
        release {
            buildConfigField("String", "VAULT_BASE_URL", configString(vaultUrl ?: "https://auth-host.tailf5d85d.ts.net:8081"))
            optimization {
                enable = false
            }
        }
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    sourceSets {
        named("main") {
            assets.srcDir(layout.buildDirectory.dir("vault-assets").get().asFile)
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
}

dependencies {
    implementation(project(":capacitor-android"))
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test:core:1.6.1")
    androidTestImplementation("androidx.test:runner:1.6.2")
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

run {
    val vaultAssetsDir = layout.buildDirectory.dir("vault-assets")
    val vaultUiDist = rootProject.file("../vault-ui/dist")

    tasks.register("syncVaultUiAssets") {
        inputs.dir(vaultUiDist)
        outputs.dir(vaultAssetsDir.map { it.dir("public") })
        doLast {
            val out = vaultAssetsDir.get().dir("public").asFile
            out.deleteRecursively()
            out.mkdirs()
            check(File(vaultUiDist, "index.html").isFile) { "Build vault-ui production dist before building Android." }
            vaultUiDist.copyRecursively(out, overwrite = true)
        }
    }

    tasks.register("writeCapacitorConfig") {
        val source = rootProject.file("../vault-ui/capacitor.config.json")
        val configFile = vaultAssetsDir.map { it.file("capacitor.config.json").asFile }
        inputs.file(source)
        outputs.file(configFile)
        doLast {
            val config = groovy.json.JsonSlurper().parse(source) as Map<*, *>
            check(config["appId"] == "com.aliddell.universalauth" && config["webDir"] == "dist")
            val server = config["server"] as? Map<*, *>
            check(server != null && server.keys.all { it in setOf("hostname", "androidScheme") } &&
                server["hostname"] == "localhost" && server["androidScheme"] == "https") {
                "Only bundled https://localhost vault assets are allowed."
            }
            configFile.get().apply {
                parentFile.mkdirs()
                writeText(groovy.json.JsonOutput.toJson(mapOf(
                    "appId" to config["appId"], "appName" to config["appName"], "webDir" to "public",
                    "server" to server,
                    "android" to mapOf("allowMixedContent" to false, "webContentsDebuggingEnabled" to false),
                    "plugins" to mapOf("CapacitorHttp" to mapOf("enabled" to false),
                        "CapacitorCookies" to mapOf("enabled" to false))
                )))
            }
        }
    }

    tasks.named("preBuild") {
        dependsOn("syncVaultUiAssets", "writeCapacitorConfig")
    }
}
