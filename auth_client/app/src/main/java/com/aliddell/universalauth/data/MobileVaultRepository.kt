package com.aliddell.universalauth.data

import com.aliddell.universalauth.BuildConfig
import com.aliddell.universalauth.MobileLogin
import com.aliddell.universalauth.crypto.SecureRelease
import java.security.SecureRandom
import java.security.Signature
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.concurrent.TimeUnit
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request

private const val LIST_PATH = "/v1/mobile/credentials"
private const val MAX_RESPONSE_BYTES = 4L * 1024 * 1024
private val credentialIdPattern = Regex("(?:[0-9a-fA-F]{2})+")
private val base64UrlPattern = Regex("[A-Za-z0-9_-]+")

internal class MobileVaultRepository {
    private val base = mobileVaultOrigin(BuildConfig.VAULT_BASE_URL, BuildConfig.DEBUG)

    fun listUrl(resource: String? = null): HttpUrl = base.newBuilder().encodedPath(LIST_PATH)
        .addQueryParameter("kind", "login")
        .apply { resource?.let { addQueryParameter("resource", it) } }.build()

    fun loginUrl(id: String): HttpUrl {
        require(credentialIdPattern.matches(id)) { "Invalid saved login ID." }
        return base.newBuilder().encodedPath(LIST_PATH).addPathSegment(id).build()
    }

    fun signedRequest(url: HttpUrl, deviceId: String, signature: Signature): Request {
        val timestamp = Instant.now().truncatedTo(ChronoUnit.SECONDS).toString()
        val nonce = base64Url.encodeToString(ByteArray(16).also(random::nextBytes))
        // The API verifies URL.Path (decoded) and the exact encoded RawQuery.
        val path = url.pathSegments.joinToString("/", prefix = "/")
        signature.update(mobileReadCanonical("GET", path, url.encodedQuery.orEmpty(), timestamp, nonce, deviceId))
        return Request.Builder().url(url).get()
            .header("X-UA-Device-Id", deviceId)
            .header("X-UA-Timestamp", timestamp)
            .header("X-UA-Nonce", nonce)
            .header("X-UA-Signature", base64Url.encodeToString(signature.sign()))
            .header("Cache-Control", "no-store")
            .build()
    }

    fun list(request: Request): List<MobileLogin> = decodeMobileLoginList(fetch(request))

    fun credential(request: Request, login: MobileLogin, keyId: String): SecureRelease.Package =
        decodeMobilePackage(fetch(request), login, keyId)

    private fun fetch(request: Request): String = client.newCall(request).execute().use { response ->
        check(response.isSuccessful) { "Vault request failed (HTTP ${response.code})." }
        val source = response.body.source()
        check(!source.request(MAX_RESPONSE_BYTES + 1)) { "Vault response is too large." }
        try {
            source.readByteArray().decodeToString(throwOnInvalidSequence = true)
        } catch (_: java.nio.charset.CharacterCodingException) {
            throw SecurityException("Invalid vault response encoding.")
        }
    }

    private companion object {
        val random = SecureRandom()
        val base64Url: Base64.Encoder = Base64.getUrlEncoder().withoutPadding()
        val client = OkHttpClient.Builder()
            .followRedirects(false)
            .followSslRedirects(false)
            .retryOnConnectionFailure(false)
            .callTimeout(20, TimeUnit.SECONDS)
            .build()
    }
}

internal fun mobileVaultOrigin(value: String, debug: Boolean): HttpUrl {
    val url = value.toHttpUrlOrNull() ?: error("Configure a valid vault.baseUrl.")
    require(url.encodedPath == "/" && url.query == null && url.fragment == null &&
        url.username.isEmpty() && url.password.isEmpty()) { "Configure vault.baseUrl as a server origin." }
    val debugLan = debug && url.scheme == "http" && url.host == "192.168.1.167" && url.port == 8081
    require(url.isHttps || debugLan) { "The vault requires HTTPS." }
    return url
}

internal fun mobileReadCanonical(
    method: String, path: String, query: String, timestamp: String, nonce: String, deviceId: String
): ByteArray = ("universal-auth:vault-mobile-read:v1\n" +
    "method=$method\npath=$path\nquery=$query\ntimestamp=$timestamp\nnonce=$nonce\ndevice_id=$deviceId\n").encodeToByteArray()

@Serializable
private data class LoginMetadata(
    @SerialName("credential_id") val id: String,
    val kind: String,
    val resource: String,
    val account: String,
    @SerialName("pixel_vault_key_id") val keyId: String,
    @SerialName("crypto_version") val version: Int,
    @SerialName("created_at") val createdAt: String,
    @SerialName("updated_at") val updatedAt: String
)

internal fun decodeMobileLoginList(body: String): List<MobileLogin> {
    val metadata = decodeVaultJson<List<LoginMetadata>>(body)
    val ids = HashSet<String>()
    return metadata.map { login ->
        check(login.kind == "login" && login.version in 2..3 && login.keyId.isNotEmpty() &&
            login.resource.isNotBlank() && login.resource.none { it == '\r' || it == '\n' } &&
            login.account.none { it == '\r' || it == '\n' } &&
            credentialIdPattern.matches(login.id) && ids.add(login.id)) { "Invalid saved login metadata." }
        MobileLogin(login.id, login.resource, login.account)
    }
}

@Serializable
private data class EncryptedLogin(
    @SerialName("credential_id") val id: String,
    val kind: String = "",
    val resource: String = "",
    val account: String = "",
    val origin: String = "",
    val ciphertext: String,
    @SerialName("cipher_nonce") val cipherNonce: String,
    @SerialName("wrapped_dek") val wrappedDek: String,
    @SerialName("wrap_nonce") val wrapNonce: String,
    @SerialName("wrap_ephemeral_public_key") val wrapPublicKey: String,
    @SerialName("pixel_vault_key_id") val keyId: String,
    @SerialName("crypto_version") val version: Int
)

internal fun decodeMobilePackage(body: String, login: MobileLogin, keyId: String): SecureRelease.Package {
    val wire = decodeVaultJson<EncryptedLogin>(body)
    val matchesLogin = when (wire.version) {
        2 -> wire.kind.isEmpty() && wire.resource.isEmpty() && wire.origin == login.resource
        3 -> wire.kind == "login" && wire.origin.isEmpty() && wire.resource == login.resource
        else -> false
    }
    // The account label is independent of the actual username. Match the label
    // against the list selection, not against the decrypted username.
    if (!matchesLogin || wire.id != login.id || wire.account != login.account || wire.keyId != keyId ||
        !credentialIdPattern.matches(wire.id) || keyId.isEmpty() || login.resource.isBlank() ||
        login.resource.any { it == '\r' || it == '\n' }) {
        throw SecurityException("Saved login no longer matches the vault package.")
    }
    val pkg = SecureRelease.Package(
        wire.id, wire.kind, wire.resource, wire.origin, decodeBinary(wire.ciphertext),
        decodeBinary(wire.cipherNonce), decodeBinary(wire.wrappedDek), decodeBinary(wire.wrapNonce),
        decodeBinary(wire.wrapPublicKey), wire.keyId, wire.version
    )
    if (pkg.ciphertext.size < 16 || pkg.cipherNonce.size != 12 || pkg.wrappedDek.size != 48 || pkg.wrapNonce.size != 12) {
        throw SecurityException("Invalid encrypted vault package.")
    }
    return pkg
}

private fun decodeBinary(value: String): ByteArray = try {
    require(base64UrlPattern.matches(value))
    Base64.getUrlDecoder().decode(value)
} catch (_: IllegalArgumentException) {
    throw SecurityException("Invalid encrypted vault package.")
}

private inline fun <reified T> decodeVaultJson(body: String): T = try {
    Json.decodeFromString<T>(body)
} catch (_: SerializationException) {
    throw SecurityException("Invalid vault response JSON.")
}
