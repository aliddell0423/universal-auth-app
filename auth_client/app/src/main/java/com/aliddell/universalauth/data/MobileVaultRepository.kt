package com.aliddell.universalauth.data

import com.aliddell.universalauth.BuildConfig
import com.aliddell.universalauth.MobileEntry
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
internal val ALLOWED_KINDS = setOf("login", "secret", "ssh_key")
private const val MAX_RESPONSE_BYTES = 4L * 1024 * 1024
private val credentialIdPattern = Regex("(?:[0-9a-fA-F]{2})+")
private val base64UrlPattern = Regex("[A-Za-z0-9_-]+")

internal class MobileVaultRepository {
    private val base = mobileVaultOrigin(BuildConfig.VAULT_BASE_URL, BuildConfig.DEBUG)

    fun listUrl(resource: String? = null, kinds: List<String> = listOf("login")): HttpUrl {
        require(kinds.isNotEmpty() && kinds.all { it in ALLOWED_KINDS }) { "Unsupported credential kind." }
        return base.newBuilder().encodedPath(LIST_PATH)
            .apply { kinds.forEach { addQueryParameter("kind", it) } }
            .apply { resource?.let { addQueryParameter("resource", it) } }.build()
    }

    fun credentialUrl(id: String): HttpUrl {
        require(credentialIdPattern.matches(id)) { "Invalid credential ID." }
        return base.newBuilder().encodedPath(LIST_PATH).addPathSegment(id).build()
    }

    fun loginUrl(id: String): HttpUrl = credentialUrl(id)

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

    fun listEntries(request: Request): List<MobileEntry> = decodeMobileEntryList(fetch(request))

    fun credential(request: Request, login: MobileLogin, keyId: String): SecureRelease.Package =
        decodeMobilePackage(fetch(request), MobileEntry(login.id, "login", login.resource, login.account), keyId)

    fun entryPackage(request: Request, entry: MobileEntry, keyId: String): SecureRelease.Package =
        decodeMobilePackage(fetch(request), entry, keyId)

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
    // Debug builds may use plaintext HTTP to the LAN host or the tailnet
    // endpoint; the tailnet carries it inside the encrypted tunnel anyway.
    val debugPlaintext = debug && url.scheme == "http" && url.port == 8081 &&
        (url.host == "192.168.1.167" || url.host.endsWith(".ts.net"))
    require(url.isHttps || debugPlaintext) { "The vault requires HTTPS." }
    return url
}

internal fun mobileReadCanonical(
    method: String, path: String, query: String, timestamp: String, nonce: String, deviceId: String
): ByteArray = ("universal-auth:vault-mobile-read:v1\n" +
    "method=$method\npath=$path\nquery=$query\ntimestamp=$timestamp\nnonce=$nonce\ndevice_id=$deviceId\n").encodeToByteArray()

@Serializable
private data class EntryMetadata(
    @SerialName("credential_id") val id: String,
    val kind: String,
    val resource: String,
    val account: String,
    @SerialName("pixel_vault_key_id") val keyId: String,
    @SerialName("crypto_version") val version: Int,
    @SerialName("created_at") val createdAt: String = "",
    @SerialName("updated_at") val updatedAt: String = ""
)

private fun checkMetadata(entry: EntryMetadata, ids: HashSet<String>) {
    check(entry.kind in ALLOWED_KINDS && entry.version in 2..3 && entry.keyId.isNotEmpty() &&
        entry.resource.isNotBlank() && entry.resource.none { it == '\r' || it == '\n' } &&
        entry.account.none { it == '\r' || it == '\n' } &&
        entry.createdAt.none { it == '\r' || it == '\n' } &&
        entry.updatedAt.none { it == '\r' || it == '\n' } &&
        credentialIdPattern.matches(entry.id) && ids.add(entry.id)) { "Invalid vault entry metadata." }
}

internal fun decodeMobileEntryList(body: String): List<MobileEntry> {
    val metadata = decodeVaultJson<List<EntryMetadata>>(body)
    val ids = HashSet<String>()
    return metadata.map { entry ->
        checkMetadata(entry, ids)
        MobileEntry(entry.id, entry.kind, entry.resource, entry.account, entry.createdAt, entry.updatedAt)
    }
}

internal fun decodeMobileLoginList(body: String): List<MobileLogin> =
    decodeMobileEntryList(body).map { entry ->
        check(entry.kind == "login") { "Invalid saved login metadata." }
        MobileLogin(entry.id, entry.resource, entry.account)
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

internal fun decodeMobilePackage(body: String, entry: MobileEntry, keyId: String): SecureRelease.Package {
    val wire = decodeVaultJson<EncryptedLogin>(body)
    val matchesEntry = when (wire.version) {
        2 -> entry.kind == "login" && wire.kind.isEmpty() && wire.resource.isEmpty() && wire.origin == entry.resource
        3 -> wire.kind == entry.kind && wire.kind in ALLOWED_KINDS && wire.origin.isEmpty() && wire.resource == entry.resource
        else -> false
    }
    // The account label is independent of the actual username. Match the label
    // against the list selection, not against the decrypted username.
    if (!matchesEntry || wire.id != entry.id || wire.account != entry.account || wire.keyId != keyId ||
        !credentialIdPattern.matches(wire.id) || keyId.isEmpty() || entry.resource.isBlank() ||
        entry.resource.any { it == '\r' || it == '\n' }) {
        throw SecurityException("Vault entry no longer matches the package.")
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
