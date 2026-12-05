package com.aliddell.universalauth.crypto

import com.aliddell.universalauth.data.ReleaseRequest
import com.aliddell.universalauth.data.ReleaseResponse
import com.aliddell.universalauth.data.ReleaseStage
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object SecureRelease {
    const val PROTOCOL_V1 = "universal-auth:secure-release:v1"
    const val PROTOCOL_V2 = "universal-auth:secure-release:v2"

    data class Package(
        val credentialId: String,
        val kind: String,
        val resource: String,
        val origin: String,
        val ciphertext: ByteArray,
        val cipherNonce: ByteArray,
        val wrappedDek: ByteArray,
        val wrapNonce: ByteArray,
        val wrapEphemeralPublic: ByteArray,
        val pixelVaultKeyId: String,
        val cryptoVersion: Int
    ) {
        // res is the lookup resource: resource for v3, origin for v2.
        val res: String get() = resource.ifEmpty { origin }
        // effectiveKind defaults legacy v2 packages to login.
        val effectiveKind: String get() = kind.ifEmpty { "login" }
    }

    @Serializable
    data class PlaintextCredential(
        val username: String,
        val password: String
    )

    fun process(
        requestId: String,
        challenge: String,
        clientNonce: String,
        displayedResource: String,
        release: ReleaseRequest,
        pinnedDesktopId: String,
        pinnedDesktopPublic: ByteArray,
        pinnedPixelVaultKeyId: String,
        vaultKeyManager: VaultKeyManager,
        onStage: (ReleaseStage) -> Unit = {}
    ): ReleaseResponse = process(
        requestId, challenge, clientNonce, displayedResource, release, pinnedDesktopId,
        pinnedDesktopPublic, pinnedPixelVaultKeyId, vaultKeyManager::createKeyAgreement, onStage
    )

    // vaultKeyAgreement supplies an ECDH KeyAgreement initialised with the
    // Pixel vault private key; it is a parameter so the flow can be tested
    // off-device against vectors produced by the desktop agent.
    //
    // displayedResource is the resource the user was shown when approving. It
    // comes from the broker, so it is checked against the signed package.
    fun process(
        requestId: String,
        challenge: String,
        clientNonce: String,
        displayedResource: String,
        release: ReleaseRequest,
        pinnedDesktopId: String,
        pinnedDesktopPublic: ByteArray,
        pinnedPixelVaultKeyId: String,
        vaultKeyAgreement: () -> KeyAgreement,
        onStage: (ReleaseStage) -> Unit = {}
    ): ReleaseResponse {
        onStage(ReleaseStage.VALIDATING_REQUEST)
        if (release.protocol != PROTOCOL_V1 && release.protocol != PROTOCOL_V2) {
            throw SecurityException("unsupported protocol")
        }
        if (release.desktopAlgorithm != "ECDSA_P256_SHA256") {
            throw SecurityException("unsupported desktop algorithm")
        }
        if (release.desktopId != pinnedDesktopId) {
            throw SecurityException("desktop not trusted")
        }
        onStage(ReleaseStage.VERIFYING_DESKTOP)

        val pkg = parsePackage(release.credentialPackage)
        if (pkg.cryptoVersion != 2 && pkg.cryptoVersion != 3) {
            throw SecurityException("unsupported credential crypto version")
        }
        val computedHash = packageHash(pkg)
        if (computedHash != release.packageHash) {
            throw SecurityException("package hash mismatch")
        }
        if (pkg.pixelVaultKeyId != pinnedPixelVaultKeyId) {
            throw SecurityException("pixel vault key id mismatch")
        }
        if (pkg.res != displayedResource) {
            throw SecurityException("displayed resource does not match the package being released")
        }
        onStage(ReleaseStage.VERIFYING_PACKAGE)

        val desktopPublic = decodeP256PublicKey(pinnedDesktopPublic)
        val releaseVersion = if (release.protocol == PROTOCOL_V2) 2 else 1
        val signedPayload = canonicalReleaseRequest(
            releaseVersion, requestId, challenge, clientNonce, release.desktopId,
            "credential_release", pkg.res, pkg.credentialId, release.packageHash,
            release.desktopEphemeralPublic, pkg.pixelVaultKeyId
        )
        val sig = Base64.getDecoder().decode(release.desktopSignature)
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(desktopPublic)
        verifier.update(signedPayload)
        if (!verifier.verify(sig)) {
            throw SecurityException("invalid desktop signature")
        }

        val desktopReleasePublic = decodeP256PublicKey(Base64.getUrlDecoder().decode(release.desktopEphemeralPublic))

        onStage(ReleaseStage.UNLOCKING_VAULT_KEY)
        val dek = unwrapDek(pkg, vaultKeyAgreement) { onStage(ReleaseStage.UNWRAPPING_DEK) }

        onStage(ReleaseStage.PREPARING_TRANSFER)
        val responseKeyPair = generateResponseKeyPair()
        val responseAgreement = KeyAgreement.getInstance("ECDH")
        responseAgreement.init(responseKeyPair.private)
        responseAgreement.doPhase(desktopReleasePublic, true)
        val transferSecret = responseAgreement.generateSecret()

        val transferSalt = transferSalt(
            releaseVersion, requestId, challenge, clientNonce, release.desktopId,
            pkg.credentialId, pkg.res, release.packageHash, pkg.pixelVaultKeyId
        )
        val transferInfo = "universal-auth:release-transfer-key:v$releaseVersion"
        val transferKey = HKDF.deriveSha256(
            transferSecret, transferSalt,
            transferInfo.toByteArray(StandardCharsets.US_ASCII), 32
        )

        val transferNonce = randomBytes(12)
        val pixelEphemeralPublic = base64url(responseKeyPair.public.encoded)
        val aad = transferAAD(
            releaseVersion, requestId, challenge, clientNonce, release.desktopId,
            pkg.credentialId, pkg.res, release.packageHash, pkg.pixelVaultKeyId,
            release.desktopEphemeralPublic, pixelEphemeralPublic
        )
        val encryptedDek = aesGcmEncrypt(transferKey, dek, transferNonce, aad)

        onStage(ReleaseStage.COMPLETE)
        return ReleaseResponse(
            protocol = if (releaseVersion == 2) PROTOCOL_V2 else PROTOCOL_V1,
            credentialId = pkg.credentialId,
            packageHash = release.packageHash,
            pixelVaultKeyId = pkg.pixelVaultKeyId,
            pixelEphemeralPublic = pixelEphemeralPublic,
            transferNonce = base64url(transferNonce),
            encryptedDek = base64url(encryptedDek)
        )
    }

    internal fun unlockCredential(pkg: Package, vaultKeyAgreement: () -> KeyAgreement): PlaintextCredential {
        val dek = unwrapDek(pkg, vaultKeyAgreement)
        return try {
            decryptCredential(pkg, dek)
        } finally {
            dek.fill(0)
        }
    }

    private const val MAX_PLAINTEXT_BYTES = 1024 * 1024
    private const val MAX_FIELD_COUNT = 64
    private const val MAX_FIELD_NAME = 128
    private const val MAX_FIELD_VALUE = 64 * 1024

    internal fun unlockFields(pkg: Package, vaultKeyAgreement: () -> KeyAgreement): Map<String, String> {
        val dek = unwrapDek(pkg, vaultKeyAgreement)
        return try {
            decryptFields(pkg, dek)
        } finally {
            dek.fill(0)
        }
    }

    fun decryptFields(pkg: Package, dek: ByteArray): Map<String, String> {
        val plaintext = aesGcmDecrypt(dek, pkg.ciphertext, pkg.cipherNonce, credentialAAD(pkg))
        return try {
            parseFields(plaintext, pkg.cryptoVersion)
        } finally {
            plaintext.fill(0)
        }
    }

    @Serializable
    private data class MapFieldPayload(val fields: Map<String, String>)

    internal fun parseFields(plaintext: ByteArray, version: Int): Map<String, String> {
        if (plaintext.size > MAX_PLAINTEXT_BYTES) {
            throw SecurityException("Credential plaintext too large")
        }
        val fields: Map<String, String> = try {
            val json = plaintext.decodeToString(throwOnInvalidSequence = true)
            when (version) {
                2 -> Json.decodeFromString<PlaintextCredential>(json).let {
                    mapOf("username" to it.username, "password" to it.password)
                }
                3 -> Json.decodeFromString<MapFieldPayload>(json).fields
                else -> throw SecurityException("Unsupported credential crypto version")
            }
        } catch (_: SerializationException) {
            throw SecurityException("Invalid credential JSON")
        } catch (_: java.nio.charset.CharacterCodingException) {
            throw SecurityException("Invalid credential encoding")
        }
        if (fields.size > MAX_FIELD_COUNT || fields.any { (name, value) ->
            name.isEmpty() || name.length > MAX_FIELD_NAME ||
                name.any { it == '\r' || it == '\n' || it.code < 0x20 } ||
                value.length > MAX_FIELD_VALUE
        }) {
            throw SecurityException("Invalid credential fields")
        }
        return fields
    }

    private fun unwrapDek(
        pkg: Package,
        vaultKeyAgreement: () -> KeyAgreement,
        onUnwrap: () -> Unit = {}
    ): ByteArray {
        require(pkg.cryptoVersion == 2 || pkg.cryptoVersion == 3)
        val wrapPublic = decodeP256PublicKey(pkg.wrapEphemeralPublic)
        val agreement = vaultKeyAgreement()
        agreement.doPhase(wrapPublic, true)
        val shared = agreement.generateSecret()
        val wrapKey = try {
            val info = "universal-auth:vault-wrap-key:v${pkg.cryptoVersion}"
            HKDF.deriveSha256(shared, wrapSalt(pkg), info.toByteArray(StandardCharsets.US_ASCII), 32)
        } finally {
            shared.fill(0)
        }
        val dek = try {
            onUnwrap()
            aesGcmDecrypt(wrapKey, pkg.wrappedDek, pkg.wrapNonce, wrapAAD(pkg))
        } finally {
            wrapKey.fill(0)
        }
        if (dek.size != 32) {
            dek.fill(0)
            throw SecurityException("Invalid vault key length")
        }
        return dek
    }

    fun decryptCredential(pkg: Package, dek: ByteArray): PlaintextCredential {
        val plaintext = aesGcmDecrypt(dek, pkg.ciphertext, pkg.cipherNonce, credentialAAD(pkg))
        return try {
            parseCredential(plaintext, pkg.cryptoVersion)
        } finally {
            plaintext.fill(0)
        }
    }

    @Serializable
    private data class FieldPayload(val fields: PlaintextCredential)

    internal fun parseCredential(plaintext: ByteArray, version: Int): PlaintextCredential {
        return try {
            val json = plaintext.decodeToString(throwOnInvalidSequence = true)
            when (version) {
                2 -> Json.decodeFromString<PlaintextCredential>(json)
                3 -> Json.decodeFromString<FieldPayload>(json).fields
                else -> throw SecurityException("Unsupported credential crypto version")
            }
        } catch (_: SerializationException) {
            // Do not propagate parser errors that can include decrypted input.
            throw SecurityException("Invalid credential JSON")
        } catch (_: java.nio.charset.CharacterCodingException) {
            throw SecurityException("Invalid credential encoding")
        }
    }

    private fun parsePackage(s: String): Package {
        val lines = s.trimEnd().split("\n")
        val header = lines.firstOrNull() ?: throw SecurityException("invalid package header")
        val version = when (header) {
            "universal-auth:vault-package:v2" -> 2
            "universal-auth:vault-package:v3" -> 3
            else -> throw SecurityException("invalid package header")
        }
        val map = lines.drop(1).associate { line ->
            val idx = line.indexOf('=')
            if (idx < 0) throw SecurityException("invalid package line: $line")
            line.substring(0, idx) to line.substring(idx + 1)
        }
        val credentialId = String(base64urlDecode(map["credential_id"] ?: throw SecurityException("missing credential_id")), StandardCharsets.UTF_8)
        val kind = if (version == 3) {
            String(base64urlDecode(map["kind"] ?: throw SecurityException("missing kind")), StandardCharsets.UTF_8)
        } else ""
        val resource = if (version == 3) {
            String(base64urlDecode(map["resource"] ?: throw SecurityException("missing resource")), StandardCharsets.UTF_8)
        } else ""
        val origin = if (version == 2) {
            String(base64urlDecode(map["origin"] ?: throw SecurityException("missing origin")), StandardCharsets.UTF_8)
        } else ""
        return Package(
            credentialId = credentialId,
            kind = kind,
            resource = resource,
            origin = origin,
            ciphertext = base64urlDecode(map["ciphertext"] ?: throw SecurityException("missing ciphertext")),
            cipherNonce = base64urlDecode(map["cipher_nonce"] ?: throw SecurityException("missing cipher_nonce")),
            wrappedDek = base64urlDecode(map["wrapped_dek"] ?: throw SecurityException("missing wrapped_dek")),
            wrapNonce = base64urlDecode(map["wrap_nonce"] ?: throw SecurityException("missing wrap_nonce")),
            wrapEphemeralPublic = base64urlDecode(map["wrap_ephemeral_public_key"] ?: throw SecurityException("missing wrap_ephemeral_public_key")),
            pixelVaultKeyId = map["pixel_vault_key_id"] ?: throw SecurityException("missing pixel_vault_key_id"),
            cryptoVersion = (map["crypto_version"] ?: throw SecurityException("missing crypto_version")).toInt()
        )
    }

    private fun canonicalPackage(pkg: Package): ByteArray {
        val sb = StringBuilder()
        if (pkg.cryptoVersion == 2) {
            sb.append("universal-auth:vault-package:v2\n")
            sb.append("credential_id=${base64urlUtf8(pkg.credentialId)}\n")
            sb.append("origin=${base64urlUtf8(pkg.origin)}\n")
        } else {
            sb.append("universal-auth:vault-package:v3\n")
            sb.append("credential_id=${base64urlUtf8(pkg.credentialId)}\n")
            sb.append("kind=${base64urlUtf8(pkg.kind)}\n")
            sb.append("resource=${base64urlUtf8(pkg.resource)}\n")
        }
        sb.append("ciphertext=${base64url(pkg.ciphertext)}\n")
        sb.append("cipher_nonce=${base64url(pkg.cipherNonce)}\n")
        sb.append("wrapped_dek=${base64url(pkg.wrappedDek)}\n")
        sb.append("wrap_nonce=${base64url(pkg.wrapNonce)}\n")
        sb.append("wrap_ephemeral_public_key=${base64url(pkg.wrapEphemeralPublic)}\n")
        sb.append("pixel_vault_key_id=${pkg.pixelVaultKeyId}\n")
        sb.append("crypto_version=${pkg.cryptoVersion}\n")
        return sb.toString().toByteArray(StandardCharsets.UTF_8)
    }

    private fun packageHash(pkg: Package): String {
        val hash = MessageDigest.getInstance("SHA-256").digest(canonicalPackage(pkg))
        return base64url(hash)
    }

    private fun canonicalReleaseRequest(
        version: Int,
        requestId: String,
        challenge: String,
        clientNonce: String,
        desktopId: String,
        kind: String,
        resource: String,
        credentialId: String,
        packageHash: String,
        desktopEphemeralPublic: String,
        pixelVaultKeyId: String
    ): ByteArray {
        // Canonical field order: header, request_id, challenge, client_nonce,
        // desktop_id, kind, resource/origin, credential_id, package_hash,
        // desktop_ephemeral_public_key, pixel_vault_key_id.
        val ordered = StringBuilder()
        ordered.append(if (version == 2) "universal-auth:secure-release-request:v2\n" else "universal-auth:secure-release-request:v1\n")
        ordered.append("request_id=${base64urlUtf8(requestId)}\n")
        ordered.append("challenge=${challenge}\n")
        ordered.append("client_nonce=${clientNonce}\n")
        ordered.append("desktop_id=${desktopId}\n")
        ordered.append("kind=${base64urlUtf8(kind)}\n")
        ordered.append(if (version == 2) "resource=${base64urlUtf8(resource)}\n" else "origin=${base64urlUtf8(resource)}\n")
        ordered.append("credential_id=${base64urlUtf8(credentialId)}\n")
        ordered.append("package_hash=${packageHash}\n")
        ordered.append("desktop_ephemeral_public_key=${desktopEphemeralPublic}\n")
        ordered.append("pixel_vault_key_id=${pixelVaultKeyId}\n")
        return ordered.toString().toByteArray(StandardCharsets.UTF_8)
    }

    private fun wrapSalt(pkg: Package): ByteArray {
        val s = if (pkg.cryptoVersion == 3) {
            "universal-auth:vault-wrap-salt:v3\ncredential_id=${pkg.credentialId}\nkind=${pkg.kind}\nresource=${pkg.resource}\npixel_vault_key_id=${pkg.pixelVaultKeyId}\n"
        } else {
            "universal-auth:vault-wrap-salt:v2\ncredential_id=${pkg.credentialId}\norigin=${pkg.origin}\npixel_vault_key_id=${pkg.pixelVaultKeyId}\n"
        }
        return MessageDigest.getInstance("SHA-256").digest(s.toByteArray(StandardCharsets.UTF_8))
    }

    private fun wrapAAD(pkg: Package): ByteArray {
        val s = if (pkg.cryptoVersion == 3) {
            "universal-auth:vault-dek:v3\ncredential_id=${pkg.credentialId}\nkind=${pkg.kind}\nresource=${pkg.resource}\npixel_vault_key_id=${pkg.pixelVaultKeyId}\nwrap_ephemeral_public_key=${base64url(pkg.wrapEphemeralPublic)}\n"
        } else {
            "universal-auth:vault-dek:v2\ncredential_id=${pkg.credentialId}\norigin=${pkg.origin}\npixel_vault_key_id=${pkg.pixelVaultKeyId}\nwrap_ephemeral_public_key=${base64url(pkg.wrapEphemeralPublic)}\n"
        }
        return s.toByteArray(StandardCharsets.UTF_8)
    }

    private fun transferSalt(
        version: Int,
        requestId: String,
        challenge: String,
        clientNonce: String,
        desktopId: String,
        credentialId: String,
        resource: String,
        packageHash: String,
        pixelVaultKeyId: String
    ): ByteArray {
        val resourceKey = if (version == 2) "resource" else "origin"
        val s = """universal-auth:release-transfer-salt:v$version
request_id=$requestId
challenge=$challenge
client_nonce=$clientNonce
desktop_id=$desktopId
credential_id=$credentialId
$resourceKey=$resource
package_hash=$packageHash
pixel_vault_key_id=$pixelVaultKeyId
"""
        return MessageDigest.getInstance("SHA-256").digest(s.toByteArray(StandardCharsets.UTF_8))
    }

    private fun transferAAD(
        version: Int,
        requestId: String,
        challenge: String,
        clientNonce: String,
        desktopId: String,
        credentialId: String,
        resource: String,
        packageHash: String,
        pixelVaultKeyId: String,
        fedoraEphemeralPublic: String,
        pixelEphemeralPublic: String
    ): ByteArray {
        val resourceKey = if (version == 2) "resource" else "origin"
        val s = """universal-auth:release-dek:v$version
request_id=$requestId
challenge=$challenge
client_nonce=$clientNonce
desktop_id=$desktopId
credential_id=$credentialId
$resourceKey=$resource
package_hash=$packageHash
pixel_vault_key_id=$pixelVaultKeyId
fedora_ephemeral_public_key=$fedoraEphemeralPublic
pixel_ephemeral_public_key=$pixelEphemeralPublic
"""
        return s.toByteArray(StandardCharsets.UTF_8)
    }

    private fun credentialAAD(pkg: Package): ByteArray {
        val s = if (pkg.cryptoVersion == 3) {
            "universal-auth:vault-credential:v3\ncredential_id=${pkg.credentialId}\nkind=${pkg.kind}\nresource=${pkg.resource}\npixel_vault_key_id=${pkg.pixelVaultKeyId}\n"
        } else {
            "universal-auth:vault-credential:v2\ncredential_id=${pkg.credentialId}\norigin=${pkg.origin}\npixel_vault_key_id=${pkg.pixelVaultKeyId}\n"
        }
        return s.toByteArray(StandardCharsets.UTF_8)
    }

    private fun aesGcmDecrypt(key: ByteArray, ciphertext: ByteArray, nonce: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(ciphertext)
    }

    private fun aesGcmEncrypt(key: ByteArray, plaintext: ByteArray, nonce: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(plaintext)
    }

    private fun decodeP256PublicKey(der: ByteArray): PublicKey {
        val kf = KeyFactory.getInstance("EC")
        return kf.generatePublic(X509EncodedKeySpec(der))
    }

    private fun generateResponseKeyPair(): KeyPair {
        val gen = KeyPairGenerator.getInstance("EC")
        gen.initialize(ECGenParameterSpec("secp256r1"))
        return gen.generateKeyPair()
    }

    private fun base64urlUtf8(s: String): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(s.toByteArray(StandardCharsets.UTF_8))

    private fun base64url(b: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(b)

    private fun base64urlDecode(s: String): ByteArray =
        Base64.getUrlDecoder().decode(s)

    private fun randomBytes(n: Int): ByteArray {
        val b = ByteArray(n)
        java.security.SecureRandom().nextBytes(b)
        return b
    }

}
