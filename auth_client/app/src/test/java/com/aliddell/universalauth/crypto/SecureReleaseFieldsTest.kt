package com.aliddell.universalauth.crypto

import java.nio.charset.StandardCharsets
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SecureReleaseFieldsTest {

    private fun aad(pkg: SecureRelease.Package): ByteArray =
        ("universal-auth:vault-credential:v${pkg.cryptoVersion}\n" +
            "credential_id=${pkg.credentialId}\n" +
            (if (pkg.cryptoVersion == 3) "kind=${pkg.kind}\nresource=${pkg.resource}\n"
            else "origin=${pkg.origin}\n") +
            "pixel_vault_key_id=${pkg.pixelVaultKeyId}\n").toByteArray(StandardCharsets.UTF_8)

    private fun packageWithPlaintext(plaintext: String, version: Int = 3, kind: String = "secret", dek: ByteArray): SecureRelease.Package {
        val nonce = ByteArray(12) { it.toByte() }
        val probe = SecureRelease.Package(
            "aabbcc", kind, "test/secret", if (version == 2) "test/secret" else "",
            ByteArray(0), nonce, ByteArray(48), ByteArray(12), ByteArray(91), "key1", version
        )
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(dek, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad(probe))
        return probe.copy(ciphertext = cipher.doFinal(plaintext.toByteArray(StandardCharsets.UTF_8)))
    }

    private val dek = ByteArray(32) { it.toByte() }

    @Test
    fun `v3 generic fields decrypt to a map`() {
        val pkg = packageWithPlaintext("""{"fields":{"api_token":"tok","note":"n"}}""", dek = dek)
        assertEquals(mapOf("api_token" to "tok", "note" to "n"), SecureRelease.decryptFields(pkg, dek))
    }

    @Test
    fun `v2 login plaintext maps to username and password`() {
        val pkg = packageWithPlaintext("""{"username":"u","password":"p"}""", version = 2, kind = "", dek = dek)
        assertEquals(mapOf("username" to "u", "password" to "p"), SecureRelease.decryptFields(pkg, dek))
        assertEquals("u", SecureRelease.decryptCredential(pkg, dek).username)
    }

    @Test
    fun `v3 generic fields are not a login credential`() {
        val pkg = packageWithPlaintext("""{"fields":{"api_token":"tok"}}""", dek = dek)
        assertThrows(SecurityException::class.java) { SecureRelease.decryptCredential(pkg, dek) }
    }

    @Test
    fun `login fields also decrypt through the map path`() {
        val pkg = packageWithPlaintext("""{"fields":{"username":"u","password":"p"}}""", kind = "login", dek = dek)
        assertEquals(mapOf("username" to "u", "password" to "p"), SecureRelease.decryptFields(pkg, dek))
    }

    @Test
    fun `malformed plaintext is rejected without leaking`() {
        for (bad in listOf("""{"fields":"nope"}""", "not-json", """{"fields":""")) {
            val pkg = packageWithPlaintext(bad, dek = dek)
            val e = assertThrows(SecurityException::class.java) { SecureRelease.decryptFields(pkg, dek) }
            assertTrue(e.message!!.contains("Invalid"))
        }
    }

    @Test
    fun `field limits are enforced`() {
        val tooMany = (1..65).joinToString(",") { """"f$it":"v"""" }
        val pkg = packageWithPlaintext("""{"fields":{$tooMany}}""", dek = dek)
        assertThrows(SecurityException::class.java) { SecureRelease.decryptFields(pkg, dek) }

        val longName = "a".repeat(129)
        val pkg2 = packageWithPlaintext("""{"fields":{"$longName":"v"}}""", dek = dek)
        assertThrows(SecurityException::class.java) { SecureRelease.decryptFields(pkg2, dek) }

        val pkg3 = packageWithPlaintext("""{"fields":{"bad\nname":"v"}}""", dek = dek)
        assertThrows(SecurityException::class.java) { SecureRelease.decryptFields(pkg3, dek) }
    }
}
