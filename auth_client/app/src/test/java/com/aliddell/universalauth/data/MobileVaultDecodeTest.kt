package com.aliddell.universalauth.data

import com.aliddell.universalauth.MobileEntry
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class MobileVaultDecodeTest {
    private val b64 = Base64.getUrlEncoder().withoutPadding()

    private fun meta(id: String, kind: String, resource: String = "r/" + id, account: String = "") = """
        {"credential_id":"$id","kind":"$kind","resource":"$resource","account":"$account",
         "pixel_vault_key_id":"key1","crypto_version":3,"created_at":"2026-01-01T00:00:00Z",
         "updated_at":"2026-01-02T00:00:00Z"}
    """.trimIndent()

    private fun listJson(vararg metas: String) = "[${metas.joinToString(",")}]"

    @Test
    fun `typed entries decode with all allowlisted kinds`() {
        val entries = decodeMobileEntryList(listJson(
            meta("0011", "login", "https://example.com", "me"),
            meta("0022", "secret"),
            meta("0033", "ssh_key")
        ))
        assertEquals(3, entries.size)
        assertEquals(MobileEntry("0022", "secret", "r/0022", "", "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"), entries[1])
    }

    @Test
    fun `metadata rejects non-allowlisted and malformed kinds`() {
        assertThrows(IllegalStateException::class.java) {
            decodeMobileEntryList(listJson(meta("0011", "note")))
        }
        assertThrows(IllegalStateException::class.java) {
            decodeMobileEntryList(listJson(meta("0011", "login", "https://x.com\nEvil")))
        }
        assertThrows(IllegalStateException::class.java) {
            decodeMobileEntryList(listJson(meta("0011", "secret"), meta("0011", "ssh_key")))
        }
    }

    @Test
    fun `login-only decode refuses every non-login entry`() {
        val body = listJson(meta("0011", "secret"))
        assertThrows(IllegalStateException::class.java) { decodeMobileLoginList(body) }
    }

    private fun packageJson(id: String, kind: String, resource: String, account: String = "") = """
        {"credential_id":"$id","kind":"$kind","resource":"$resource","account":"$account",
         "ciphertext":"${b64.encodeToString(ByteArray(32))}","cipher_nonce":"${b64.encodeToString(ByteArray(12))}",
         "wrapped_dek":"${b64.encodeToString(ByteArray(48))}","wrap_nonce":"${b64.encodeToString(ByteArray(12))}",
         "wrap_ephemeral_public_key":"${b64.encodeToString(ByteArray(91))}",
         "pixel_vault_key_id":"key1","crypto_version":3}
    """.trimIndent()

    @Test
    fun `generic package matches the selected entry`() {
        val entry = MobileEntry("0011", "secret", "r/0011", "")
        val pkg = decodeMobilePackage(packageJson("0011", "secret", "r/0011"), entry, "key1")
        assertEquals("secret", pkg.kind)
        assertEquals("r/0011", pkg.resource)
    }

    @Test
    fun `package kind and identity mismatches are rejected`() {
        val entry = MobileEntry("0011", "secret", "r/0011", "")
        assertThrows(SecurityException::class.java) {
            decodeMobilePackage(packageJson("0011", "ssh_key", "r/0011"), entry, "key1")
        }
        assertThrows(SecurityException::class.java) {
            decodeMobilePackage(packageJson("0022", "secret", "r/0011"), entry, "key1")
        }
        assertThrows(SecurityException::class.java) {
            decodeMobilePackage(packageJson("0011", "secret", "r/0011", "other"), entry, "key1")
        }
        assertThrows(SecurityException::class.java) {
            decodeMobilePackage(packageJson("0011", "secret", "r/0022"), entry, "key1")
        }
        assertThrows(SecurityException::class.java) {
            decodeMobilePackage(packageJson("0011", "secret", "r/0011"), entry, "key2")
        }
    }

    @Test
    fun `login package still matches a login entry`() {
        val entry = MobileEntry("0011", "login", "https://example.com", "me")
        val pkg = decodeMobilePackage(packageJson("0011", "login", "https://example.com", "me"), entry, "key1")
        assertEquals("login", pkg.effectiveKind)
    }
}
