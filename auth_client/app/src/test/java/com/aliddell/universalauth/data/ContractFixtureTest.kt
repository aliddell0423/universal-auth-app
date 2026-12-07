package com.aliddell.universalauth.data

import com.aliddell.universalauth.MobileEntry
import java.util.Base64
import kotlinx.serialization.SerializationException
import org.junit.Assert.assertThrows
import okhttp3.HttpUrl.Companion.toHttpUrl
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class ContractFixtureTest {
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    private fun load(name: String): String {
        return javaClass.classLoader!!.getResourceAsStream(name)!!
            .bufferedReader()
            .use { it.readText() }
    }

    @Test
    fun `mobile vault canonical bytes match fixture using encoded query`() {
        val url = "https://vault.example/v1/mobile/credentials".toHttpUrl().newBuilder()
            .addQueryParameter("kind", "login")
            .addQueryParameter("resource", "https://github.com")
            .build()
        val bytes = mobileReadCanonical("GET", url.encodedPath, url.encodedQuery!!,
            "2026-11-18T03:00:00Z", "AAAAAAAAAAAAAAAAAAAAAA", "0123456789abcdef".repeat(4))
        assertEquals(load("contracts/vault_mobile_read_canonical.txt"), bytes.decodeToString())
    }

    @Test
    fun `vault HTTP is confined to the default debug LAN origin`() {
        val lan = "http://192.168.1.167:8081"
        assertFalse(mobileVaultOrigin(lan, debug = true).isHttps)
        assertThrows(IllegalArgumentException::class.java) { mobileVaultOrigin(lan, debug = false) }
        assertThrows(IllegalArgumentException::class.java) { mobileVaultOrigin("http://vault.example", debug = true) }
        assertThrows(IllegalArgumentException::class.java) { mobileVaultOrigin("$lan/path", debug = true) }
        assertTrue(mobileVaultOrigin("https://vault.example", debug = false).isHttps)
        assertTrue(mobileVaultOrigin("https://vault.example", debug = true).isHttps)
    }

    @Test
    fun `vault HTTP debug plaintext also covers the tailnet origin`() {
        val ts = "http://auth-host.tailf5d85d.ts.net:8081"
        assertFalse(mobileVaultOrigin(ts, debug = true).isHttps)
        assertThrows(IllegalArgumentException::class.java) { mobileVaultOrigin(ts, debug = false) }
        assertThrows(IllegalArgumentException::class.java) { mobileVaultOrigin("http://auth-host.tailf5d85d.ts.net:9999", debug = true) }
    }

    @Test
    fun `mobile login package must match the selected metadata and local key`() {
        val login = MobileEntry("0011", "login", "https://example.com", "work")
        fun binary(size: Int) = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(size))
        val common = """"credential_id":"0011","ciphertext":"${binary(16)}","cipher_nonce":"${binary(12)}",
            "wrapped_dek":"${binary(48)}","wrap_nonce":"${binary(12)}","wrap_ephemeral_public_key":"AA",
            "pixel_vault_key_id":"local-key""""
        val v3 = """{$common,"crypto_version":3,"kind":"login","resource":"https://example.com","account":"work"}"""
        val v2 = """{$common,"crypto_version":2,"origin":"https://example.com"}"""
        assertEquals(3, decodeMobilePackage(v3, login, "local-key").cryptoVersion)
        assertEquals(2, decodeMobilePackage(v2, login.copy(account = ""), "local-key").cryptoVersion)
        for (selection in listOf(login.copy(id = "0022"), login.copy(resource = "https://other.example"), login.copy(account = ""))) {
            assertThrows(SecurityException::class.java) { decodeMobilePackage(v3, selection, "local-key") }
        }
        assertThrows(SecurityException::class.java) { decodeMobilePackage(v3, login, "other-key") }
        assertThrows(SecurityException::class.java) { decodeMobilePackage(v3.replace("\"login\"", "\"secret\""), login, "local-key") }
        assertThrows(SecurityException::class.java) { decodeMobilePackage(v3.replace("\"work\"", "false"), login, "local-key") }
        assertThrows(SecurityException::class.java) { decodeMobilePackage("$v3{}", login, "local-key") }
    }

    @Test
    fun `release_response fixture round-trips all required fields`() {
        val body = load("contracts/release_response.json")
        val response = json.decodeFromString<ReleaseResponse>(body)

        assertEquals("universal-auth:secure-release:v2", response.protocol)
        assertEquals("cred-123", response.credentialId)
        assertEquals("hash-abc", response.packageHash)
        assertEquals("pixel-key-1", response.pixelVaultKeyId)
        assertEquals("e30", response.pixelEphemeralPublic)
        assertEquals("nonce123", response.transferNonce)
        assertEquals("encDek123", response.encryptedDek)

        val encoded = json.encodeToString(response)
        assertTrue("protocol", encoded.contains("\"protocol\":\"universal-auth:secure-release:v2\""))
        assertTrue("credential_id", encoded.contains("\"credential_id\":\"cred-123\""))
        assertTrue("package_hash", encoded.contains("\"package_hash\":\"hash-abc\""))
        assertTrue("pixel_vault_key_id", encoded.contains("\"pixel_vault_key_id\":\"pixel-key-1\""))
        assertTrue("pixel_ephemeral_public_key", encoded.contains("\"pixel_ephemeral_public_key\":\"e30\""))
        assertTrue("transfer_nonce", encoded.contains("\"transfer_nonce\":\"nonce123\""))
        assertTrue("encrypted_dek", encoded.contains("\"encrypted_dek\":\"encDek123\""))
    }

    @Test
    fun `missing protocol fixture fails to decode`() {
        val body = load("contracts/failure_cases/missing_protocol.json")
        try {
            json.decodeFromString<ReleaseResponse>(body)
            fail("expected decoding to fail without protocol")
        } catch (_: SerializationException) {
            // expected
        }
    }

    @Test
    fun `api_error fixture decodes with all fields`() {
        val body = load("contracts/api_error.json")
        val err = json.decodeFromString<ApiError>(body)

        assertEquals("UA-BROKER-003", err.code)
        assertEquals("broker.attach_release_response", err.stage)
        assertEquals("Broker rejected the secure release response.", err.message)
        assertEquals("trace-7fe91c", err.traceId)
        assertEquals("req-abc123", err.requestId)
        assertFalse(err.retryable)
        assertEquals("Check the secure release response.", err.action)

        val op = err.toOperationError()
        assertEquals("UA-BROKER-003", op.code)
        assertEquals("trace-7fe91c", op.traceId)
        assertEquals("req-abc123", op.requestId)
    }

    @Test
    fun `malformed server body does not decode as ApiError`() {
        val body = load("contracts/failure_cases/malformed_api_error.json")
        try {
            json.decodeFromString<ApiError>(body)
            fail("expected malformed body to fail")
        } catch (_: SerializationException) {
            // expected
        }
    }

    @Test
    fun `broker_request fixture preserves trace and request ids`() {
        val body = load("contracts/broker_request.json")
        val request = json.decodeFromString<AuthRequest>(body)

        assertEquals("req-abc123", request.id)
        assertEquals("trace-7fe91c", request.traceId)
        assertEquals("pending", request.status)
    }
}
