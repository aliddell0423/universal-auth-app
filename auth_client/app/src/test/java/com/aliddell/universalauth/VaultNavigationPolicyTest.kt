package com.aliddell.universalauth

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VaultNavigationPolicyTest {
    @Test
    fun `bundled pages and assets are allowed`() {
        listOf("https://localhost", "https://localhost/", "https://localhost/index.html#entry",
            "https://localhost:443/assets/index-abc123.js", "https://localhost/assets/index-123.css")
            .forEach { assertTrue(it, isBundledVaultUrl(it)) }
    }

    @Test
    fun `remote origins proxies file content and traversal are refused`() {
        listOf("https://example.com/", "http://localhost/", "https://localhost:8080/",
            "https://localhost@example.com/", "https://user@localhost/", "file:///index.html",
            "content://localhost/file", "javascript:alert(1)", "about:blank",
            "https://localhost/_capacitor_http_interceptor_?u=https://example.com",
            "https://localhost//_capacitor_http_interceptor_?u=https://example.com",
            "https://localhost/_capacitor_file_/private", "https://localhost/_capacitor_content_/private",
            "https://localhost/%5fcapacitor_http_interceptor_?u=https://example.com",
            "https://localhost/assets/../private", "https://localhost/assets/%2e%2e/private",
            "https://localhost/assets/%5cprivate", "https://localhost/assets/a/b.js")
            .forEach { assertFalse(it, isBundledVaultUrl(it)) }
    }
}
