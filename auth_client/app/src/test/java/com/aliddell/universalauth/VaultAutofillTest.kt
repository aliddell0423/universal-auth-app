package com.aliddell.universalauth

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VaultAutofillTest {
    @Test fun requiresBravePackageAndCurrentSigner() {
        assertTrue(verifiedBrowser(BRAVE_PACKAGE, listOf(BRAVE_CERT)))
        assertFalse(verifiedBrowser("com.example.other", listOf(BRAVE_CERT)))
        assertFalse(verifiedBrowser(BRAVE_PACKAGE, listOf("wrong")))
        assertFalse(verifiedBrowser(BRAVE_PACKAGE, listOf(BRAVE_CERT, "other")))
    }

    @Test fun onlyMatchesHttpsAndTheSameHost() {
        val site = "https://signin.example.com"
        assertEquals(site, autofillSite("https", "SIGNIN.example.com"))
        assertTrue(matchesAutofillSite(site, site))
        assertFalse(matchesAutofillSite("http://signin.example.com", site))
        assertFalse(matchesAutofillSite("https://example.com", site))
        assertFalse(matchesAutofillSite("https://signin.example.com.evil.example", site))
        assertFalse(matchesAutofillSite("$site:8443", site))
        assertFalse(matchesAutofillSite("https://someone@signin.example.com", site))
        assertNull(autofillSite("https", "signin.example.com:8443"))
        assertNull(autofillSite(null, "signin.example.com"))
    }

    @Test fun onlyClassifiesLoginFields() {
        assertEquals(LoginField.PASSWORD, loginField("password", setOf("current-password"), null, null))
        assertEquals(LoginField.USERNAME, loginField("email", setOf("username"), null, null))
        assertNull(loginField("password", setOf("new-password"), null, null))
        assertNull(loginField("password", emptySet(), "CONFIRMATION_PASSWORD", null))
        assertNull(loginField("text", setOf("one-time-code"), null, "username"))
        assertNull(loginField("hidden", setOf("username"), null, "username"))
    }
}
