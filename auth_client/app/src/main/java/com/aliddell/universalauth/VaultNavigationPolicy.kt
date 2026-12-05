package com.aliddell.universalauth

import java.net.URI

internal fun isBundledVaultUrl(value: String): Boolean = try {
    val uri = URI(value)
    val path = uri.path.orEmpty()
    uri.scheme == "https" && uri.host == "localhost" && uri.port in listOf(-1, 443) &&
        uri.rawUserInfo == null && !path.contains("..") && !path.contains('\\') &&
        (path in listOf("", "/", "/index.html", "/favicon.ico") ||
            (path.startsWith("/assets/") && path.removePrefix("/assets/").let {
                it.isNotEmpty() && !it.contains('/') && it.all { char -> char.isLetterOrDigit() || char in "._-" }
            }))
} catch (_: Exception) {
    false
}
