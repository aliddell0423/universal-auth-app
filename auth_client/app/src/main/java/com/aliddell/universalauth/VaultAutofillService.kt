package com.aliddell.universalauth

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.CancellationSignal
import android.os.SystemClock
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.view.View
import android.view.autofill.AutofillId
import android.widget.RemoteViews
import java.net.URI
import java.security.MessageDigest
import java.util.Locale
import java.util.UUID

internal const val BRAVE_PACKAGE = "com.brave.browser"
internal const val BRAVE_CERT = "9c2db70513515fdbfbbc585b3edf3d7123d4dc67c94ffd306361c1d79bbf18ac"

internal fun verifiedBrowser(packageName: String, certs: List<String>) =
    packageName == BRAVE_PACKAGE && certs == listOf(BRAVE_CERT)

internal fun autofillSite(scheme: String?, domain: String?): String? {
    if (scheme != "https" || domain == null) return null
    val host = domain.lowercase(Locale.ROOT)
    if (host.length > 253 || !host.contains('.') || host.all { it.isDigit() || it == '.' }) return null
    if (host.split('.').any { !it.matches(Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")) }) return null
    return "https://$host"
}

internal fun matchesAutofillSite(resource: String, site: String): Boolean {
    val uri = runCatching { URI(resource) }.getOrNull() ?: return false
    return uri.rawUserInfo == null && uri.rawQuery == null && uri.rawFragment == null &&
        uri.rawPath in listOf("", "/") && uri.port in listOf(-1, 443) &&
        autofillSite(uri.scheme, uri.host) == site
}

internal enum class LoginField { USERNAME, PASSWORD }

internal fun loginField(type: String?, hints: Set<String>, computed: String?, name: String?): LoginField? {
    if (hints.any { it in setOf("new-password", "new-username", "one-time-code", "off") } ||
        computed in setOf("NEW_PASSWORD", "CONFIRMATION_PASSWORD", "ACCOUNT_CREATION_PASSWORD")) return null
    if (type == "password") return LoginField.PASSWORD
    if (type !in setOf("text", "email", "tel")) return null
    return if ("username" in hints || computed in setOf("USERNAME", "USERNAME_AND_EMAIL_ADDRESS") ||
        name?.lowercase(Locale.ROOT) in setOf("username", "user", "email", "login", "userid")) {
        LoginField.USERNAME
    } else null
}

internal data class AutofillTarget(val site: String, val password: AutofillId, val username: AutofillId?)

internal fun autofillTarget(context: Context, structure: AssistStructure): AutofillTarget? {
    val caller = structure.activityComponent?.packageName ?: return null
    if (caller != BRAVE_PACKAGE) return null
    val certs = runCatching {
        context.packageManager.getPackageInfo(caller, PackageManager.GET_SIGNING_CERTIFICATES)
            .signingInfo?.apkContentsSigners.orEmpty().map { signer ->
                MessageDigest.getInstance("SHA-256").digest(signer.toByteArray())
                    .joinToString("") { "%02x".format(it) }
            }
    }.getOrNull() ?: return null
    if (!verifiedBrowser(caller, certs)) return null

    data class Field(val id: AutofillId, val kind: LoginField, val focused: Boolean)
    val targets = mutableListOf<AutofillTarget>()
    val stack = ArrayDeque<AssistStructure.ViewNode>()
    repeat(structure.windowNodeCount) { stack.add(structure.getWindowNodeAt(it).rootViewNode) }
    var visited = 0
    while (stack.isNotEmpty()) {
        val node = stack.removeLast()
        if (++visited > 10_000) return null
        if (node.htmlInfo?.tag != "form") {
            repeat(node.childCount) { stack.add(node.getChildAt(it)) }
            continue
        }
        val site = autofillSite(node.webScheme, node.webDomain) ?: continue
        if (node.childCount > 1_000) return null
        var passwordFields = 0
        val fields = (0 until node.childCount).mapNotNull { index ->
            val field = node.getChildAt(index)
            val html = field.htmlInfo?.takeIf { it.tag == "input" } ?: return@mapNotNull null
            val attrs = html.attributes.orEmpty().associate { it.first to it.second }
            val type = attrs["type"]?.lowercase(Locale.ROOT)
            if (type == "password") passwordFields++
            if (!field.isEnabled || field.visibility != View.VISIBLE ||
                attrs["visibility"] == "invisible" || field.autofillType != View.AUTOFILL_TYPE_TEXT ||
                autofillSite(field.webScheme, field.webDomain) != site) return@mapNotNull null
            val hints = field.autofillHints.orEmpty().map { it.lowercase(Locale.ROOT) }.toSet()
            val kind = loginField(type, hints, attrs["computed-autofill-hints"], attrs["name"])
                ?: return@mapNotNull null
            Field(field.autofillId ?: return@mapNotNull null, kind, field.isFocused)
        }
        if (passwordFields != 1 || fields.count { it.focused } != 1) continue
        val password = fields.singleOrNull { it.kind == LoginField.PASSWORD } ?: continue
        val usernames = fields.filter { it.kind == LoginField.USERNAME }
        if (!password.focused && usernames.size != 1) continue
        val username = usernames.singleOrNull()?.id
        if (username == password.id) continue
        targets += AutofillTarget(site, password.id, username)
    }
    return targets.singleOrNull()
}

internal object AutofillRequests {
    private data class Entry(val target: AutofillTarget, val expires: Long)
    private val requests = linkedMapOf<String, Entry>()

    @Synchronized fun put(target: AutofillTarget): String {
        val now = SystemClock.elapsedRealtime()
        requests.values.removeAll { it.expires <= now }
        if (requests.size >= 32) requests.remove(requests.keys.first())
        return UUID.randomUUID().toString().also { requests[it] = Entry(target, now + 120_000) }
    }

    @Synchronized fun take(token: String): AutofillTarget? =
        requests.remove(token)?.takeIf { it.expires > SystemClock.elapsedRealtime() }?.target
}

internal fun autofillLabel(context: Context) = RemoteViews(context.packageName, android.R.layout.simple_list_item_1).apply {
    setTextViewText(android.R.id.text1, "Choose a login in Universal Auth")
}

class VaultAutofillService : AutofillService() {
    @Suppress("DEPRECATION")
    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        val target = if (Build.VERSION.SDK_INT >= 31 && !cancellationSignal.isCanceled) {
            runCatching { request.fillContexts.lastOrNull()?.structure?.let { autofillTarget(this, it) } }.getOrNull()
        } else null
        if (target == null || cancellationSignal.isCanceled) {
            callback.onSuccess(null)
            return
        }
        val intent = Intent(this, VaultAutofillActivity::class.java).setAction(AutofillRequests.put(target))
        val authentication = PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_ONE_SHOT)
        val dataset = Dataset.Builder(autofillLabel(this))
            .setValue(target.password, null)
            .setAuthentication(authentication.intentSender)
        target.username?.let { dataset.setValue(it, null) }
        callback.onSuccess(FillResponse.Builder().addDataset(dataset.build()).build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        callback.onFailure("Mobile vault access is read-only")
    }
}
