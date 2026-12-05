package com.aliddell.universalauth.vault

import android.net.Uri
import android.os.Bundle
import android.view.WindowManager
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import androidx.activity.OnBackPressedCallback
import com.aliddell.universalauth.isBundledVaultUrl
import com.getcapacitor.BridgeActivity
import com.getcapacitor.BridgeWebViewClient
import java.io.ByteArrayInputStream

class VaultActivity : BridgeActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        registerPlugin(VaultPlugin::class.java)
        super.onCreate(savedInstanceState)
        bridge.registerPlugin(DisabledHttp::class.java)
        bridge.registerPlugin(DisabledCookies::class.java)
        bridge.registerPlugin(DisabledWebView::class.java)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        WebView.setWebContentsDebuggingEnabled(false)
        bridge.webView.settings.apply {
            allowFileAccess = false
            allowContentAccess = false
            mixedContentMode = android.webkit.WebSettings.MIXED_CONTENT_NEVER_ALLOW
            javaScriptCanOpenWindowsAutomatically = false
            setSupportMultipleWindows(false)
        }
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                bridge.webView.evaluateJavascript(
                    "(() => { const d = document.querySelector('dialog[open]'); if (!d) return false; " +
                        "d.dispatchEvent(new Event('cancel', {bubbles:true,cancelable:true})); return true; })()"
                ) { handled ->
                    if (handled != "true") {
                        if (bridge.webView.canGoBack()) bridge.webView.goBack() else finish()
                    }
                }
            }
        })
        bridge.webView.webViewClient = object : BridgeWebViewClient(bridge) {
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean =
                !isLocal(request.url) || super.shouldOverrideUrlLoading(view, request)

            @Suppress("DEPRECATION")
            override fun shouldOverrideUrlLoading(view: WebView, url: String): Boolean =
                !isLocal(Uri.parse(url)) || super.shouldOverrideUrlLoading(view, url)

            override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? {
                if (!isLocal(request.url)) return WebResourceResponse(
                    "text/plain", "UTF-8", 403, "Forbidden", emptyMap(), ByteArrayInputStream(ByteArray(0))
                )
                return super.shouldInterceptRequest(view, request)
            }
        }
    }

    @com.getcapacitor.annotation.CapacitorPlugin(name = "CapacitorHttp")
    class DisabledHttp : com.getcapacitor.Plugin()

    @com.getcapacitor.annotation.CapacitorPlugin(name = "CapacitorCookies")
    class DisabledCookies : com.getcapacitor.Plugin()

    @com.getcapacitor.annotation.CapacitorPlugin(name = "WebView")
    class DisabledWebView : com.getcapacitor.Plugin()

    companion object {
        internal fun isLocal(uri: Uri): Boolean = isBundledVaultUrl(uri.toString())
    }
}
