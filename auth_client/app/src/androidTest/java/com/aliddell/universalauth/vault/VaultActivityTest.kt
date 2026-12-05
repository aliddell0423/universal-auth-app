package com.aliddell.universalauth.vault

import android.view.WindowManager
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class VaultActivityTest {
    @Test
    fun bundledVaultBootsWithNativeReadOnlyBridge() {
        ActivityScenario.launch(VaultActivity::class.java).use { scenario ->
            awaitScript(scenario, "document.querySelector('h1')?.textContent", "All items")
            scenario.onActivity { activity ->
                assertTrue(activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0)
                assertTrue(!activity.bridge.webView.settings.allowFileAccess)
                assertTrue(!activity.bridge.webView.settings.allowContentAccess)
                activity.bridge.webView.evaluateJavascript(
                    "window.Capacitor.Plugins.Vault.status().then(r=>document.body.dataset.nativeStatus=JSON.stringify(r))",
                    null
                )
            }
            awaitScript(scenario, "document.body.dataset.nativeStatus", "nativeCopy")
            assertEquals("false", script(scenario, "String(JSON.parse(document.body.dataset.nativeStatus).manage)"))
            scenario.moveToState(Lifecycle.State.CREATED)
            scenario.moveToState(Lifecycle.State.RESUMED)
            awaitScript(scenario, "document.body.textContent", "Load my vault")
        }
    }

    private fun awaitScript(scenario: ActivityScenario<VaultActivity>, expression: String, expected: String) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15)
        while (System.nanoTime() < deadline) {
            if (script(scenario, expression).contains(expected)) return
            Thread.sleep(100)
        }
        throw AssertionError("Bundled vault did not reach the expected state.")
    }

    private fun script(scenario: ActivityScenario<VaultActivity>, expression: String): String {
        val ready = CountDownLatch(1)
        var value = ""
        scenario.onActivity { activity ->
            activity.bridge.webView.evaluateJavascript(expression) { result ->
                value = result.orEmpty().trim('"')
                ready.countDown()
            }
        }
        check(ready.await(5, TimeUnit.SECONDS)) { "Renderer did not respond." }
        return value
    }
}
