package com.aliddell.universalauth

import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.service.autofill.Dataset
import android.view.WindowManager
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import androidx.activity.compose.setContent
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity

class VaultAutofillActivity : FragmentActivity() {
    @Suppress("DEPRECATION")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setResult(RESULT_CANCELED)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val target = if (Build.VERSION.SDK_INT >= 31 && savedInstanceState == null) {
            runCatching {
                val expected = intent.action?.let(AutofillRequests::take)
                val structure = intent.getParcelableExtra<AssistStructure>(AutofillManager.EXTRA_ASSIST_STRUCTURE)
                expected?.takeIf { structure != null && autofillTarget(this, structure) == it }
            }.getOrNull()
        } else null
        if (target == null) {
            finish()
            return
        }

        val vault = MobileVault(this)
        var logins by mutableStateOf<List<MobileLogin>>(emptyList())
        var status by mutableStateOf("Unlock to find saved logins for this site.")
        var busy by mutableStateOf(false)
        var listed by mutableStateOf(false)

        fun fill(login: MobileLogin) {
            busy = true
            status = "Approve the vault request, then confirm to fill."
            vault.unlock(login, "Fill login in Brave") { result ->
                if (isFinishing || isDestroyed) return@unlock
                busy = false
                result.onSuccess { credential ->
                    val dataset = Dataset.Builder(autofillLabel(this))
                        .setValue(target.password, AutofillValue.forText(credential.password))
                    val username = target.username?.takeIf { credential.username.isNotEmpty() }
                    username?.let { dataset.setValue(it, AutofillValue.forText(credential.username)) }
                    setResult(RESULT_OK, Intent()
                        .putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset.build())
                        .putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT_EPHEMERAL_DATASET, true))
                    if (BuildConfig.DEBUG) Log.d("VaultAutofill", "Returning authenticated dataset; username field included=${username != null}")
                    finish()
                }.onFailure {
                    if (BuildConfig.DEBUG) Log.d("VaultAutofill", "Fill did not reach Android handoff")
                    status = "Fill was not completed. Retry or use Copy in Universal Auth."
                }
            }
        }

        setContent {
            MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
                Surface(Modifier.fillMaxSize()) {
                    Column(Modifier.safeDrawingPadding().padding(24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text("Autofill in Brave", style = MaterialTheme.typography.headlineSmall)
                        Text(target.site, style = MaterialTheme.typography.titleMedium)
                        Text("Use Copy for sites with a custom port.", color = MaterialTheme.colorScheme.onSurfaceVariant)
                        if (target.username == null) Text("Brave exposed only a password field. Enter the username separately.")
                        Text(status)
                        if (!listed) Button(enabled = !busy, onClick = {
                            busy = true
                            vault.list(target.site) { result ->
                                if (isFinishing || isDestroyed) return@list
                                busy = false
                                result.onSuccess { all ->
                                    listed = true
                                    logins = all.filter { matchesAutofillSite(it.resource, target.site) }
                                    status = when (logins.size) {
                                        0 -> "No saved login matches this site."
                                        1 -> "One saved login matches this site."
                                        else -> "Choose an account to fill."
                                    }
                                }.onFailure { status = "Could not load saved logins. Try again or use Copy in Universal Auth." }
                            }
                        }) { Text("Find saved logins") }
                        TextButton(onClick = { finish() }) { Text("Cancel") }
                        LazyColumn {
                            items(logins, key = { it.id }) { login ->
                                Button(enabled = !busy, onClick = { fill(login) }) {
                                    Text(login.account.takeIf { it.isNotBlank() }?.let { "Fill $it" } ?: "Fill saved login")
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
