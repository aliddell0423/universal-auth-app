@file:OptIn(ExperimentalMaterial3Api::class)
package com.aliddell.universalauth

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Intent
import android.os.Bundle
import android.os.PersistableBundle
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.aliddell.universalauth.crypto.ApprovalKeyManager
import com.aliddell.universalauth.crypto.KeyManagerException
import com.aliddell.universalauth.crypto.VaultKeyManager
import com.aliddell.universalauth.crypto.buildSigningPayload
import com.aliddell.universalauth.data.AuthRequest
import com.aliddell.universalauth.data.DefaultAuthRepository
import com.aliddell.universalauth.data.PushInstallationStore
import com.aliddell.universalauth.data.ReleaseStage
import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.util.Log
import androidx.core.app.ActivityCompat
import androidx.lifecycle.lifecycleScope
import com.google.firebase.messaging.FirebaseMessaging
import java.util.Base64
import kotlin.coroutines.resume
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine

class MainActivity : FragmentActivity() {

    companion object {
        const val EXTRA_APPROVE_REQUEST_ID = "com.aliddell.universalauth.extra.APPROVE_REQUEST_ID"
    }

    private val authViewModel: AuthViewModel by viewModels {
        AuthViewModel.Factory(DefaultAuthRepository(), PushInstallationStore(applicationContext))
    }

    private val keyManager = ApprovalKeyManager()
    private val vaultKeyManager = VaultKeyManager()
    private var pendingBiometricRequest: AuthRequest? = null
    private var approvalFromNotification = false
    private var autoApproveJob: Job? = null
    private val mobileVault by lazy { MobileVault(this) }

    // BiometricPrompt shares its callback per activity. Rebind it when an approval starts,
    // rather than keeping a prompt whose callback could have been replaced by MobileVault.
    private fun approvalPrompt(): BiometricPrompt =
        BiometricPrompt(this, ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    val request = pendingBiometricRequest
                    if (request != null) {
                        try {
                            if (request.kind == "credential_release") {
                                val release = request.releaseRequest
                                    ?: throw KeyManagerException("No release request attached")
                                authViewModel.performRelease(request, release) { error ->
                                    if (error.isNotEmpty()) {
                                        Toast.makeText(
                                            this@MainActivity,
                                            "Secure release failed: $error",
                                            Toast.LENGTH_LONG
                                        ).show()
                                    } else if (approvalFromNotification) {
                                        finish()
                                    }
                                }
                            } else {
                                val signature = result.cryptoObject?.signature
                                    ?: throw KeyManagerException("Biometric result did not contain a signature")
                                val payload = buildSigningPayload(request, "approved")
                                signature.update(payload)
                                val signed = signature.sign()
                                val sigBase64 = Base64.getEncoder().encodeToString(signed)
                                authViewModel.submitSignedApproval(
                                    request.id,
                                    keyManager.deviceId(),
                                    sigBase64
                                ) { success -> if (success && approvalFromNotification) finish() }
                            }
                        } catch (e: Exception) {
                            Toast.makeText(
                                this@MainActivity,
                                "Signing failed: ${e.message}",
                                Toast.LENGTH_LONG
                            ).show()
                        } finally {
                            pendingBiometricRequest = null
                        }
                    }
                }

                override fun onAuthenticationFailed() {
                    super.onAuthenticationFailed()
                    // Do not clear the pending request; the system prompt may continue.
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    super.onAuthenticationError(errorCode, errString)
                    pendingBiometricRequest = null
                    if (errorCode != BiometricPrompt.ERROR_USER_CANCELED &&
                        errorCode != BiometricPrompt.ERROR_CANCELED
                    ) {
                        Toast.makeText(
                            this@MainActivity,
                            "Biometric error: $errString",
                            Toast.LENGTH_LONG
                        ).show()
                    }
                }
            })

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleApprovalIntent(intent)
    }

    // A notification tap carries the broker request_id. The request list is
    // refreshed and, as soon as the matching pending request is known, the
    // biometric prompt is shown directly -- skipping the Approve button.
    private fun handleApprovalIntent(intent: Intent) {
        val requestId = intent.getStringExtra(EXTRA_APPROVE_REQUEST_ID) ?: return
        intent.removeExtra(EXTRA_APPROVE_REQUEST_ID)
        autoApprove(requestId)
    }

    private fun autoApprove(requestId: String) {
        if (pendingBiometricRequest != null) return
        approvalFromNotification = true
        autoApproveJob?.cancel()
        autoApproveJob = lifecycleScope.launch {
            var request: AuthRequest? = null
            var reachable = false
            // The release payload is attached to the request moments after
            // creation, so a fast notification tap can see the request before
            // the attach lands. Retry briefly before giving up.
            repeat(4) { attempt ->
                if (attempt > 0) delay(750)
                val requests = suspendCancellableCoroutine<List<AuthRequest>?> { cont ->
                    authViewModel.refresh { list -> if (cont.isActive) cont.resume(list) }
                }
                if (requests == null) return@repeat
                reachable = true
                request = requests.find { it.id == requestId }
                if (request != null &&
                    (request!!.kind != "credential_release" || request!!.releaseRequest != null)
                ) {
                    finishAutoApprove(request, reachable)
                    return@launch
                }
            }
            finishAutoApprove(request, reachable)
        }
    }

    private suspend fun finishAutoApprove(request: AuthRequest?, reachable: Boolean) {
        when {
            !reachable -> Toast.makeText(
                this@MainActivity,
                "Cannot reach the broker to load the request.",
                Toast.LENGTH_LONG
            ).show()
            request == null -> Toast.makeText(
                this@MainActivity,
                "That request is no longer pending.",
                Toast.LENGTH_LONG
            ).show()
            else -> {
                // Device registration completes asynchronously; wait for it
                // before prompting so the approval key is definitely trusted.
                authViewModel.uiState.collect { state ->
                    if (state.deviceRegistered) {
                        autoApproveJob?.cancel()
                        onApprove(request)
                    }
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleApprovalIntent(intent)

        try {
            val needed = mutableListOf<String>()
            if (
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                ContextCompat.checkSelfPermission(
                    this,
                    Manifest.permission.POST_NOTIFICATIONS
                ) != PackageManager.PERMISSION_GRANTED
            ) {
                needed.add(Manifest.permission.POST_NOTIFICATIONS)
            }
            if (
                Build.VERSION.SDK_INT >= 37 &&
                ContextCompat.checkSelfPermission(
                    this,
                    "android.permission.ACCESS_LOCAL_NETWORK"
                ) != PackageManager.PERMISSION_GRANTED
            ) {
                needed.add("android.permission.ACCESS_LOCAL_NETWORK")
            }
            if (needed.isNotEmpty()) {
                ActivityCompat.requestPermissions(this, needed.toTypedArray(), 1001)
            }

            keyManager.ensureKey()
            val (vaultKeyId, vaultPublic) = if (vaultKeyManager.isSupported()) {
                val pair = vaultKeyManager.ensureKey()
                vaultKeyManager.keyId() to vaultKeyManager.publicKeyEncoded()
            } else {
                "" to ""
            }
            authViewModel.registerDevice(
                keyManager.deviceId(),
                "Pixel 10",
                "ECDSA_P256_SHA256",
                keyManager.publicKeyEncoded(),
                vaultKeyId,
                if (vaultKeyManager.isSupported()) "ECDH_P256_HKDF_SHA256" else "",
                vaultPublic
            )
        } catch (e: KeyManagerException) {
            Toast.makeText(
                this,
                e.message ?: "Approval key is not available",
                Toast.LENGTH_LONG
            ).show()
        }

        setContent {
            val state = authViewModel.uiState.collectAsState()
            var showingVault by remember { mutableStateOf(false) }
            if (showingVault) {
                SavedLoginsScreen(mobileVault, ::copyCredentialField) { showingVault = false }
            } else {
                PendingRequestsScreen(
                    state = state.value,
                    onRefresh = { authViewModel.refresh() },
                    onApprove = { request -> onApprove(request) },
                    onDeny = { request -> authViewModel.decide(request.id, false) },
                    onOpenVault = { if (pendingBiometricRequest == null) openVault { showingVault = true } }
                )
            }
        }
    }

    private fun openVault(onFallback: () -> Unit) {
        val activityClass = runCatching {
            Class.forName("com.aliddell.universalauth.vault.VaultActivity")
        }.getOrNull()
        if (activityClass != null) {
            startActivity(Intent(this, activityClass))
        } else {
            onFallback()
        }
    }

    private fun onApprove(request: AuthRequest) {
        if (pendingBiometricRequest != null) return

        if (!authViewModel.uiState.value.deviceRegistered) {
            Toast.makeText(this, "Device is not registered for signed approval", Toast.LENGTH_LONG).show()
            return
        }

        val canAuth = BiometricManager.from(this)
            .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        if (canAuth != BiometricManager.BIOMETRIC_SUCCESS) {
            val message = when (canAuth) {
                BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE ->
                    "No strong biometric hardware is available."
                BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE ->
                    "Strong biometric hardware is temporarily unavailable."
                BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED ->
                    "No strong biometric is enrolled on this device."
                else ->
                    "Strong biometric authentication is not available."
            }
            Toast.makeText(this, message, Toast.LENGTH_LONG).show()
            return
        }

        if (request.kind == "credential_release") {
            if (request.releaseRequest == null) {
                Toast.makeText(this, "No secure release data", Toast.LENGTH_LONG).show()
                return
            }
            if (authViewModel.uiState.value.trustedDesktop == null) {
                Toast.makeText(this, "No trusted desktop registered", Toast.LENGTH_LONG).show()
                return
            }
            authViewModel.setReleaseStage(ReleaseStage.WAITING_FOR_BIOMETRIC)
            pendingBiometricRequest = request
            val promptInfo = BiometricPrompt.PromptInfo.Builder()
                .setTitle("Release credential")
                .setSubtitle("${request.source} / ${request.resource}")
                .setDescription("Authenticate to release the requested credential")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setConfirmationRequired(true)
                .setNegativeButtonText("Cancel")
                .build()
            approvalPrompt().authenticate(promptInfo)
        } else {
            try {
                val signature = keyManager.createSignature()
                pendingBiometricRequest = request
                val isVaultWrite = request.kind == "vault_write"
                val promptInfo = BiometricPrompt.PromptInfo.Builder()
                    .setTitle(if (isVaultWrite) "Change saved login" else "Approve authentication request")
                    .setSubtitle(if (isVaultWrite) request.resource else "${request.source} / ${request.resource}")
                    .setDescription(if (isVaultWrite) request.message else "Authenticate to approve this request")
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .setConfirmationRequired(true)
                    .setNegativeButtonText("Cancel")
                    .build()
                approvalPrompt().authenticate(promptInfo, BiometricPrompt.CryptoObject(signature))
            } catch (e: KeyManagerException) {
                pendingBiometricRequest = null
                Toast.makeText(
                    this,
                    e.message ?: "Approval key is not available",
                    Toast.LENGTH_LONG
                ).show()
            }
        }
    }
    private fun copyCredentialField(value: String, label: String) {
        val clipboard = getSystemService(ClipboardManager::class.java)
        val clip = ClipData.newPlainText("Saved login", value)
        clip.description.extras = PersistableBundle().apply {
            putBoolean(
                if (Build.VERSION.SDK_INT >= 33) ClipDescription.EXTRA_IS_SENSITIVE else "android.content.extra.IS_SENSITIVE",
                true
            )
        }
        clipboard.setPrimaryClip(clip)
        if (Build.VERSION.SDK_INT < 33) Toast.makeText(this, "$label copied", Toast.LENGTH_SHORT).show()
    }
}

@Composable
private fun SavedLoginsScreen(vault: MobileVault, onCopy: (String, String) -> Unit, onBack: () -> Unit) {
    var logins by remember { mutableStateOf<List<MobileLogin>?>(null) }
    var query by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val search = query.trim()
    val matches = logins.orEmpty().filter {
        it.resource.contains(search, ignoreCase = true) || it.account.contains(search, ignoreCase = true)
    }

    fun load() {
        if (busy) return
        busy = true
        error = null
        logins = null
        vault.list { result ->
            busy = false
            result.onSuccess { logins = it }
                .onFailure { error = it.message ?: "Could not load saved logins." }
        }
    }

    fun copy(login: MobileLogin, username: Boolean) {
        if (busy) return
        busy = true
        error = null
        val field = if (username) "Username" else "Password"
        vault.unlock(login, "Copy ${field.lowercase()}") { result ->
            busy = false
            result.onSuccess { credential ->
                onCopy(if (username) credential.username else credential.password, field)
            }.onFailure { error = it.message ?: "Could not unlock this saved login." }
        }
    }

    BackHandler { if (!busy) onBack() }
    Scaffold(topBar = {
        TopAppBar(title = { Text("Saved logins") }, navigationIcon = {
            TextButton(onClick = onBack, enabled = !busy) { Text("Back") }
        })
    }) { padding ->
        Column(Modifier.padding(padding).padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { load() }, enabled = !busy) {
                Text(if (logins == null) "Unlock login list" else "Refresh logins")
            }
            if (busy) CircularProgressIndicator()
            error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            if (logins != null) {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    label = { Text("Search site or account") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                if (matches.isEmpty()) Text(if (search.isEmpty()) "No saved logins" else "No matching logins")
                LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(matches, key = { it.id }) { login ->
                        Card(Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(12.dp)) {
                                Text(login.resource, style = MaterialTheme.typography.titleMedium)
                                if (login.account.isNotEmpty()) Text(login.account)
                                TextButton(onClick = { copy(login, true) }, enabled = !busy) { Text("Copy username") }
                                TextButton(onClick = { copy(login, false) }, enabled = !busy) { Text("Copy password") }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun PendingRequestsScreen(
    state: AuthViewModel.UiState,
    onRefresh: () -> Unit,
    onApprove: (AuthRequest) -> Unit,
    onDeny: (AuthRequest) -> Unit,
    onOpenVault: () -> Unit
) {
    Scaffold(
        topBar = { TopAppBar(title = { Text("Universal Auth") }) }
    ) { padding ->
        Column(
            modifier = Modifier
                .padding(padding)
                .padding(16.dp)
        ) {
            Text("Broker: ${BuildConfig.BROKER_BASE_URL.removePrefix("http://").removePrefix("https://")}")
            Text("Status: ${state.status}")
            if (!state.deviceRegistered) {
                Text("Device not registered", color = MaterialTheme.colorScheme.error)
            }
            Spacer(modifier = Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = onRefresh) { Text("Refresh") }
                Button(onClick = onOpenVault) { Text("Open vault") }
            }
            Spacer(modifier = Modifier.height(8.dp))
            state.error?.let { Text("Error: $it", color = MaterialTheme.colorScheme.error) }
            if (state.loading) CircularProgressIndicator()
            if (!state.loading && state.requests.isEmpty()) Text("No pending requests")
            if (state.releaseStage != ReleaseStage.IDLE) {
                Text("Stage: ${state.releaseStage}")
            }
            state.releaseError?.let { err ->
                Text("${err.code}", color = MaterialTheme.colorScheme.error)
                Text("${err.stage}")
                Text(err.message, color = MaterialTheme.colorScheme.error)
                Text("Request: ${err.requestId ?: "-"}")
                Text("Trace: ${err.traceId ?: "-"}")
                if (err.action.isNotEmpty()) {
                    Text("Action: ${err.action}")
                }
            }
            LazyColumn(contentPadding = PaddingValues(vertical = 8.dp)) {
                items(state.requests) { request ->
                    RequestCard(
                        request = request,
                        onApprove = { onApprove(request) },
                        onDeny = { onDeny(request) },
                        approveEnabled = state.deviceRegistered
                    )
                }
            }
        }
    }
}

@Composable
fun RequestCard(
    request: AuthRequest,
    onApprove: () -> Unit,
    onDeny: () -> Unit,
    approveEnabled: Boolean
) {
    Card(modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp)) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(request.source, style = MaterialTheme.typography.titleMedium)
            Text("${request.kind} - ${request.resource}")
            Text(request.message)
            Text("Created: ${request.createdAt}")
            Spacer(modifier = Modifier.height(8.dp))
            Row(
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Button(onClick = onDeny) { Text("Deny") }
                Button(onClick = onApprove, enabled = approveEnabled) { Text("Approve") }
            }
        }
    }
}
