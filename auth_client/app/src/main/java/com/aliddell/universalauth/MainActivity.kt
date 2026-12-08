package com.aliddell.universalauth

import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import androidx.activity.viewModels
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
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
import androidx.core.app.ActivityCompat
import androidx.lifecycle.lifecycleScope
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
    private var autoApproveJob: Job? = null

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
                                    }
                                    finish()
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
                                ) { success ->
                                    if (!success) Toast.makeText(this@MainActivity, "Approval failed. Refresh and retry.", Toast.LENGTH_LONG).show()
                                    finish()
                                }
                            }
                        } catch (e: Exception) {
                            Toast.makeText(
                                this@MainActivity,
                                "Signing failed: ${e.message}",
                                Toast.LENGTH_LONG
                            ).show()
                            finish()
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
                    finish()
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
        val requestId = intent.getStringExtra(EXTRA_APPROVE_REQUEST_ID)
        if (requestId.isNullOrEmpty()) {
            openVault()
            finish()
            return
        }
        intent.removeExtra(EXTRA_APPROVE_REQUEST_ID)
        autoApprove(requestId)
    }

    private fun autoApprove(requestId: String) {
        if (pendingBiometricRequest != null) return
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
            !reachable -> {
                Toast.makeText(
                    this@MainActivity,
                    "Cannot reach the broker to load the request.",
                    Toast.LENGTH_LONG
                ).show()
                finish()
            }
            request == null -> {
                Toast.makeText(
                    this@MainActivity,
                    "That request is no longer pending.",
                    Toast.LENGTH_LONG
                ).show()
                finish()
            }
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
        if (intent.getStringExtra(EXTRA_APPROVE_REQUEST_ID).isNullOrEmpty()) {
            openVault()
            finish()
            return
        }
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
            finish()
        }
    }

    private fun openVault() {
        val activityClass = runCatching {
            Class.forName("com.aliddell.universalauth.vault.VaultActivity")
        }.getOrNull()
        if (activityClass != null) {
            startActivity(Intent(this, activityClass))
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
            finish()
            return
        }

        if (request.kind == "credential_release") {
            if (request.releaseRequest == null) {
                Toast.makeText(this, "No secure release data", Toast.LENGTH_LONG).show()
                finish()
                return
            }
            if (authViewModel.uiState.value.trustedDesktop == null) {
                Toast.makeText(this, "No trusted desktop registered", Toast.LENGTH_LONG).show()
                finish()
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
                finish()
            }
        }
    }
}
