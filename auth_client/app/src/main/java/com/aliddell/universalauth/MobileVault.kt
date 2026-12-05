package com.aliddell.universalauth

import androidx.annotation.MainThread
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import com.aliddell.universalauth.crypto.ApprovalKeyManager
import com.aliddell.universalauth.crypto.SecureRelease
import com.aliddell.universalauth.crypto.VaultKeyManager
import com.aliddell.universalauth.data.ALLOWED_KINDS
import com.aliddell.universalauth.data.MobileVaultRepository
import java.security.Signature
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext

data class MobileLogin(val id: String, val resource: String, val account: String)

data class MobileEntry(
    val id: String,
    val kind: String,
    val resource: String,
    val account: String,
    val createdAt: String = "",
    val updatedAt: String = ""
)

/** Use one instance per activity, from the main thread. Results are delivered on the main
 * thread and are discarded if the activity is destroyed. Keep plaintext only as long as needed.
 */
class MobileVault(private val activity: FragmentActivity) {
    private val repository by lazy { MobileVaultRepository() }
    private val approvalKey by lazy { ApprovalKeyManager() }
    private val vaultKey by lazy { VaultKeyManager() }
    private var busy = false
    private var job: kotlinx.coroutines.Job? = null

    @MainThread
    fun cancel() {
        job?.cancel()
    }

    @MainThread
    fun list(resource: String? = null, onResult: (Result<List<MobileLogin>>) -> Unit) = runOperation(onResult) {
        val repo = repository
        val headers = sign("View saved logins", resource, repo.listUrl(resource), repo)
        withContext(Dispatchers.IO) { repo.list(headers) }
    }

    @MainThread
    fun listEntries(
        kinds: List<String>,
        resource: String? = null,
        onResult: (Result<List<MobileEntry>>) -> Unit
    ) = runOperation(onResult) {
        require(kinds.isNotEmpty() && kinds.all { it in ALLOWED_KINDS }) {
            "Unsupported credential kind."
        }
        val repo = repository
        val headers = sign("View vault entries", resource, repo.listUrl(resource, kinds), repo)
        withContext(Dispatchers.IO) { repo.listEntries(headers) }
    }

    @MainThread
    fun unlock(
        login: MobileLogin,
        action: String,
        onResult: (Result<SecureRelease.PlaintextCredential>) -> Unit
    ) = runOperation(onResult) {
        val repo = repository
        val keyId = vaultKey.keyId()
        val subtitle = if (login.account.isEmpty()) login.resource else "${login.resource} · ${login.account}"
        val headers = sign("Authorize vault access", subtitle, repo.credentialUrl(login.id), repo)
        val pkg = withContext(Dispatchers.IO) { repo.credential(headers, login, keyId) }

        // The per-use signing CryptoObject is not relied on to authorize time-bound ECDH.
        // No network after this prompt: use the authenticated key immediately or fail closed.
        authenticate(action, subtitle, null)
        requireForeground()
        try {
            SecureRelease.unlockCredential(pkg, vaultKey::createKeyAgreement)
        } catch (_: Exception) {
            throw SecurityException("Could not unlock this saved login.")
        }
    }

    @MainThread
    fun unlockFields(
        entry: MobileEntry,
        action: String,
        onResult: (Result<Map<String, String>>) -> Unit
    ) = runOperation(onResult) {
        require(entry.kind in ALLOWED_KINDS) { "Unsupported credential kind." }
        val repo = repository
        val keyId = vaultKey.keyId()
        val subtitle = if (entry.account.isEmpty()) entry.resource else "${entry.resource} · ${entry.account}"
        val headers = sign("Authorize vault access", subtitle, repo.credentialUrl(entry.id), repo)
        val pkg = withContext(Dispatchers.IO) { repo.entryPackage(headers, entry, keyId) }

        authenticate(action, subtitle, null)
        requireForeground()
        try {
            SecureRelease.unlockFields(pkg, vaultKey::createKeyAgreement)
        } catch (_: Exception) {
            throw SecurityException("Could not unlock this vault entry.")
        }
    }

    private suspend fun sign(
        title: String,
        subtitle: String?,
        url: okhttp3.HttpUrl,
        repo: MobileVaultRepository
    ): okhttp3.Request {
        val deviceId = approvalKey.deviceId()
        val result = authenticate(title, subtitle, approvalKey.createSignature())
        val signature = result.cryptoObject?.signature ?: throw SecurityException("Missing biometric signature.")
        return repo.signedRequest(url, deviceId, signature)
    }

    private fun <T> runOperation(onResult: (Result<T>) -> Unit, operation: suspend () -> T) {
        if (busy) {
            onResult(Result.failure(IllegalStateException("A vault operation is already in progress.")))
            return
        }
        if (activity.isDestroyed) return
        busy = true
        job = activity.lifecycleScope.launch {
            val result = try {
                requireForeground()
                val value = operation()
                requireForeground()
                Result.success(value)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Result.failure(e)
            } finally {
                busy = false
                job = null
            }
            if (!activity.isFinishing && !activity.isDestroyed) onResult(result)
        }
    }

    private fun requireForeground() {
        check(!activity.isFinishing && activity.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) {
            "Open the app to access the vault."
        }
    }

    private suspend fun authenticate(
        title: String,
        subtitle: String?,
        signature: Signature?
    ): BiometricPrompt.AuthenticationResult = suspendCancellableCoroutine { continuation ->
        requireForeground()
        val strong = BiometricManager.Authenticators.BIOMETRIC_STRONG
        check(BiometricManager.from(activity).canAuthenticate(strong) == BiometricManager.BIOMETRIC_SUCCESS) {
            "Strong biometric authentication is unavailable."
        }
        val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (continuation.isActive) continuation.resume(result)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (continuation.isActive) continuation.resumeWithException(IllegalStateException(errString.toString()))
                }
            })
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .apply { subtitle?.let { setSubtitle(it) } }
            .setAllowedAuthenticators(strong)
            .setConfirmationRequired(true)
            .setNegativeButtonText("Cancel")
            .build()
        continuation.invokeOnCancellation {
            activity.runOnUiThread { prompt.cancelAuthentication() }
        }
        if (signature == null) prompt.authenticate(info)
        else prompt.authenticate(info, BiometricPrompt.CryptoObject(signature))
    }
}
