package com.aliddell.universalauth

import android.app.Application
import android.util.Log
import com.aliddell.universalauth.crypto.ApprovalKeyManager
import com.aliddell.universalauth.crypto.VaultKeyManager
import com.aliddell.universalauth.data.DefaultAuthRepository
import com.aliddell.universalauth.data.DeviceRegistrationWithVault
import com.aliddell.universalauth.data.PushInstallationStore
import com.aliddell.universalauth.data.PushRegistration
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

// The app now launches straight into the vault, so device registration cannot
// live in MainActivity. Registration is idempotent; running it at startup keeps
// the approval key trusted even when the user never opens the approvals screen.
class UniversalAuthApp : Application() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onCreate() {
        super.onCreate()
        scope.launch { registerDevice() }
    }

    private suspend fun registerDevice() {
        try {
            val keyManager = ApprovalKeyManager()
            val vaultKeyManager = VaultKeyManager()
            keyManager.ensureKey()
            val (vaultKeyId, vaultPublic) = if (vaultKeyManager.isSupported()) {
                vaultKeyManager.ensureKey()
                vaultKeyManager.keyId() to vaultKeyManager.publicKeyEncoded()
            } else {
                "" to ""
            }
            val repository = DefaultAuthRepository()
            val result = repository.registerDevice(
                DeviceRegistrationWithVault(
                    keyManager.deviceId(),
                    "Pixel 10",
                    "ECDSA_P256_SHA256",
                    keyManager.publicKeyEncoded(),
                    vaultKeyId,
                    if (vaultKeyManager.isSupported()) "ECDH_P256_HKDF_SHA256" else "",
                    vaultPublic
                )
            )
            if (result.isFailure) {
                Log.w(TAG, "Startup device registration deferred: ${result.exceptionOrNull()?.message}")
                return
            }
            // Trust exists, so a previously deferred push registration can land.
            val store = PushInstallationStore(applicationContext)
            val installationId = store.installationId
            if (!installationId.isNullOrEmpty() && installationId != store.registeredInstallationId) {
                val push = repository.registerPushInstallation(
                    PushRegistration(device_id = keyManager.deviceId(), installation_id = installationId)
                )
                if (push.isSuccess) store.registeredInstallationId = installationId
            }
        } catch (e: Exception) {
            Log.w(TAG, "Startup device registration failed", e)
        }
    }

    private companion object {
        const val TAG = "UniversalAuthApp"
    }
}
