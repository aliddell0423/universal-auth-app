package com.aliddell.universalauth

import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import com.aliddell.universalauth.data.DefaultAuthRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

// Notification "Deny" action. Denial is not a secret release, so it needs no
// biometric: the broker token on this trusted device is sufficient and the
// request is rejected without opening any UI.
class DenyRequestReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val requestId = intent.getStringExtra(EXTRA_REQUEST_ID)
        if (requestId.isNullOrEmpty()) return
        val pendingResult = goAsync()
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                val result = DefaultAuthRepository().submitDenial(requestId)
                result.onFailure { Log.w(TAG, "Denial for $requestId failed: ${it.message}") }
            } finally {
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                nm.cancel(NOTIFICATION_ID)
                pendingResult.finish()
            }
        }
    }

    companion object {
        const val EXTRA_REQUEST_ID = "com.aliddell.universalauth.extra.DENY_REQUEST_ID"
        private const val TAG = "DenyRequestReceiver"
        private const val NOTIFICATION_ID = 42
    }
}
