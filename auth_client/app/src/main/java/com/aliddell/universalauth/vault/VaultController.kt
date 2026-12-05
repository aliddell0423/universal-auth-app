package com.aliddell.universalauth.vault

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Intent
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import androidx.fragment.app.FragmentActivity
import com.aliddell.universalauth.MainActivity
import com.aliddell.universalauth.MobileEntry
import com.aliddell.universalauth.MobileVault
import java.util.UUID

internal class VaultController(private val activity: FragmentActivity) {
    private val vault = MobileVault(activity)
    private val clipboard = activity.getSystemService(ClipboardManager::class.java)
    private val handler = Handler(Looper.getMainLooper())
    private var entries: Map<String, MobileEntry> = emptyMap()
    private var entriesAt = 0L
    private var clipToken: String? = null

    fun listEntries(kinds: List<String>, onResult: (Result<List<MobileEntry>>) -> Unit) {
        entries = emptyMap()
        entriesAt = 0L
        vault.listEntries(kinds) { result ->
            result.onSuccess { list ->
                entries = list.associateBy { it.id }
                entriesAt = SystemClock.elapsedRealtime()
            }
            onResult(result)
        }
    }

    fun discoverFields(id: String, onResult: (Result<List<String>>) -> Unit) {
        val entry = try {
            cachedEntry(id)
        } catch (e: Exception) {
            onResult(Result.failure(e))
            return
        }
        vault.unlockFields(entry, "Show field names") { result ->
            onResult(result.map { it.keys.sorted() })
        }
    }

    fun copyField(id: String, field: String, onResult: (Result<Unit>) -> Unit) {
        val entry = try {
            if (field.isEmpty() || field.length > MAX_FIELD_NAME || !field.all(::isPrintable)) {
                throw SecurityException("Invalid field name.")
            }
            cachedEntry(id)
        } catch (e: Exception) {
            onResult(Result.failure(e))
            return
        }
        vault.unlockFields(entry, "Copy field") { result ->
            onResult(result.mapCatching { fields ->
                val value = fields[field]
                    ?: throw SecurityException("That field is not available.")
                copySensitive(value)
            })
        }
    }

    fun openApprovals() {
        activity.startActivity(Intent(activity, MainActivity::class.java))
    }

    fun cancelAll() {
        entries = emptyMap()
        entriesAt = 0
        vault.cancel()
    }

    private fun isPrintable(c: Char): Boolean = c.code in 0x20..0x7E || c.code >= 0xA0

    private fun cachedEntry(id: String): MobileEntry {
        if (entriesAt == 0L || SystemClock.elapsedRealtime() - entriesAt > ENTRY_CACHE_MS) {
            throw SecurityException("The vault list is stale. Refresh it.")
        }
        return entries[id] ?: throw SecurityException("Unknown vault entry. Refresh the list.")
    }

    private fun copySensitive(value: String) {
        val token = UUID.randomUUID().toString()
        val clip = ClipData.newPlainText(CLIP_LABEL, value)
        clip.description.extras = PersistableBundle().apply {
            putBoolean(
                if (Build.VERSION.SDK_INT >= 33) ClipDescription.EXTRA_IS_SENSITIVE
                else "android.content.extra.IS_SENSITIVE",
                true
            )
            putString(CLIP_TOKEN_EXTRA, token)
        }
        clipboard.setPrimaryClip(clip)
        clipToken = token
        handler.postDelayed({
            if (clipToken != token) return@postDelayed
            clipToken = null
            val current = runCatching { clipboard.primaryClip }.getOrNull() ?: return@postDelayed
            val extra = current.description.extras?.getString(CLIP_TOKEN_EXTRA)
            if (extra == token) {
                clipboard.setPrimaryClip(ClipData.newPlainText(CLIP_LABEL, ""))
            }
        }, CLIP_TIMEOUT_MS)
    }

    private companion object {
        const val CLIP_LABEL = "Vault entry"
        const val CLIP_TOKEN_EXTRA = "com.aliddell.universalauth.vault.clip_token"
        const val CLIP_TIMEOUT_MS = 60_000L
        const val ENTRY_CACHE_MS = 5 * 60_000L
        const val MAX_FIELD_NAME = 128
    }
}
