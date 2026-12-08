package com.aliddell.universalauth.vault

import android.content.Intent
import android.util.Log
import com.aliddell.universalauth.MainActivity
import com.aliddell.universalauth.MobileEntry
import com.aliddell.universalauth.data.AuthRequest
import com.aliddell.universalauth.data.DefaultAuthRepository
import com.getcapacitor.JSArray
import com.getcapacitor.JSObject
import com.getcapacitor.Plugin
import com.getcapacitor.PluginCall
import com.getcapacitor.PluginMethod
import com.getcapacitor.annotation.CapacitorPlugin
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@CapacitorPlugin(name = "Vault")
class VaultPlugin : Plugin() {
    private val controller by lazy { VaultController(activity) }
    private val repository by lazy { DefaultAuthRepository() }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var pending: PluginCall? = null

    private fun ui(call: PluginCall, block: () -> Unit) {
        activity.runOnUiThread {
            if (activity.isFinishing || activity.isDestroyed || bridge.webView.url?.let {
                VaultActivity.isLocal(android.net.Uri.parse(it))
            } != true) {
                call.reject("Open the bundled vault to continue.")
                return@runOnUiThread
            }
            try { block() } catch (_: Exception) { call.reject("Vault operation unavailable.") }
        }
    }

    private fun begin(call: PluginCall): Boolean {
        if (pending != null) {
            call.reject("A vault operation is already in progress.")
            return false
        }
        pending = call
        return true
    }

    @PluginMethod
    fun status(call: PluginCall) = ui(call) {
        call.resolve(JSObject().put("manage", false).put("generate", false).put("nativeCopy", true))
    }

    @PluginMethod
    fun listEntries(call: PluginCall) = ui(call) {
        if (begin(call)) controller.listEntries(listOf("login", "secret", "ssh_key")) { result ->
            pending = null
            result.onSuccess { list ->
                call.resolve(JSObject().put("entries", JSArray().apply { list.forEach { put(entryJson(it)) } }))
            }.onFailure {
                Log.e("VaultPlugin", "listEntries failed", it)
                call.reject("Could not list vault entries. Retry with fresh approval.")
            }
        }
    }

    @PluginMethod
    fun discoverFields(call: PluginCall) = ui(call) {
        val id = call.getString("id")
        if (id.isNullOrEmpty()) call.reject("A credential id is required.")
        else if (begin(call)) controller.discoverFields(id) { result ->
            pending = null
            result.onSuccess { fields -> call.resolve(JSObject().put("fields", JSArray(fields.toTypedArray()))) }
                .onFailure {
                    Log.e("VaultPlugin", "discoverFields failed", it)
                    call.reject("Could not read field names. Refresh the vault list and retry.")
                }
        }
    }

    @PluginMethod
    fun copyField(call: PluginCall) = ui(call) {
        val id = call.getString("id")
        val field = call.getString("field")
        if (id.isNullOrEmpty() || field.isNullOrEmpty()) call.reject("A credential id and field are required.")
        else if (begin(call)) controller.copyField(id, field) { result ->
            pending = null
            result.onSuccess { call.resolve(JSObject()) }
                .onFailure {
                    Log.e("VaultPlugin", "copyField failed", it)
                    call.reject("Copy not completed. Refresh the vault list and retry with fresh approval.")
                }
        }
    }

    @PluginMethod
    fun cancel(call: PluginCall) = ui(call) {
        stop()
        call.resolve(JSObject())
    }

    @PluginMethod
    fun listApprovals(call: PluginCall) = ui(call) {
        scope.launch {
            val result = withContext(Dispatchers.IO) { repository.getPendingRequests() }
            result.onSuccess { requests ->
                call.resolve(JSObject().put("requests", JSArray().apply {
                    requests.forEach { put(approvalJson(it)) }
                }))
            }.onFailure {
                Log.e("VaultPlugin", "listApprovals failed", it)
                call.reject("Could not list approval requests.")
            }
        }
    }

    @PluginMethod
    fun approveRequest(call: PluginCall) = ui(call) {
        val id = call.getString("id")
        if (id.isNullOrEmpty()) {
            call.reject("A request id is required.")
        } else {
            activity.startActivity(Intent(activity, MainActivity::class.java).apply {
                putExtra(MainActivity.EXTRA_APPROVE_REQUEST_ID, id)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            })
            call.resolve(JSObject())
        }
    }

    @PluginMethod
    fun denyRequest(call: PluginCall) = ui(call) {
        val id = call.getString("id")
        if (id.isNullOrEmpty()) {
            call.reject("A request id is required.")
        } else scope.launch {
            val result = withContext(Dispatchers.IO) { repository.submitDenial(id) }
            result.onSuccess { call.resolve(JSObject()) }
                .onFailure {
                    Log.e("VaultPlugin", "denyRequest failed", it)
                    call.reject("Could not deny the request. Refresh and retry.")
                }
        }
    }

    private fun stop() {
        controller.cancelAll()
        pending?.reject("Vault operation cancelled. Refresh the vault list to continue.")
        pending = null
    }

    override fun handleOnStop() { activity.runOnUiThread { stop() } }
    override fun handleOnDestroy() {
        activity.runOnUiThread { stop() }
        scope.cancel()
    }

    private fun entryJson(entry: MobileEntry) = JSObject().apply {
        put("credential_id", entry.id)
        put("kind", entry.kind)
        put("resource", entry.resource)
        put("account", entry.account)
        if (entry.createdAt.isNotEmpty()) put("created_at", entry.createdAt)
        if (entry.updatedAt.isNotEmpty()) put("updated_at", entry.updatedAt)
    }

    private fun approvalJson(request: AuthRequest) = JSObject().apply {
        put("id", request.id)
        put("kind", request.kind)
        put("source", request.source)
        put("resource", request.resource)
        put("message", request.message)
        if (request.createdAt.isNotEmpty()) put("createdAt", request.createdAt)
    }
}
