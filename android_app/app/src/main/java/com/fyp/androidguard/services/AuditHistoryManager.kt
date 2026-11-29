package com.fyp.androidguard.services

import android.content.Context
import com.fyp.androidguard.models.AuditHistoryItem
import com.fyp.androidguard.network.dynamic.DynamicAuditSessionSummary
import com.google.gson.Gson
import com.google.gson.reflect.TypeToken

data class PendingScanRecord(
    val appName: String,
    val packageName: String,
    val runId: String,
    val sha256: String,
    val startedAtMs: Long = System.currentTimeMillis()
)

object AuditHistoryManager {

    private const val PREFS_NAME = "androidguard_audit_history"
    private const val KEY_HISTORY = "history_items"
    private const val KEY_DYNAMIC_HISTORY = "dynamic_history_items"
    private const val KEY_PENDING_SCAN = "pending_static_scan"
    private val gson = Gson()

    fun getHistory(context: Context): List<AuditHistoryItem> {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val json = prefs.getString(KEY_HISTORY, null) ?: return emptyList()
        return try {
            val type = object : TypeToken<List<AuditHistoryItem>>() {}.type
            gson.fromJson(json, type) ?: emptyList()
        } catch (e: Exception) {
            emptyList()
        }
    }

    fun saveAudit(context: Context, item: AuditHistoryItem) {
        val current = getHistory(context).toMutableList()
        // Remove older audit for same package if present to avoid clutter, or prepend
        current.removeAll { it.packageName == item.packageName && it.sha256 == item.sha256 }
        current.add(0, item) // newest first

        // Keep last 50 audits
        val trimmed = if (current.size > 50) current.subList(0, 50) else current

        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().putString(KEY_HISTORY, gson.toJson(trimmed)).apply()
    }

    fun clearHistory(context: Context) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().remove(KEY_HISTORY).remove(KEY_DYNAMIC_HISTORY).apply()
    }

    fun deleteAudit(context: Context, item: AuditHistoryItem) {
        val current = getHistory(context).toMutableList()
        current.removeAll {
            it.packageName == item.packageName &&
                it.sha256 == item.sha256 &&
                it.timestamp == item.timestamp
        }
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().putString(KEY_HISTORY, gson.toJson(current)).apply()
    }

    fun clearStaticHistory(context: Context) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().remove(KEY_HISTORY).apply()
    }

    fun deleteDynamicSession(context: Context, session: DynamicAuditSessionSummary) {
        val current = getDynamicSessions(context).toMutableList()
        current.removeAll {
            it.packageName == session.packageName && it.timestampMs == session.timestampMs
        }
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().putString(KEY_DYNAMIC_HISTORY, gson.toJson(current)).apply()
    }

    fun clearDynamicHistory(context: Context) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().remove(KEY_DYNAMIC_HISTORY).apply()
    }

    fun getDynamicSessions(context: Context): List<DynamicAuditSessionSummary> {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val json = prefs.getString(KEY_DYNAMIC_HISTORY, null) ?: return emptyList()
        return try {
            val type = object : TypeToken<List<DynamicAuditSessionSummary>>() {}.type
            gson.fromJson(json, type) ?: emptyList()
        } catch (e: Exception) {
            emptyList()
        }
    }

    fun saveDynamicSession(context: Context, session: DynamicAuditSessionSummary) {
        if (session.totalPackets == 0 && session.flows.isEmpty()) return
        val current = getDynamicSessions(context).toMutableList()
        current.removeAll { it.packageName == session.packageName }
        current.add(0, session)
        val trimmed = if (current.size > 50) current.subList(0, 50) else current

        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().putString(KEY_DYNAMIC_HISTORY, gson.toJson(trimmed)).apply()
    }

    fun getLatestDynamicForPackage(context: Context, packageName: String): DynamicAuditSessionSummary? {
        return getDynamicSessions(context).firstOrNull { it.packageName == packageName }
    }

    fun savePendingScan(context: Context, record: PendingScanRecord) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().putString(KEY_PENDING_SCAN, gson.toJson(record)).apply()
    }

    fun getPendingScan(context: Context): PendingScanRecord? {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val json = prefs.getString(KEY_PENDING_SCAN, null) ?: return null
        return try {
            gson.fromJson(json, PendingScanRecord::class.java)
        } catch (_: Exception) {
            null
        }
    }

    fun clearPendingScan(context: Context) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().remove(KEY_PENDING_SCAN).apply()
    }
}
