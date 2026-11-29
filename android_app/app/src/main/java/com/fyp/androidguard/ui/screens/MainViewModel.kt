package com.fyp.androidguard.ui.screens

import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.fyp.androidguard.models.AnalysisReport
import com.fyp.androidguard.models.AuditHistoryItem
import com.fyp.androidguard.network.dynamic.DynamicAuditResult
import com.fyp.androidguard.network.dynamic.DynamicAuditSessionSummary
import com.fyp.androidguard.services.ActiveAnalysisJob
import com.fyp.androidguard.services.AnalysisService
import com.fyp.androidguard.services.AnalysisStateManager
import com.fyp.androidguard.services.AuditHistoryManager
import com.fyp.androidguard.services.DynamicAuditManager
import com.fyp.androidguard.services.DynamicPacketStats
import com.fyp.androidguard.utils.ReportExporter
import com.google.gson.Gson
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class InstalledApp(
    val appName: String,
    val packageName: String,
    val sourceDir: String,
    val icon: ImageBitmap
)

sealed class UiState {
    object LoadingApps : UiState()
    data class AppList(val apps: List<InstalledApp>) : UiState()
    data class Result(val report: AnalysisReport, val rawJson: String, val appName: String) : UiState()
    data class Error(val error: String) : UiState()
}

class MainViewModel : ViewModel() {

    private val _uiState = MutableStateFlow<UiState>(UiState.LoadingApps)
    val uiState: StateFlow<UiState> = _uiState

    val activeJob: StateFlow<ActiveAnalysisJob?> = AnalysisStateManager.activeJob
    val queuedJobs: StateFlow<List<ActiveAnalysisJob>> = AnalysisStateManager.queuedJobs

    private val _history = MutableStateFlow<List<AuditHistoryItem>>(emptyList())
    val history: StateFlow<List<AuditHistoryItem>> = _history

    private val _dynamicHistory = MutableStateFlow<List<DynamicAuditSessionSummary>>(emptyList())
    val dynamicHistory: StateFlow<List<DynamicAuditSessionSummary>> = _dynamicHistory

    private val _activeTab = MutableStateFlow(0) // 0 = Apps, 1 = Live Monitor, 2 = History
    val activeTab: StateFlow<Int> = _activeTab

    // null = checking, true = connected, false = offline
    private val _isServerConnected = MutableStateFlow<Boolean?>(null)
    val isServerConnected: StateFlow<Boolean?> = _isServerConnected

    fun setActiveTab(tab: Int) {
        _activeTab.value = tab
    }

    fun checkServerStatus() {
        _isServerConnected.value = null
        viewModelScope.launch(Dispatchers.IO) {
            val ok = com.fyp.androidguard.network.ApiClient.checkServerConnection()
            _isServerConnected.value = ok
        }
    }

    // Live Network Auditing States
    val isVpnMonitoring: StateFlow<Boolean> = DynamicAuditManager.isMonitoring
    val vpnTargetAppName: StateFlow<String?> = DynamicAuditManager.targetAppName
    val vpnTargetPackageName: StateFlow<String?> = DynamicAuditManager.targetPackageName
    val capturedNetworkEvents: StateFlow<List<DynamicAuditResult>> = DynamicAuditManager.capturedEvents
    val dynamicPacketStats: StateFlow<DynamicPacketStats> = DynamicAuditManager.stats
    val domainByteStats: StateFlow<Map<String, Pair<Long, Long>>> = DynamicAuditManager.domainByteStats

    private var cachedAppList: List<InstalledApp> = emptyList()

    init {
        viewModelScope.launch {
            AnalysisStateManager.latestResult.collect { result ->
                if (result != null) {
                    _uiState.value = result
                }
            }
        }
        viewModelScope.launch {
            AnalysisStateManager.latestError.collect { error ->
                if (error != null) {
                    _uiState.value = UiState.Error(error)
                }
            }
        }
    }

    fun loadHistory(context: Context) {
        viewModelScope.launch(Dispatchers.IO) {
            val items = AuditHistoryManager.getHistory(context)
            _history.value = items
            items.forEach { item ->
                try {
                    val report = Gson().fromJson(item.rawJson, AnalysisReport::class.java)
                    DynamicAuditManager.registerStaticReport(item.packageName, report)
                } catch (_: Exception) {}
            }
            _dynamicHistory.value = AuditHistoryManager.getDynamicSessions(context)
        }
    }

    fun saveAndGenerateDynamicPdfFile(context: Context): java.io.File? {
        val summary = DynamicAuditManager.buildSessionSummary() ?: return null
        AuditHistoryManager.saveDynamicSession(context, summary)
        _dynamicHistory.value = AuditHistoryManager.getDynamicSessions(context)
        return ReportExporter.generateDynamicSessionPdfFile(context, summary)
    }

    fun saveAndExportDynamicPdf(context: Context) {
        val summary = DynamicAuditManager.buildSessionSummary() ?: return
        AuditHistoryManager.saveDynamicSession(context, summary)
        _dynamicHistory.value = AuditHistoryManager.getDynamicSessions(context)
        ReportExporter.exportDynamicSessionPdf(context, summary)
    }

    fun openHistoryReport(item: AuditHistoryItem) {
        try {
            val report = Gson().fromJson(item.rawJson, AnalysisReport::class.java)
            DynamicAuditManager.registerStaticReport(item.packageName, report)
            _uiState.value = UiState.Result(report, item.rawJson, item.appName)
        } catch (e: Exception) {
            _uiState.value = UiState.Error("Failed to open cached report: ${e.message}")
        }
    }

    fun deleteStaticAudit(context: Context, item: AuditHistoryItem) {
        viewModelScope.launch(Dispatchers.IO) {
            AuditHistoryManager.deleteAudit(context, item)
            _history.value = AuditHistoryManager.getHistory(context)
        }
    }

    fun clearStaticHistory(context: Context) {
        viewModelScope.launch(Dispatchers.IO) {
            AuditHistoryManager.clearStaticHistory(context)
            _history.value = emptyList()
        }
    }

    fun deleteDynamicAudit(context: Context, session: DynamicAuditSessionSummary) {
        viewModelScope.launch(Dispatchers.IO) {
            AuditHistoryManager.deleteDynamicSession(context, session)
            _dynamicHistory.value = AuditHistoryManager.getDynamicSessions(context)
        }
    }

    fun clearDynamicHistory(context: Context) {
        viewModelScope.launch(Dispatchers.IO) {
            AuditHistoryManager.clearDynamicHistory(context)
            _dynamicHistory.value = emptyList()
        }
    }

    fun loadInstalledApps(context: Context) {
        loadHistory(context)
        if (cachedAppList.isNotEmpty()) {
            if (_uiState.value !is UiState.Result) {
                _uiState.value = UiState.AppList(cachedAppList)
            }
            return
        }
        viewModelScope.launch {
            _uiState.value = UiState.LoadingApps
            val apps = withContext(Dispatchers.IO) {
                val pm = context.packageManager
                val packages = pm.getInstalledApplications(PackageManager.GET_META_DATA)

                packages.filter { appInfo ->
                    pm.getLaunchIntentForPackage(appInfo.packageName) != null
                }.map { appInfo ->
                    val name = pm.getApplicationLabel(appInfo).toString()
                    val iconDrawable = pm.getApplicationIcon(appInfo)
                    InstalledApp(
                        appName = name,
                        packageName = appInfo.packageName,
                        sourceDir = appInfo.sourceDir,
                        icon = drawableToImageBitmap(iconDrawable)
                    )
                }.sortedBy { it.appName.lowercase() }
            }
            cachedAppList = apps
            if (_uiState.value !is UiState.Result) {
                _uiState.value = UiState.AppList(apps)
            }
        }
    }

    private fun drawableToImageBitmap(drawable: Drawable): ImageBitmap {
        if (drawable is BitmapDrawable && drawable.bitmap != null) {
            return drawable.bitmap.asImageBitmap()
        }
        val bitmap = Bitmap.createBitmap(
            drawable.intrinsicWidth.coerceAtLeast(1),
            drawable.intrinsicHeight.coerceAtLeast(1),
            Bitmap.Config.ARGB_8888
        )
        val canvas = Canvas(bitmap)
        drawable.setBounds(0, 0, canvas.width, canvas.height)
        drawable.draw(canvas)
        return bitmap.asImageBitmap()
    }

    fun startBackgroundAnalysis(context: Context, app: InstalledApp) {
        AnalysisService.startAnalysis(context, app.appName, app.packageName, app.sourceDir)
        if (cachedAppList.isNotEmpty()) {
            _uiState.value = UiState.AppList(cachedAppList)
        }
    }

    fun cancelCurrentAnalysis(context: Context) {
        AnalysisService.cancelCurrent(context)
    }

    fun removeQueuedAnalysis(context: Context, packageName: String) {
        AnalysisService.removeFromQueue(context, packageName)
    }

    fun cancelAllAnalyses(context: Context) {
        AnalysisService.cancelAll(context)
    }

    fun resumePendingScanIfAny(context: Context) {
        if (AnalysisStateManager.activeJob.value != null) return
        val pending = AuditHistoryManager.getPendingScan(context) ?: return
        val ageMs = System.currentTimeMillis() - pending.startedAtMs
        if (ageMs > 2 * 60 * 60 * 1000L) {
            AuditHistoryManager.clearPendingScan(context)
            return
        }
        AnalysisService.resumeAnalysis(
            context = context,
            appName = pending.appName,
            packageName = pending.packageName,
            runId = pending.runId,
            sha256 = pending.sha256
        )
    }

    fun resetToAppList() {
        AnalysisStateManager.clearResult()
        AnalysisStateManager.setError(null)
        if (cachedAppList.isNotEmpty()) {
            _uiState.value = UiState.AppList(cachedAppList)
        } else {
            _uiState.value = UiState.LoadingApps
        }
    }

    fun viewActiveResult(result: UiState.Result) {
        _uiState.value = result
    }
}
