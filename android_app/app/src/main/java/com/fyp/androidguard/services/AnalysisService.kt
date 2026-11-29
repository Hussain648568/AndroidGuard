package com.fyp.androidguard.services

import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.IBinder
import com.fyp.androidguard.models.AnalysisReport
import com.fyp.androidguard.network.ApiClient
import com.fyp.androidguard.ui.screens.UiState
import com.google.gson.Gson
import kotlinx.coroutines.*
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.MultipartBody
import okhttp3.RequestBody.Companion.asRequestBody
import retrofit2.HttpException
import java.io.File

private data class QueuedScanRequest(
    val appName: String,
    val packageName: String,
    val sourceDir: String = "",
    val resumeRunId: String? = null,
    val resumeSha256: String? = null
)

class AnalysisService : Service() {

    private val serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val queueLock = Any()
    private val pendingQueue = ArrayDeque<QueuedScanRequest>()
    private var queueRunnerJob: Job? = null
    private var currentTaskJob: Job? = null
    @Volatile private var activePackageName: String? = null
    @Volatile private var activeRunId: String? = null

    companion object {
        const val ACTION_START = "com.fyp.androidguard.action.START_ANALYSIS"
        const val ACTION_RESUME = "com.fyp.androidguard.action.RESUME_ANALYSIS"
        const val ACTION_CANCEL_CURRENT = "com.fyp.androidguard.action.CANCEL_CURRENT"
        const val ACTION_REMOVE_QUEUED = "com.fyp.androidguard.action.REMOVE_QUEUED"
        const val ACTION_CANCEL_ALL = "com.fyp.androidguard.action.CANCEL_ALL"
        const val EXTRA_APP_NAME = "EXTRA_APP_NAME"
        const val EXTRA_PACKAGE_NAME = "EXTRA_PACKAGE_NAME"
        const val EXTRA_SOURCE_DIR = "EXTRA_SOURCE_DIR"
        const val EXTRA_RUN_ID = "EXTRA_RUN_ID"
        const val EXTRA_SHA256 = "EXTRA_SHA256"

        fun startAnalysis(context: Context, appName: String, packageName: String, sourceDir: String) {
            val intent = Intent(context, AnalysisService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_APP_NAME, appName)
                putExtra(EXTRA_PACKAGE_NAME, packageName)
                putExtra(EXTRA_SOURCE_DIR, sourceDir)
            }
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun resumeAnalysis(context: Context, appName: String, packageName: String, runId: String, sha256: String) {
            val intent = Intent(context, AnalysisService::class.java).apply {
                action = ACTION_RESUME
                putExtra(EXTRA_APP_NAME, appName)
                putExtra(EXTRA_PACKAGE_NAME, packageName)
                putExtra(EXTRA_RUN_ID, runId)
                putExtra(EXTRA_SHA256, sha256)
            }
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun cancelCurrent(context: Context) {
            val intent = Intent(context, AnalysisService::class.java).apply {
                action = ACTION_CANCEL_CURRENT
            }
            context.startService(intent)
        }

        fun cancelAll(context: Context) {
            val intent = Intent(context, AnalysisService::class.java).apply {
                action = ACTION_CANCEL_ALL
            }
            context.startService(intent)
        }

        fun removeFromQueue(context: Context, packageName: String) {
            val intent = Intent(context, AnalysisService::class.java).apply {
                action = ACTION_REMOVE_QUEUED
                putExtra(EXTRA_PACKAGE_NAME, packageName)
            }
            context.startService(intent)
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun publishQueueState() {
        val snapshot = synchronized(queueLock) {
            pendingQueue.map {
                ActiveAnalysisJob(it.appName, it.packageName, "Waiting in queue...")
            }
        }
        AnalysisStateManager.setQueuedJobs(snapshot)
    }

    private fun cancelActiveRemoteRun(runId: String?) {
        if (runId.isNullOrBlank()) return
        serviceScope.launch {
            try {
                ApiClient.instance.cancelAnalysis(runId)
            } catch (_: Exception) { }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ApiClient.init(applicationContext)
        val action = intent?.action ?: ACTION_START

        when (action) {
            ACTION_CANCEL_CURRENT -> {
                val runToCancel = activeRunId
                AuditHistoryManager.clearPendingScan(applicationContext)
                cancelActiveRemoteRun(runToCancel)
                currentTaskJob?.cancel(CancellationException("Cancelled by user"))
                return START_NOT_STICKY
            }
            ACTION_REMOVE_QUEUED -> {
                val targetPkg = intent?.getStringExtra(EXTRA_PACKAGE_NAME) ?: ""
                if (targetPkg.isNotEmpty()) {
                    synchronized(queueLock) {
                        val iter = pendingQueue.iterator()
                        while (iter.hasNext()) {
                            if (iter.next().packageName == targetPkg) {
                                iter.remove()
                            }
                        }
                    }
                    publishQueueState()
                }
                if (queueRunnerJob?.isActive != true) {
                    stopSelf()
                }
                return START_NOT_STICKY
            }
            ACTION_CANCEL_ALL -> {
                val runToCancel = activeRunId
                synchronized(queueLock) {
                    pendingQueue.clear()
                }
                publishQueueState()
                AuditHistoryManager.clearPendingScan(applicationContext)
                cancelActiveRemoteRun(runToCancel)
                currentTaskJob?.cancel(CancellationException("All analyses cancelled by user"))
                queueRunnerJob?.cancel(CancellationException("All analyses cancelled by user"))
                AnalysisStateManager.setJob(null)
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_RESUME -> {
                val appName = intent?.getStringExtra(EXTRA_APP_NAME) ?: "Application"
                val packageName = intent?.getStringExtra(EXTRA_PACKAGE_NAME) ?: ""
                val runId = intent?.getStringExtra(EXTRA_RUN_ID) ?: ""
                val sha256 = intent?.getStringExtra(EXTRA_SHA256) ?: ""
                if (runId.isEmpty()) {
                    AuditHistoryManager.clearPendingScan(applicationContext)
                    if (queueRunnerJob?.isActive != true) stopSelf()
                    return START_NOT_STICKY
                }
                synchronized(queueLock) {
                    val alreadyQueuedOrRunning = activePackageName == packageName ||
                        pendingQueue.any { it.packageName == packageName }
                    if (!alreadyQueuedOrRunning) {
                        pendingQueue.addLast(
                            QueuedScanRequest(appName, packageName, resumeRunId = runId, resumeSha256 = sha256)
                        )
                    }
                }
                ensureRunnerStarted(appName)
                return START_NOT_STICKY
            }
            else -> {
                val appName = intent?.getStringExtra(EXTRA_APP_NAME) ?: "Application"
                val packageName = intent?.getStringExtra(EXTRA_PACKAGE_NAME) ?: ""
                val sourceDir = intent?.getStringExtra(EXTRA_SOURCE_DIR) ?: ""
                if (sourceDir.isEmpty()) {
                    if (queueRunnerJob?.isActive != true) stopSelf()
                    return START_NOT_STICKY
                }
                synchronized(queueLock) {
                    val alreadyQueuedOrRunning = activePackageName == packageName ||
                        pendingQueue.any { it.packageName == packageName }
                    if (!alreadyQueuedOrRunning) {
                        pendingQueue.addLast(QueuedScanRequest(appName, packageName, sourceDir = sourceDir))
                    }
                }
                ensureRunnerStarted(appName)
                return START_NOT_STICKY
            }
        }
    }

    private fun ensureRunnerStarted(initialAppName: String) {
        publishQueueState()
        if (queueRunnerJob?.isActive == true) {
            return
        }

        val initialNotification = NotificationHelper.buildForegroundNotification(
            this,
            initialAppName,
            "Initializing static analysis..."
        )
        startForeground(NotificationHelper.FOREGROUND_NOTIFICATION_ID, initialNotification)

        queueRunnerJob = serviceScope.launch {
            try {
                while (isActive) {
                    val nextReq = synchronized(queueLock) {
                        if (pendingQueue.isEmpty()) {
                            activePackageName = null
                            activeRunId = null
                            null
                        } else {
                            val item = pendingQueue.removeFirst()
                            activePackageName = item.packageName
                            activeRunId = item.resumeRunId
                            item
                        }
                    } ?: break

                    publishQueueState()

                    val task = launch {
                        if (!nextReq.resumeRunId.isNullOrEmpty()) {
                            AnalysisStateManager.setJob(
                                ActiveAnalysisJob(
                                    nextReq.appName,
                                    nextReq.packageName,
                                    "Resuming server scan status check...",
                                    nextReq.resumeRunId
                                )
                            )
                            pollUntilComplete(
                                nextReq.appName,
                                nextReq.packageName,
                                nextReq.resumeSha256 ?: "",
                                nextReq.resumeRunId,
                                immediateFirstCheck = true
                            )
                        } else {
                            AnalysisStateManager.setJob(
                                ActiveAnalysisJob(nextReq.appName, nextReq.packageName, "Uploading APK to analyzer...")
                            )
                            performAnalysis(nextReq.appName, nextReq.packageName, nextReq.sourceDir)
                        }
                    }
                    currentTaskJob = task
                    try {
                        task.join()
                    } catch (_: CancellationException) {
                        AnalysisStateManager.setJob(null)
                    } catch (e: Exception) {
                        if (e is CancellationException) {
                            AnalysisStateManager.setJob(null)
                        } else {
                            AuditHistoryManager.clearPendingScan(this@AnalysisService)
                            val errorMsg = e.message ?: "Analysis execution error"
                            AnalysisStateManager.setError(errorMsg)
                            NotificationHelper.showFailureNotification(this@AnalysisService, nextReq.appName, errorMsg)
                        }
                    } finally {
                        currentTaskJob = null
                        activePackageName = null
                        activeRunId = null
                    }
                }
            } finally {
                publishQueueState()
                AnalysisStateManager.setJob(null)
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
    }

    private suspend fun performAnalysis(appName: String, packageName: String, sourceDir: String) {
        val apkFile = File(sourceDir)
        if (!apkFile.exists()) {
            throw IllegalStateException("APK file not accessible on device: $sourceDir")
        }

        updateProgress(appName, "Checking SHA-256 cryptographic cache...")
        val sha256 = com.fyp.androidguard.utils.CryptoUtils.calculateFileSha256(apkFile)

        // 1. Pre-upload Cache Check: Avoid uploading large APK if already analyzed
        try {
            val cacheCheck = ApiClient.instance.checkCache(sha256)
            if (cacheCheck.cached && !cacheCheck.runId.isNullOrEmpty()) {
                updateProgress(appName, "Retrieved instantly from SHA-256 Cache (<0.1s)!")
                handleCompletedReport(appName, packageName, sha256, cacheCheck.runId, isCached = true)
                return
            }
        } catch (e: Exception) {
            // Transient cache lookup failure, fallback to direct upload
        }

        // 2. Cache Miss: Upload APK
        updateProgress(appName, "Uploading ${appName} APK to server...")

        val requestFile = apkFile.asRequestBody("application/vnd.android.package-archive".toMediaTypeOrNull())
        val safeName = appName.replace(" ", "_") + ".apk"
        val body = MultipartBody.Part.createFormData("file", safeName, requestFile)

        val uploadResponse = ApiClient.instance.uploadApk(body)
        val runId = uploadResponse.runId
        activeRunId = runId

        // If server hit cache during upload
        if (uploadResponse.cached) {
            updateProgress(appName, "Analysis loaded instantly from cache!")
            handleCompletedReport(appName, packageName, sha256, runId, isCached = true)
            return
        }

        AnalysisStateManager.setJob(
            ActiveAnalysisJob(appName, packageName, "Queued on server...", runId)
        )
        AuditHistoryManager.savePendingScan(
            this@AnalysisService,
            PendingScanRecord(appName = appName, packageName = packageName, runId = runId, sha256 = sha256)
        )

        pollUntilComplete(appName, packageName, sha256, runId, immediateFirstCheck = false)
    }

    private suspend fun pollUntilComplete(
        appName: String,
        packageName: String,
        sha256: String,
        runId: String,
        immediateFirstCheck: Boolean
    ) {
        // Poll for completion (supports up to 65 minutes for 30m FlowDroid + 30m Fallback)
        var isCompleted = false
        var pollCount = 0
        val maxPolls = (65 * 60) / 5 // every 5 seconds for 65 mins

        while (!isCompleted && pollCount < maxPolls) {
            if (!(immediateFirstCheck && pollCount == 0)) {
                delay(5000)
            }
            pollCount++

            try {
                val statusRes = ApiClient.instance.getStatus(runId)
                when (statusRes.status) {
                    "queued", "running" -> {
                        val stage = statusRes.stage ?: "Deep analysis in progress (FlowDroid/Fallback)..."
                        updateProgress(appName, stage)
                    }
                    "success" -> {
                        isCompleted = true
                        AuditHistoryManager.clearPendingScan(this@AnalysisService)
                        updateProgress(appName, "Retrieving and parsing final audit report...")
                        handleCompletedReport(appName, packageName, sha256, runId, isCached = false)
                    }
                    "failed", "cancelled" -> {
                        isCompleted = true
                        AuditHistoryManager.clearPendingScan(this@AnalysisService)
                        if (statusRes.status == "cancelled") {
                            AnalysisStateManager.setJob(null)
                        } else {
                            val error = statusRes.error ?: "Analysis failed on server"
                            AnalysisStateManager.setError(error)
                            NotificationHelper.showFailureNotification(this@AnalysisService, appName, error)
                        }
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: HttpException) {
                if (e.code() == 404) {
                    AuditHistoryManager.clearPendingScan(this@AnalysisService)
                    AnalysisStateManager.setJob(null)
                    return
                }
            } catch (e: Exception) {
                // Ignore transient network hiccups during long runs
            }
        }

        if (!isCompleted) {
            AuditHistoryManager.clearPendingScan(this@AnalysisService)
            val timeoutError = "Analysis timed out after 60+ minutes on server."
            AnalysisStateManager.setError(timeoutError)
            NotificationHelper.showFailureNotification(this@AnalysisService, appName, timeoutError)
        }
    }

    private suspend fun handleCompletedReport(
        appName: String,
        packageName: String,
        sha256: String,
        runId: String,
        isCached: Boolean
    ) {
        val reportStr = ApiClient.instance.getReport(runId).string()
        val report = try {
            Gson().fromJson(reportStr, AnalysisReport::class.java)
        } catch (e: Exception) {
            AnalysisReport(definitive_leaks_count = 0)
        }

        val result = UiState.Result(report, reportStr, appName)
        DynamicAuditManager.registerStaticReport(packageName, report)
        AnalysisStateManager.setResult(result)

        val engineName = if (isCached) "SHA-256 Cache (Instant)" else (report.engine ?: "Static Analysis")
        val historyItem = com.fyp.androidguard.models.AuditHistoryItem(
            appName = appName,
            packageName = packageName,
            sha256 = report.sha256 ?: sha256,
            definitiveLeaksCount = report.definitive_leaks_count,
            riskScore = report.risk_assessment?.score ?: 0.0,
            riskGrade = report.risk_assessment?.grade ?: "N/A",
            severity = report.risk_assessment?.severity ?: "UNKNOWN",
            engine = engineName,
            timestamp = System.currentTimeMillis(),
            rawJson = reportStr
        )
        AuditHistoryManager.saveAudit(this@AnalysisService, historyItem)

        NotificationHelper.showCompletionNotification(
            this@AnalysisService,
            appName,
            report.definitive_leaks_count,
            engineName
        )
    }

    private fun updateProgress(appName: String, stage: String) {
        AnalysisStateManager.updateStage(stage)
        val notification = NotificationHelper.buildForegroundNotification(this, appName, stage)
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.notify(NotificationHelper.FOREGROUND_NOTIFICATION_ID, notification)
    }

    override fun onDestroy() {
        super.onDestroy()
        serviceScope.cancel()
    }
}
