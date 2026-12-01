package com.fyp.androidguard

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.ExperimentalAnimationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.KeyboardArrowUp
import androidx.compose.material.icons.filled.NetworkCheck
import androidx.compose.material.icons.filled.NotificationsActive
import androidx.compose.material.icons.filled.PictureAsPdf
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Assessment
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.lifecycle.viewmodel.compose.viewModel
import com.fyp.androidguard.models.AuditHistoryItem
import com.fyp.androidguard.models.LeakFinding
import com.fyp.androidguard.network.ApiClient
import com.fyp.androidguard.network.dynamic.DynamicAuditSessionSummary
import com.fyp.androidguard.services.ActiveAnalysisJob
import com.fyp.androidguard.services.AnalysisStateManager
import com.fyp.androidguard.services.AndroidGuardVpnService
import com.fyp.androidguard.services.DynamicAuditManager
import com.fyp.androidguard.ui.components.PdfPreviewDialog
import com.fyp.androidguard.ui.screens.InstalledApp
import com.fyp.androidguard.ui.screens.LiveNetworkMonitorScreen
import com.fyp.androidguard.ui.screens.MainViewModel
import com.fyp.androidguard.ui.screens.UiState
import com.fyp.androidguard.ui.theme.AndroidGuardTheme
import com.fyp.androidguard.utils.ReportExporter
import kotlinx.coroutines.launch
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class MainActivity : ComponentActivity() {

    private var viewModelInstance: MainViewModel? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleNotificationIntent(intent)

        setContent {
            AndroidGuardTheme {
                val vm: MainViewModel = viewModel()
                viewModelInstance = vm
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    AppContent(viewModel = vm)
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleNotificationIntent(intent)
    }

    private fun handleNotificationIntent(intent: Intent?) {
        if (intent?.getBooleanExtra("EXTRA_SHOW_RESULT", false) == true) {
            val result = AnalysisStateManager.latestResult.value
            if (result != null) {
                viewModelInstance?.viewActiveResult(result)
            }
        }
        if (intent?.getBooleanExtra("EXTRA_OPEN_LIVE_MONITOR", false) == true) {
            viewModelInstance?.resetToAppList()
            viewModelInstance?.setActiveTab(1)
        }
    }
}

// Custom visible scrollbar modifier for mouse/emulator navigation
fun Modifier.verticalScrollbar(
    state: LazyListState,
    width: Dp = 6.dp,
    thumbColor: Color = Color(0xFF6200EE).copy(alpha = 0.5f)
): Modifier = drawWithContent {
    drawContent()
    val totalItems = state.layoutInfo.totalItemsCount
    val visibleItems = state.layoutInfo.visibleItemsInfo.size
    if (totalItems > 0 && visibleItems < totalItems) {
        val firstIndex = state.layoutInfo.visibleItemsInfo.firstOrNull()?.index ?: 0
        val trackHeight = size.height
        val thumbHeight = (visibleItems.toFloat() / totalItems.toFloat()) * trackHeight
        val thumbOffsetY = (firstIndex.toFloat() / totalItems.toFloat()) * trackHeight

        drawRoundRect(
            color = thumbColor,
            topLeft = Offset(size.width - width.toPx(), thumbOffsetY),
            size = Size(width.toPx(), thumbHeight.coerceAtLeast(20.dp.toPx())),
            cornerRadius = CornerRadius(4.dp.toPx(), 4.dp.toPx())
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalAnimationApi::class)
@Composable
fun AppContent(viewModel: MainViewModel = viewModel()) {
    val context = LocalContext.current
    val uiState by viewModel.uiState.collectAsState()
    val activeJob by viewModel.activeJob.collectAsState()
    val queuedJobs by viewModel.queuedJobs.collectAsState()
    val historyList by viewModel.history.collectAsState()
    val dynamicHistoryList by viewModel.dynamicHistory.collectAsState()
    val navigationTab by viewModel.activeTab.collectAsState()

    // Live VPN Monitoring States
    val isVpnMonitoring by viewModel.isVpnMonitoring.collectAsState()
    val vpnTargetAppName by viewModel.vpnTargetAppName.collectAsState()
    val vpnTargetPackageName by viewModel.vpnTargetPackageName.collectAsState()
    val capturedNetworkEvents by viewModel.capturedNetworkEvents.collectAsState()
    val dynamicPacketStats by viewModel.dynamicPacketStats.collectAsState()
    val domainByteStats by viewModel.domainByteStats.collectAsState()
    val isServerConnected by viewModel.isServerConnected.collectAsState()

    var pendingVpnTarget by remember { mutableStateOf<InstalledApp?>(null) }
    var previewPdfFile by remember { mutableStateOf<File?>(null) }
    var pdfCacheVersion by remember { mutableIntStateOf(0) }
    var showServerDialog by remember { mutableStateOf(false) }

    if (showServerDialog) {
        var serverInput by remember {
            mutableStateOf(
                ApiClient.getConfiguredServer(context).ifBlank { ApiClient.DEFAULT_LAN_HOST }
            )
        }
        var cachedPdfCount by remember { mutableIntStateOf(ReportExporter.getCachedPdfCount(context)) }
        AlertDialog(
            onDismissRequest = { showServerDialog = false },
            title = { Text("Server, Cache & About", fontWeight = FontWeight.Bold) },
            text = {
                Column {
                    Text(
                        "Local Dev Mode (HTTP over Wi-Fi/USB): Enter your laptop's IP:Port for Static Scans. Live VPN Monitoring works 100% offline.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    OutlinedTextField(
                        value = serverInput,
                        onValueChange = { serverInput = it },
                        label = { Text("Dev Server Host:Port") },
                        placeholder = { Text(ApiClient.DEFAULT_LAN_HOST) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(modifier = Modifier.height(12.dp))
                    OutlinedButton(
                        onClick = {
                            val removed = ReportExporter.clearCachedPdfs(context)
                            cachedPdfCount = ReportExporter.getCachedPdfCount(context)
                            Toast.makeText(context, "Deleted $removed cached PDF file(s)", Toast.LENGTH_SHORT).show()
                        },
                        enabled = cachedPdfCount > 0,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Icon(Icons.Default.Clear, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            if (cachedPdfCount > 0) "Delete Cached PDFs ($cachedPdfCount)" else "No Cached PDFs",
                            fontSize = 12.sp
                        )
                    }
                    Spacer(modifier = Modifier.height(12.dp))
                    HorizontalDivider()
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = "AndroidGuard v${BuildConfig.VERSION_NAME}",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Rules: ${BuildConfig.RULES_VERSION}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            },
            confirmButton = {
                Button(onClick = {
                    ApiClient.setConfiguredServer(context, serverInput)
                    showServerDialog = false
                    viewModel.checkServerStatus()
                    Toast.makeText(context, "Server settings saved — rechecking connection", Toast.LENGTH_SHORT).show()
                }) {
                    Text("Save")
                }
            },
            dismissButton = {
                TextButton(onClick = { showServerDialog = false }) {
                    Text("Cancel")
                }
            }
        )
    }

    previewPdfFile?.let { pdfFile ->
        PdfPreviewDialog(
            pdfFile = pdfFile,
            onDismiss = { previewPdfFile = null },
            onShare = { ReportExporter.sharePdfFile(context, pdfFile) },
            onOpenExternal = { ReportExporter.openPdfExternally(context, pdfFile) },
            onDelete = {
                val deleted = ReportExporter.deleteCachedPdf(pdfFile)
                previewPdfFile = null
                pdfCacheVersion++
                Toast.makeText(
                    context,
                    if (deleted) "Deleted cached PDF" else "PDF already removed",
                    Toast.LENGTH_SHORT
                ).show()
            }
        )
    }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            pendingVpnTarget?.let { target ->
                AndroidGuardVpnService.start(context, target.packageName, target.appName)
                viewModel.setActiveTab(1)
                Toast.makeText(context, "Live VPN monitor active for ${target.appName}", Toast.LENGTH_SHORT).show()
            }
        } else {
            Toast.makeText(context, "VPN permission is required for non-root traffic inspection.", Toast.LENGTH_LONG).show()
        }
        pendingVpnTarget = null
    }

    fun startLiveMonitor(app: InstalledApp) {
        val prepareIntent = VpnService.prepare(context)
        if (prepareIntent == null) {
            AndroidGuardVpnService.start(context, app.packageName, app.appName)
            viewModel.setActiveTab(1)
            Toast.makeText(context, "Live VPN monitor active for ${app.appName}", Toast.LENGTH_SHORT).show()
        } else {
            pendingVpnTarget = app
            vpnPermissionLauncher.launch(prepareIntent)
        }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { }

    LaunchedEffect(Unit) {
        ApiClient.init(context)
        viewModel.checkServerStatus()
        viewModel.resumePendingScanIfAny(context)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(
                    context,
                    Manifest.permission.POST_NOTIFICATIONS
                ) != PackageManager.PERMISSION_GRANTED
            ) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
        viewModel.loadInstalledApps(context)
        viewModel.loadHistory(context)
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Default.Security,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(28.dp)
                        )
                        Spacer(modifier = Modifier.width(10.dp))
                        Text(
                            "AndroidGuard",
                            fontWeight = FontWeight.Bold,
                            fontSize = 20.sp
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surfaceVariant,
                    titleContentColor = MaterialTheme.colorScheme.onSurfaceVariant
                ),
                navigationIcon = {
                    if (uiState !is UiState.AppList && uiState !is UiState.LoadingApps) {
                        IconButton(onClick = { viewModel.resetToAppList() }) {
                            Icon(Icons.Default.ArrowBack, contentDescription = "Back")
                        }
                    }
                },
                actions = {
                    IconButton(onClick = { showServerDialog = true }) {
                        Icon(Icons.Default.Settings, contentDescription = "Server Settings")
                    }
                }
            )
        },
        bottomBar = {
            if (uiState is UiState.AppList) {
                NavigationBar {
                    NavigationBarItem(
                        selected = navigationTab == 0,
                        onClick = { viewModel.setActiveTab(0) },
                        icon = { Icon(Icons.Default.Apps, contentDescription = "Apps") },
                        label = { Text("Apps") }
                    )
                    NavigationBarItem(
                        selected = navigationTab == 1,
                        onClick = { viewModel.setActiveTab(1) },
                        icon = {
                            BadgedBox(
                                badge = {
                                    if (isVpnMonitoring) {
                                        Badge(containerColor = Color(0xFF00C853))
                                    }
                                }
                            ) {
                                Icon(Icons.Default.NetworkCheck, contentDescription = "Live Monitor")
                            }
                        },
                        label = { Text("Live Monitor") }
                    )
                    NavigationBarItem(
                        selected = navigationTab == 2,
                        onClick = {
                            viewModel.setActiveTab(2)
                            viewModel.loadHistory(context)
                        },
                        icon = { Icon(Icons.Default.History, contentDescription = "History") },
                        label = { Text("History (${historyList.size + dynamicHistoryList.size})") }
                    )
                }
            }
        }
    ) { paddingValues ->
        Box(modifier = Modifier.padding(paddingValues)) {
            AnimatedContent(targetState = uiState, label = "ScreenTransition") { state ->
                when (state) {
                    is UiState.LoadingApps -> LoadingScreen("Discovering installed applications...")
                    is UiState.AppList -> {
                        when (navigationTab) {
                            0 -> AppListScreen(
                                apps = state.apps,
                                activeJob = activeJob,
                                queuedJobs = queuedJobs,
                                historyList = historyList,
                                activeVpnPackage = if (isVpnMonitoring) vpnTargetPackageName else null,
                                isServerConnected = isServerConnected,
                                onRetryServerCheck = { viewModel.checkServerStatus() },
                                onOpenServerSettings = { showServerDialog = true },
                                onCancelCurrentAnalysis = {
                                    viewModel.cancelCurrentAnalysis(context)
                                    Toast.makeText(context, "Cancelling active analysis...", Toast.LENGTH_SHORT).show()
                                },
                                onRemoveQueuedAnalysis = { pkg ->
                                    viewModel.removeQueuedAnalysis(context, pkg)
                                    Toast.makeText(context, "Removed from static queue", Toast.LENGTH_SHORT).show()
                                },
                                onCancelAllAnalyses = {
                                    viewModel.cancelAllAnalyses(context)
                                    Toast.makeText(context, "Cancelled all static analyses", Toast.LENGTH_SHORT).show()
                                },
                                onAppSelected = { app ->
                                    val msg = if (activeJob != null) {
                                        "Queued ${app.appName} for static analysis"
                                    } else {
                                        "Analysis started in background for ${app.appName}!"
                                    }
                                    viewModel.startBackgroundAnalysis(context, app)
                                    Toast.makeText(context, msg, Toast.LENGTH_SHORT).show()
                                },
                                onViewHistoryReport = { item ->
                                    viewModel.openHistoryReport(item)
                                },
                                onStartLiveMonitor = { app ->
                                    startLiveMonitor(app)
                                }
                            )
                            1 -> LiveNetworkMonitorScreen(
                                isMonitoring = isVpnMonitoring,
                                targetAppName = vpnTargetAppName,
                                targetPackageName = vpnTargetPackageName,
                                stats = dynamicPacketStats,
                                events = capturedNetworkEvents,
                                domainByteStats = domainByteStats,
                                onStopMonitoring = {
                                    AndroidGuardVpnService.stop(context)
                                    viewModel.loadHistory(context)
                                },
                                onClearEvents = {
                                    DynamicAuditManager.clearSession()
                                },
                                onGoToAppsTab = {
                                    viewModel.setActiveTab(0)
                                },
                                onExportPdf = {
                                    previewPdfFile = viewModel.saveAndGenerateDynamicPdfFile(context)
                                    pdfCacheVersion++
                                }
                            )
                            else -> AnalysisHistoryScreen(
                                history = historyList,
                                dynamicHistory = dynamicHistoryList,
                                pdfCacheVersion = pdfCacheVersion,
                                onOpenReport = { item -> viewModel.openHistoryReport(item) },
                                onExportDynamicPdf = { session ->
                                    previewPdfFile = ReportExporter.generateDynamicSessionPdfFile(context, session)
                                    pdfCacheVersion++
                                },
                                onShareDynamicText = { session ->
                                    ReportExporter.shareDynamicSessionText(context, session)
                                },
                                onDeleteDynamicAudit = { session ->
                                    viewModel.deleteDynamicAudit(context, session)
                                    Toast.makeText(context, "Removed ${session.appName} network audit", Toast.LENGTH_SHORT).show()
                                },
                                onClearDynamicHistory = {
                                    viewModel.clearDynamicHistory(context)
                                    Toast.makeText(context, "Cleared all Live Network Audits", Toast.LENGTH_SHORT).show()
                                },
                                onDeleteStaticAudit = { item ->
                                    viewModel.deleteStaticAudit(context, item)
                                    Toast.makeText(context, "Removed ${item.appName} static audit", Toast.LENGTH_SHORT).show()
                                },
                                onClearStaticHistory = {
                                    viewModel.clearStaticHistory(context)
                                    Toast.makeText(context, "Cleared all Static Analysis History", Toast.LENGTH_SHORT).show()
                                }
                            )
                        }
                    }
                    is UiState.Result -> ResultScreen(
                        result = state,
                        onBack = { viewModel.resetToAppList() },
                        onPreviewPdf = { file ->
                            previewPdfFile = file
                            pdfCacheVersion++
                        }
                    )
                    is UiState.Error -> ErrorScreen(state.error) { viewModel.resetToAppList() }
                }
            }
        }
    }
}

@Composable
fun LoadingScreen(message: String) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        CircularProgressIndicator(
            modifier = Modifier.size(72.dp),
            strokeWidth = 6.dp,
            color = MaterialTheme.colorScheme.primary
        )
        Spacer(modifier = Modifier.height(28.dp))
        Text(
            text = message,
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface
        )
    }
}

@Composable
fun AppListScreen(
    apps: List<InstalledApp>,
    activeJob: ActiveAnalysisJob?,
    queuedJobs: List<ActiveAnalysisJob> = emptyList(),
    historyList: List<AuditHistoryItem>,
    activeVpnPackage: String? = null,
    isServerConnected: Boolean? = null,
    onRetryServerCheck: () -> Unit = {},
    onOpenServerSettings: () -> Unit = {},
    onCancelCurrentAnalysis: () -> Unit = {},
    onRemoveQueuedAnalysis: (String) -> Unit = {},
    onCancelAllAnalyses: () -> Unit = {},
    onAppSelected: (InstalledApp) -> Unit,
    onViewHistoryReport: (AuditHistoryItem) -> Unit,
    onStartLiveMonitor: (InstalledApp) -> Unit = {}
) {
    var searchQuery by remember { mutableStateOf("") }
    val filteredApps = remember(searchQuery, apps) {
        if (searchQuery.isBlank()) apps
        else apps.filter {
            it.appName.contains(searchQuery, ignoreCase = true) ||
            it.packageName.contains(searchQuery, ignoreCase = true)
        }
    }

    val listState = rememberLazyListState()
    val coroutineScope = rememberCoroutineScope()

    Box(modifier = Modifier.fillMaxSize()) {
        Column(modifier = Modifier.fillMaxSize()) {
            // Static Server Connection Status Pill (no raw IP shown inline)
            val statusBg = when (isServerConnected) {
                true -> Color(0xFFE8F5E9)
                false -> Color(0xFFFFEBEE)
                null -> Color(0xFFE3F2FD)
            }
            val statusTint = when (isServerConnected) {
                true -> Color(0xFF2E7D32)
                false -> Color(0xFFC62828)
                null -> Color(0xFF1565C0)
            }
            val statusLabel = when (isServerConnected) {
                true -> "Server Connected"
                false -> "Server Offline • Tap to configure or retry"
                null -> "Checking Server Connection..."
            }
            Surface(
                onClick = { if (isServerConnected == false) onOpenServerSettings() else onRetryServerCheck() },
                color = statusBg,
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 6.dp)
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 7.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(9.dp)
                                .clip(CircleShape)
                                .background(statusTint)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = statusLabel,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = statusTint
                        )
                    }
                    IconButton(
                        onClick = onRetryServerCheck,
                        modifier = Modifier.size(22.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Default.Refresh,
                            contentDescription = "Recheck Server",
                            tint = statusTint,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                }
            }

            // Active Background Analysis Banner Card
            if (activeJob != null) {
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 8.dp),
                    shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.primaryContainer
                    ),
                    elevation = CardDefaults.cardElevation(defaultElevation = 4.dp)
                ) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(24.dp),
                                strokeWidth = 3.dp,
                                color = MaterialTheme.colorScheme.onPrimaryContainer
                            )
                            Spacer(modifier = Modifier.width(12.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Analyzing ${activeJob.appName}",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer
                                )
                                Text(
                                    text = activeJob.stage,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.85f),
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            Spacer(modifier = Modifier.width(6.dp))
                            TextButton(
                                onClick = onCancelCurrentAnalysis,
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)
                            ) {
                                Text(
                                    "Cancel",
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = Color(0xFFC62828)
                                )
                            }
                        }

                        if (queuedJobs.isNotEmpty()) {
                            Spacer(modifier = Modifier.height(6.dp))
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .background(
                                        MaterialTheme.colorScheme.surface.copy(alpha = 0.72f),
                                        shape = RoundedCornerShape(8.dp)
                                    )
                                    .padding(horizontal = 10.dp, vertical = 6.dp),
                                verticalArrangement = Arrangement.spacedBy(2.dp)
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = "Queued (${queuedJobs.size})",
                                        fontSize = 11.sp,
                                        fontWeight = FontWeight.Bold,
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                    if (queuedJobs.size > 1) {
                                        TextButton(
                                            onClick = onCancelAllAnalyses,
                                            contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp),
                                            modifier = Modifier.height(24.dp)
                                        ) {
                                            Text("Clear All", fontSize = 10.5.sp, color = Color(0xFFC62828))
                                        }
                                    }
                                }
                                queuedJobs.forEach { qJob ->
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Text(
                                            text = "• ${qJob.appName}",
                                            fontSize = 11.sp,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                            modifier = Modifier.weight(1f)
                                        )
                                        TextButton(
                                            onClick = { onRemoveQueuedAnalysis(qJob.packageName) },
                                            contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp),
                                            modifier = Modifier.height(24.dp)
                                        ) {
                                            Text("Cancel", fontSize = 11.sp, color = Color(0xFFC62828))
                                        }
                                    }
                                }
                            }
                        }

                        Spacer(modifier = Modifier.height(8.dp))

                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier
                                .background(
                                    MaterialTheme.colorScheme.surface.copy(alpha = 0.6f),
                                    shape = RoundedCornerShape(8.dp)
                                )
                                .padding(horizontal = 10.dp, vertical = 6.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Default.NotificationsActive,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = "FlowDroid (3m timeout) -> Fallback AST. You can freely use other apps!",
                                fontSize = 11.sp,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                    }
                }
            }

            // Search Bar for quick filtering on emulator
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 6.dp),
                placeholder = { Text("Search apps (e.g. 'Calculator')...") },
                leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                trailingIcon = {
                    if (searchQuery.isNotEmpty()) {
                        IconButton(onClick = { searchQuery = "" }) {
                            Icon(Icons.Default.Clear, contentDescription = "Clear")
                        }
                    }
                },
                singleLine = true,
                shape = RoundedCornerShape(14.dp)
            )

            // Header info
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 4.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "${filteredApps.size} Installed Apps",
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = "Tap Analyze to inspect",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.outline
                )
            }

            // LazyColumn with visible scrollbar
            LazyColumn(
                state = listState,
                contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 80.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScrollbar(listState)
            ) {
                itemsIndexed(filteredApps) { _, app ->
                    val isAppCurrentlyAnalyzing = activeJob?.packageName == app.packageName
                    val isAppQueued = queuedJobs.any { it.packageName == app.packageName }
                    val auditedItem = historyList.find { it.packageName == app.packageName }

                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(16.dp),
                        elevation = CardDefaults.cardElevation(defaultElevation = 2.dp),
                        colors = CardDefaults.cardColors(
                            containerColor = if (isAppCurrentlyAnalyzing || isAppQueued)
                                MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.5f)
                            else if (auditedItem != null)
                                MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.7f)
                            else
                                MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f)
                        ),
                        onClick = {
                            if (!isAppCurrentlyAnalyzing && !isAppQueued) {
                                if (auditedItem != null) {
                                    onViewHistoryReport(auditedItem)
                                } else {
                                    onAppSelected(app)
                                }
                            }
                        }
                    ) {
                        Row(
                            modifier = Modifier.padding(14.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Image(
                                bitmap = app.icon,
                                contentDescription = null,
                                modifier = Modifier
                                    .size(50.dp)
                                    .clip(RoundedCornerShape(12.dp))
                            )
                            Spacer(modifier = Modifier.width(14.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = app.appName,
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.Bold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = app.packageName,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                if (auditedItem != null) {
                                    Spacer(modifier = Modifier.height(4.dp))
                                    Surface(
                                        shape = RoundedCornerShape(6.dp),
                                        color = if (auditedItem.definitiveLeaksCount > 0)
                                            Color(0xFFD32F2F).copy(alpha = 0.15f)
                                        else
                                            Color(0xFF2E7D32).copy(alpha = 0.15f)
                                    ) {
                                        Text(
                                            text = if (auditedItem.definitiveLeaksCount > 0)
                                                "Analyzed • ${auditedItem.definitiveLeaksCount} leaks found"
                                            else
                                                "Analyzed • Clean (0 leaks)",
                                            fontSize = 11.sp,
                                            fontWeight = FontWeight.Bold,
                                            color = if (auditedItem.definitiveLeaksCount > 0)
                                                Color(0xFFD32F2F)
                                            else
                                                Color(0xFF2E7D32),
                                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                        )
                                    }
                                }
                            }
                            Spacer(modifier = Modifier.width(6.dp))
                            val isVpnOnThisApp = activeVpnPackage == app.packageName
                            IconButton(
                                onClick = { onStartLiveMonitor(app) },
                                modifier = Modifier
                                    .size(38.dp)
                                    .background(
                                        color = if (isVpnOnThisApp) Color(0xFF00C853).copy(alpha = 0.2f)
                                        else MaterialTheme.colorScheme.primary.copy(alpha = 0.1f),
                                        shape = RoundedCornerShape(10.dp)
                                    )
                            ) {
                                Icon(
                                    imageVector = Icons.Default.NetworkCheck,
                                    contentDescription = "Live Network Monitor",
                                    tint = if (isVpnOnThisApp) Color(0xFF00C853) else MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(20.dp)
                                )
                            }
                            Spacer(modifier = Modifier.width(6.dp))
                            if (isAppCurrentlyAnalyzing) {
                                Surface(
                                    shape = RoundedCornerShape(10.dp),
                                    color = MaterialTheme.colorScheme.primary.copy(alpha = 0.15f)
                                ) {
                                    Row(
                                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Text("Running", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                                    }
                                }
                            } else if (isAppQueued) {
                                Surface(
                                    onClick = { onRemoveQueuedAnalysis(app.packageName) },
                                    shape = RoundedCornerShape(10.dp),
                                    color = Color(0xFFF57C00).copy(alpha = 0.15f)
                                ) {
                                    Text(
                                        text = "Queued • ×",
                                        fontSize = 12.sp,
                                        fontWeight = FontWeight.Bold,
                                        color = Color(0xFFE65100),
                                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)
                                    )
                                }
                            } else if (auditedItem != null) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Button(
                                        onClick = { onViewHistoryReport(auditedItem) },
                                        shape = RoundedCornerShape(10.dp),
                                        colors = ButtonDefaults.buttonColors(
                                            containerColor = MaterialTheme.colorScheme.primaryContainer,
                                            contentColor = MaterialTheme.colorScheme.onPrimaryContainer
                                        ),
                                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp)
                                    ) {
                                        Icon(Icons.Default.Assessment, contentDescription = null, modifier = Modifier.size(16.dp))
                                        Spacer(modifier = Modifier.width(4.dp))
                                        Text("View Report", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                                    }
                                    Spacer(modifier = Modifier.width(4.dp))
                                    IconButton(
                                        onClick = { onAppSelected(app) },
                                        modifier = Modifier.size(36.dp)
                                    ) {
                                        Icon(
                                            Icons.Default.Refresh,
                                            contentDescription = "Re-analyze",
                                            tint = MaterialTheme.colorScheme.primary,
                                            modifier = Modifier.size(20.dp)
                                        )
                                    }
                                }
                            } else {
                                Button(
                                    onClick = { onAppSelected(app) },
                                    shape = RoundedCornerShape(10.dp),
                                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp)
                                ) {
                                    Text("Analyze", fontWeight = FontWeight.SemiBold)
                                }
                            }
                        }
                    }
                }
            }
        }

        // Floating Scroll Helper Buttons for Emulator navigation
        Column(
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(end = 16.dp, bottom = 16.dp)
        ) {
            SmallFloatingActionButton(
                onClick = {
                    coroutineScope.launch { listState.animateScrollToItem(0) }
                },
                containerColor = MaterialTheme.colorScheme.secondaryContainer,
                shape = CircleShape,
                modifier = Modifier.padding(bottom = 8.dp)
            ) {
                Icon(Icons.Default.KeyboardArrowUp, contentDescription = "Scroll to Top")
            }
            SmallFloatingActionButton(
                onClick = {
                    coroutineScope.launch {
                        if (filteredApps.isNotEmpty()) {
                            listState.animateScrollToItem(filteredApps.size - 1)
                        }
                    }
                },
                containerColor = MaterialTheme.colorScheme.secondaryContainer,
                shape = CircleShape
            ) {
                Icon(Icons.Default.KeyboardArrowDown, contentDescription = "Scroll to Bottom")
            }
        }
    }
}

@Composable
fun AnalysisHistoryScreen(
    history: List<AuditHistoryItem>,
    dynamicHistory: List<DynamicAuditSessionSummary> = emptyList(),
    pdfCacheVersion: Int = 0,
    onOpenReport: (AuditHistoryItem) -> Unit,
    onExportDynamicPdf: (DynamicAuditSessionSummary) -> Unit = {},
    onShareDynamicText: (DynamicAuditSessionSummary) -> Unit = {},
    onDeleteDynamicAudit: (DynamicAuditSessionSummary) -> Unit = {},
    onClearDynamicHistory: () -> Unit = {},
    onDeleteStaticAudit: (AuditHistoryItem) -> Unit = {},
    onClearStaticHistory: () -> Unit = {}
) {
    val context = LocalContext.current
    var cachedPdfs by remember(pdfCacheVersion) { mutableStateOf(ReportExporter.listCachedPdfs(context)) }
    if (history.isEmpty() && dynamicHistory.isEmpty() && cachedPdfs.isEmpty()) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(32.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Icon(
                imageVector = Icons.Default.History,
                contentDescription = null,
                modifier = Modifier.size(64.dp),
                tint = MaterialTheme.colorScheme.outline
            )
            Spacer(modifier = Modifier.height(16.dp))
            Text(
                "No Analysis History Found",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold
            )
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                "Completed static scans and live VPN network audits are saved here for offline inspection and PDF export.",
                textAlign = TextAlign.Center,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    } else {
        val listState = rememberLazyListState()
        LazyColumn(
            state = listState,
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
            modifier = Modifier
                .fillMaxSize()
                .verticalScrollbar(listState)
        ) {
            if (cachedPdfs.isNotEmpty()) {
                item {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f))
                    ) {
                        Column(modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = "Cached PDF Reports (${cachedPdfs.size})",
                                    style = MaterialTheme.typography.bodySmall,
                                    fontWeight = FontWeight.Bold
                                )
                                if (cachedPdfs.isNotEmpty()) {
                                    TextButton(
                                        onClick = {
                                            val deleted = ReportExporter.clearCachedPdfs(context)
                                            cachedPdfs = ReportExporter.listCachedPdfs(context)
                                            Toast.makeText(context, "Cleared $deleted cached PDF(s)", Toast.LENGTH_SHORT).show()
                                        },
                                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                                        modifier = Modifier.height(26.dp)
                                    ) {
                                        Text("Clear All", fontSize = 11.5.sp, fontWeight = FontWeight.Bold, color = Color(0xFFD32F2F))
                                    }
                                }
                            }
                            Spacer(modifier = Modifier.height(4.dp))
                            cachedPdfs.forEach { pdfFile ->
                                val displayName = pdfFile.name
                                    .removePrefix("AndroidGuard_")
                                    .removeSuffix("_Dossier.pdf")
                                    .replace("_", " ")
                                val kb = (pdfFile.length() / 1024L).coerceAtLeast(1L)
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = "$displayName ($kb KB)",
                                        fontSize = 12.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f)
                                    )
                                    IconButton(
                                        onClick = {
                                            ReportExporter.deleteCachedPdf(pdfFile)
                                            cachedPdfs = ReportExporter.listCachedPdfs(context)
                                            Toast.makeText(context, "Deleted $displayName PDF", Toast.LENGTH_SHORT).show()
                                        },
                                        modifier = Modifier.size(30.dp)
                                    ) {
                                        Icon(
                                            imageVector = Icons.Default.Delete,
                                            contentDescription = "Delete $displayName PDF",
                                            tint = Color(0xFFD32F2F),
                                            modifier = Modifier.size(18.dp)
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if (dynamicHistory.isNotEmpty()) {
                item {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(bottom = 2.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Live Network Audits (${dynamicHistory.size})",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold
                        )
                        TextButton(
                            onClick = onClearDynamicHistory,
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                            modifier = Modifier.height(28.dp)
                        ) {
                            Text("Clear All", fontSize = 12.sp, fontWeight = FontWeight.Bold, color = Color(0xFFD32F2F))
                        }
                    }
                }
                itemsIndexed(dynamicHistory) { _, session ->
                    val dateStr = SimpleDateFormat("MMM dd, yyyy HH:mm", Locale.getDefault()).format(Date(session.timestampMs))
                    val hasAlerts = session.criticalAlertsCount > 0 || session.correlatedRiskCount > 0
                    val hasStatic = history.any { it.packageName == session.packageName }

                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(16.dp),
                        elevation = CardDefaults.cardElevation(defaultElevation = 2.dp),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
                    ) {
                        Column(modifier = Modifier.padding(14.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Box(
                                    modifier = Modifier
                                        .size(44.dp)
                                        .clip(RoundedCornerShape(12.dp))
                                        .background(if (hasAlerts) Color(0xFFFFEBEE) else Color(0xFFE3F2FD)),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Icon(
                                        imageVector = Icons.Default.NetworkCheck,
                                        contentDescription = null,
                                        tint = if (hasAlerts) Color(0xFFD32F2F) else Color(0xFF1565C0),
                                        modifier = Modifier.size(24.dp)
                                    )
                                }
                                Spacer(modifier = Modifier.width(12.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Text(
                                            text = session.appName,
                                            style = MaterialTheme.typography.titleMedium,
                                            fontWeight = FontWeight.Bold,
                                            modifier = Modifier.weight(1f, fill = false),
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        if (hasStatic) {
                                            Spacer(modifier = Modifier.width(6.dp))
                                            Surface(
                                                shape = RoundedCornerShape(6.dp),
                                                color = Color(0xFF1565C0).copy(alpha = 0.15f)
                                            ) {
                                                Text(
                                                    text = "HYBRID",
                                                    fontSize = 9.sp,
                                                    fontWeight = FontWeight.ExtraBold,
                                                    color = Color(0xFF1565C0),
                                                    modifier = Modifier.padding(horizontal = 5.dp, vertical = 2.dp)
                                                )
                                            }
                                        }
                                    }
                                    val trackerCount = session.flows.count { it.classification == "COMMERCIAL_TRACKER" }
                                    val criticalCount = session.flows.count { it.threatLevel == "CRITICAL" || it.threatLevel == "HIGH" }
                                    Text(
                                        text = "${session.flows.size} Endpoints • $trackerCount Trackers • $criticalCount Critical",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = if (hasAlerts) Color(0xFFD32F2F) else Color(0xFF1565C0),
                                        fontWeight = FontWeight.SemiBold
                                    )
                                    Text(
                                        text = if (hasStatic) "$dateStr • Unified Privacy Audit" else "$dateStr • Live Network Audit",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.outline
                                    )
                                }
                            }
                            Spacer(modifier = Modifier.height(10.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Button(
                                    onClick = { onExportDynamicPdf(session) },
                                    shape = RoundedCornerShape(10.dp),
                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Icon(Icons.Default.PictureAsPdf, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text(if (hasStatic) "View Unified PDF" else "View PDF", fontSize = 12.sp)
                                }
                                OutlinedButton(
                                    onClick = { onShareDynamicText(session) },
                                    shape = RoundedCornerShape(10.dp),
                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                                ) {
                                    Icon(Icons.Default.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text("Share", fontSize = 12.sp)
                                }
                                IconButton(
                                    onClick = { onDeleteDynamicAudit(session) },
                                    modifier = Modifier.size(38.dp)
                                ) {
                                    Icon(
                                        imageVector = Icons.Default.Delete,
                                        contentDescription = "Delete ${session.appName} audit",
                                        tint = Color(0xFFD32F2F),
                                        modifier = Modifier.size(20.dp)
                                    )
                                }
                            }
                        }
                    }
                }
            }

            if (history.isNotEmpty()) {
                item {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 6.dp, bottom = 2.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Static Analysis History (${history.size})",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold
                        )
                        TextButton(
                            onClick = onClearStaticHistory,
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                            modifier = Modifier.height(28.dp)
                        ) {
                            Text("Clear All", fontSize = 12.sp, fontWeight = FontWeight.Bold, color = Color(0xFFD32F2F))
                        }
                    }
                }
                itemsIndexed(history) { _, item ->
                val dateStr = SimpleDateFormat("MMM dd, yyyy HH:mm", Locale.getDefault()).format(Date(item.timestamp))
                val isCritical = item.definitiveLeaksCount > 0

                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    elevation = CardDefaults.cardElevation(defaultElevation = 2.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f)),
                    onClick = { onOpenReport(item) }
                ) {
                    Row(
                        modifier = Modifier.padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        // Status Icon Box
                        Box(
                            modifier = Modifier
                                .size(48.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(if (isCritical) Color(0xFFFFEBEE) else Color(0xFFE8F5E9)),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                imageVector = if (isCritical) Icons.Default.Warning else Icons.Default.CheckCircle,
                                contentDescription = null,
                                tint = if (isCritical) Color(0xFFD32F2F) else Color(0xFF2E7D32),
                                modifier = Modifier.size(26.dp)
                            )
                        }

                        Spacer(modifier = Modifier.width(14.dp))

                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = item.appName,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = if (isCritical) "Leaks Detected: ${item.definitiveLeaksCount}" else "Clean - 0 Leaks",
                                style = MaterialTheme.typography.bodySmall,
                                color = if (isCritical) Color(0xFFD32F2F) else Color(0xFF2E7D32),
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = "$dateStr • ${item.engine}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.outline
                            )
                        }

                        Button(
                            onClick = { onOpenReport(item) },
                            shape = RoundedCornerShape(10.dp),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                        ) {
                            Text("View", fontSize = 12.sp)
                        }
                        Spacer(modifier = Modifier.width(4.dp))
                        IconButton(
                            onClick = { onDeleteStaticAudit(item) },
                            modifier = Modifier.size(36.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Default.Delete,
                                contentDescription = "Delete ${item.appName} static report",
                                tint = Color(0xFFD32F2F),
                                modifier = Modifier.size(20.dp)
                            )
                        }
                    }
                }
            }
            }
        }
    }
}

@Composable
fun ResultScreen(
    result: UiState.Result,
    onBack: () -> Unit,
    onPreviewPdf: (File) -> Unit = {}
) {
    val context = LocalContext.current
    val report = result.report
    val leakCount = report.definitive_leaks_count
    val hasLeaks = leakCount > 0
    var selectedTab by remember { mutableIntStateOf(0) }

    Column(modifier = Modifier.fillMaxSize()) {
        // Summary Header Card
        Card(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            shape = RoundedCornerShape(18.dp),
            colors = CardDefaults.cardColors(
                containerColor = if (hasLeaks) Color(0xFFFFEBEE) else Color(0xFFE8F5E9)
            )
        ) {
            Column(modifier = Modifier.padding(18.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(54.dp)
                            .clip(RoundedCornerShape(14.dp))
                            .background(Color.White)
                            .border(2.dp, if (hasLeaks) Color(0xFFD32F2F) else Color(0xFF2E7D32), RoundedCornerShape(14.dp)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = if (hasLeaks) Icons.Default.Warning else Icons.Default.CheckCircle,
                            contentDescription = null,
                            tint = if (hasLeaks) Color(0xFFD32F2F) else Color(0xFF2E7D32),
                            modifier = Modifier.size(30.dp)
                        )
                    }

                    Spacer(modifier = Modifier.width(14.dp))

                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = result.appName,
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold,
                            color = Color.Black
                        )
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = if (hasLeaks) "Definitive Leaks Found: $leakCount" else "Clean - No Leaks Detected",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = if (hasLeaks) Color(0xFFD32F2F) else Color(0xFF2E7D32)
                        )
                    }
                }

                Spacer(modifier = Modifier.height(14.dp))

                // Metadata Chips + Share / PDF Actions
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        SuggestionChip(
                            onClick = {},
                            label = { Text(report.engine ?: "Static") }
                        )
                        if (report.cached) {
                            SuggestionChip(
                                onClick = {},
                                label = { Text("⚡ Cached") }
                            )
                        }
                    }

                    Row {
                        IconButton(onClick = {
                            ReportExporter.shareReportText(context, result.appName, report)
                        }) {
                            Icon(Icons.Default.Share, contentDescription = "Share Text", tint = MaterialTheme.colorScheme.primary)
                        }
                        IconButton(onClick = {
                            val pdfFile = ReportExporter.generateStaticPdfFile(context, result.appName, report)
                            if (pdfFile != null) {
                                onPreviewPdf(pdfFile)
                            }
                        }) {
                            Icon(Icons.Default.PictureAsPdf, contentDescription = "View / Export PDF", tint = Color(0xFFD32F2F))
                        }
                    }
                }

                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "Rules: ${report.rules_version ?: BuildConfig.RULES_VERSION}",
                    style = MaterialTheme.typography.bodySmall,
                    color = Color(0xFF455A64)
                )
            }
        }

        // Tab Navigation
        TabRow(selectedTabIndex = selectedTab) {
            Tab(
                selected = selectedTab == 0,
                onClick = { selectedTab = 0 },
                text = { Text("Detected Leaks ($leakCount)") }
            )
            Tab(
                selected = selectedTab == 1,
                onClick = { selectedTab = 1 },
                text = { Text("Raw Evidence JSON") }
            )
        }

        // Tab Content
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
        ) {
            if (selectedTab == 0) {
                if (report.findings.isEmpty()) {
                    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                        Text("No leak paths recorded.", color = MaterialTheme.colorScheme.outline)
                    }
                } else {
                    val leakListState = rememberLazyListState()
                    LazyColumn(
                        state = leakListState,
                        contentPadding = PaddingValues(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                        modifier = Modifier
                            .fillMaxSize()
                            .verticalScrollbar(leakListState)
                    ) {
                        itemsIndexed(report.findings) { index, leak ->
                            LeakCard(index + 1, leak)
                        }
                    }
                }
            } else {
                // Raw JSON Tab
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(16.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("Evidence Dump", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleSmall)
                        TextButton(onClick = {
                            val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            val clip = ClipData.newPlainText("AndroidGuard Report", result.rawJson)
                            clipboard.setPrimaryClip(clip)
                            Toast.makeText(context, "Copied report to clipboard!", Toast.LENGTH_SHORT).show()
                        }) {
                            Text("Copy JSON")
                        }
                    }
                    Card(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f),
                        shape = RoundedCornerShape(12.dp),
                        colors = CardDefaults.cardColors(containerColor = Color(0xFF1E1E1E))
                    ) {
                        Text(
                            text = result.rawJson,
                            color = Color(0xFF00FF66),
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            modifier = Modifier
                                .verticalScroll(rememberScrollState())
                                .padding(12.dp)
                        )
                    }
                }
            }
        }

        // Action Buttons
        Surface(
            tonalElevation = 4.dp,
            modifier = Modifier.fillMaxWidth()
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(12.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = {
                        val pdfFile = ReportExporter.generateStaticPdfFile(context, result.appName, report)
                        if (pdfFile != null) {
                            onPreviewPdf(pdfFile)
                        }
                    },
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Icon(Icons.Default.PictureAsPdf, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("View PDF", fontWeight = FontWeight.Bold)
                }

                Button(
                    onClick = onBack,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Text("Done", fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}

@Composable
fun LeakCard(index: Int, leak: LeakFinding) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        elevation = CardDefaults.cardElevation(defaultElevation = 2.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Leak #$index",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.error
                )
                Surface(
                    shape = RoundedCornerShape(6.dp),
                    color = MaterialTheme.colorScheme.errorContainer
                ) {
                    Text(
                        text = leak.confidence ?: "CONFIRMED",
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                    )
                }
            }

            Spacer(modifier = Modifier.height(10.dp))

            // Source section
            Text(
                text = "SOURCE (Data Origin):",
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.Bold,
                color = Color(0xFFE65100)
            )
            Text(
                text = leak.source?.target_signature ?: leak.source?.method ?: "Unknown Source",
                fontFamily = FontFamily.Monospace,
                fontSize = 11.sp,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier
                    .background(Color(0xFFFFF3E0), shape = RoundedCornerShape(6.dp))
                    .padding(6.dp)
                    .fillMaxWidth()
            )

            Spacer(modifier = Modifier.height(8.dp))

            // Sink section
            Text(
                text = "SINK (Data Exfiltration Point):",
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.Bold,
                color = Color(0xFFB71C1C)
            )
            Text(
                text = leak.sink?.target_signature ?: leak.sink?.method ?: "Unknown Sink",
                fontFamily = FontFamily.Monospace,
                fontSize = 11.sp,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier
                    .background(Color(0xFFFFEBEE), shape = RoundedCornerShape(6.dp))
                    .padding(6.dp)
                    .fillMaxWidth()
            )

            Spacer(modifier = Modifier.height(8.dp))

            // Context info
            val className = leak.source?.className ?: leak.sink?.className ?: ""
            if (className.isNotEmpty()) {
                Text(
                    text = "Location: $className",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.outline,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
fun ErrorScreen(error: String, onRetry: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Icon(
            imageVector = Icons.Default.Warning,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.error,
            modifier = Modifier.size(64.dp)
        )
        Spacer(modifier = Modifier.height(18.dp))
        Text(
            text = "Analysis Failed",
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.error
        )
        Spacer(modifier = Modifier.height(8.dp))
        Text(
            text = error,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(modifier = Modifier.height(24.dp))
        Button(
            onClick = onRetry,
            shape = RoundedCornerShape(12.dp)
        ) {
            Text("Go Back")
        }
    }
}
