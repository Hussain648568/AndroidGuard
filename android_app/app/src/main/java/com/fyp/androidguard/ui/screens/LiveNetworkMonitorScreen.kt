package com.fyp.androidguard.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.NetworkCheck
import androidx.compose.material.icons.filled.PictureAsPdf
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.fyp.androidguard.network.dynamic.DynamicAuditResult
import com.fyp.androidguard.network.dynamic.DynamicThreatClassification
import com.fyp.androidguard.network.dynamic.DynamicThreatLevel
import com.fyp.androidguard.services.DynamicPacketStats
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun LiveNetworkMonitorScreen(
    isMonitoring: Boolean,
    targetAppName: String?,
    targetPackageName: String?,
    stats: DynamicPacketStats,
    events: List<DynamicAuditResult>,
    domainByteStats: Map<String, Pair<Long, Long>> = emptyMap(),
    onStopMonitoring: () -> Unit,
    onClearEvents: () -> Unit,
    onGoToAppsTab: () -> Unit,
    onExportPdf: () -> Unit = {}
) {
    var selectedFilter by remember { mutableStateOf("ALL") } // "ALL", "CRITICAL", "TRACKERS"
    val filteredEvents = remember(events, selectedFilter) {
        when (selectedFilter) {
            "CRITICAL" -> events.filter {
                it.threatLevel == DynamicThreatLevel.CRITICAL ||
                    it.threatLevel == DynamicThreatLevel.HIGH ||
                    it.correlatedRisk
            }
            "TRACKERS" -> events.filter { it.classification == DynamicThreatClassification.COMMERCIAL_TRACKER }
            else -> events
        }
    }
    val listState = rememberLazyListState()
    LaunchedEffect(filteredEvents.firstOrNull()?.id) {
        if (listState.firstVisibleItemIndex <= 2 && filteredEvents.isNotEmpty()) {
            listState.scrollToItem(0)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 10.dp)
    ) {
        // 1. Live Status Header Card
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(
                containerColor = if (isMonitoring)
                    Color(0xFF0D47A1).copy(alpha = 0.12f)
                else
                    MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f)
            ),
            border = BorderStroke(
                width = 1.dp,
                color = if (isMonitoring) Color(0xFF1976D2) else MaterialTheme.colorScheme.outlineVariant
            )
        ) {
            Column(modifier = Modifier.padding(14.dp)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                        Box(
                            modifier = Modifier
                                .size(12.dp)
                                .background(
                                    color = if (isMonitoring) Color(0xFF00C853) else Color.Gray,
                                    shape = CircleShape
                                )
                        )
                        Spacer(modifier = Modifier.width(10.dp))
                        Column {
                            Text(
                                text = if (isMonitoring) "Live VPN Telemetry Active" else "Network Monitor Idle",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = if (isMonitoring && targetAppName != null)
                                    "Target: $targetAppName ($targetPackageName)"
                                else
                                    "Tap the Radar icon on any app in Installed Apps to monitor live traffic",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }

                    if (isMonitoring) {
                        Button(
                            onClick = onStopMonitoring,
                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFD32F2F)),
                            shape = RoundedCornerShape(10.dp),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp)
                        ) {
                            Icon(Icons.Default.Stop, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(4.dp))
                            Text("Stop", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                        }
                    } else {
                        OutlinedButton(
                            onClick = onGoToAppsTab,
                            shape = RoundedCornerShape(10.dp),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp)
                        ) {
                            Text("Select App", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(10.dp))

        // 2. Live Telemetry Metrics Row (derived from deduplicated endpoints so numbers always match cards)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            StatMiniCard(
                label = "Endpoints",
                value = events.size.toString(),
                color = MaterialTheme.colorScheme.primary,
                isSelected = selectedFilter == "ALL",
                modifier = Modifier
                    .weight(1f)
                    .clickable { selectedFilter = "ALL" }
            )
            StatMiniCard(
                label = "Trackers",
                value = stats.trackerCount.toString(),
                color = Color(0xFFF57C00),
                isSelected = selectedFilter == "TRACKERS",
                modifier = Modifier
                    .weight(1f)
                    .clickable {
                        selectedFilter = if (selectedFilter == "TRACKERS") "ALL" else "TRACKERS"
                    }
            )
            StatMiniCard(
                label = "Critical/Leaks",
                value = "${stats.criticalAlerts}",
                color = if (stats.criticalAlerts > 0) Color(0xFFD32F2F) else Color(0xFF2E7D32),
                isSelected = selectedFilter == "CRITICAL",
                modifier = Modifier
                    .weight(1f)
                    .clickable {
                        selectedFilter = if (selectedFilter == "CRITICAL") "ALL" else "CRITICAL"
                    }
            )
        }

        Spacer(modifier = Modifier.height(10.dp))

        // 3. Feed Header + Filter Indicator
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            val filterLabel = when (selectedFilter) {
                "CRITICAL" -> "Critical & Leaks"
                "TRACKERS" -> "Trackers"
                else -> "Intercepted Flows"
            }
            Text(
                text = "$filterLabel (${filteredEvents.size})",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold
            )
            if (events.isNotEmpty()) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    TextButton(
                        onClick = onExportPdf,
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)
                    ) {
                        Icon(Icons.Default.PictureAsPdf, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("PDF", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                    TextButton(
                        onClick = onClearEvents,
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)
                    ) {
                        Icon(Icons.Default.DeleteSweep, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("Clear", fontSize = 12.sp)
                    }
                }
            }
        }

        // 4. Intercepted Events Feed
        if (filteredEvents.isEmpty()) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(24.dp),
                contentAlignment = Alignment.Center
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Icon(
                        imageVector = Icons.Default.NetworkCheck,
                        contentDescription = null,
                        modifier = Modifier.size(56.dp),
                        tint = MaterialTheme.colorScheme.outline
                    )
                    Spacer(modifier = Modifier.height(12.dp))
                    Text(
                        text = if (isMonitoring)
                            if (selectedFilter == "ALL")
                                "Listening on local VPN TUN...\nOpen $targetAppName to trigger network traffic."
                            else
                                "No $selectedFilter alerts recorded yet."
                        else
                            "No live telemetry captured yet.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = androidx.compose.ui.text.style.TextAlign.Center
                    )
                }
            }
        } else {
            LazyColumn(
                state = listState,
                contentPadding = PaddingValues(bottom = 80.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxSize()
            ) {
                items(filteredEvents, key = { it.id }) { event ->
                    val endpointKey = (event.domain ?: event.packet.dstIp).lowercase()
                    val flowBytes = domainByteStats[endpointKey]
                    DynamicEventCard(
                        event = event,
                        bytesSent = flowBytes?.first ?: event.bytesSent,
                        bytesRecv = flowBytes?.second ?: event.bytesReceived
                    )
                }
            }
        }
    }
}

@Composable
private fun StatMiniCard(
    label: String,
    value: String,
    color: Color,
    isSelected: Boolean = false,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(12.dp),
        color = if (isSelected) color.copy(alpha = 0.2f) else color.copy(alpha = 0.1f),
        border = BorderStroke(if (isSelected) 2.dp else 1.dp, if (isSelected) color else color.copy(alpha = 0.25f))
    ) {
        Column(
            modifier = Modifier.padding(vertical = 8.dp, horizontal = 6.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(
                text = value,
                fontSize = 18.sp,
                fontWeight = FontWeight.ExtraBold,
                color = color
            )
            Text(
                text = label,
                fontSize = 10.sp,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

private fun formatByteCount(bytes: Long): String {
    if (bytes < 1024L) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024.0) return String.format(Locale.US, "%.1f KB", kb)
    return String.format(Locale.US, "%.2f MB", kb / 1024.0)
}

@Composable
private fun DynamicEventCard(
    event: DynamicAuditResult,
    bytesSent: Long = 0L,
    bytesRecv: Long = 0L
) {
    val timeFormatter = remember { SimpleDateFormat("HH:mm:ss", Locale.getDefault()) }
    val timeStr = timeFormatter.format(Date(event.packet.timestampMs))

    val friendlyClassification = when (event.classification) {
        DynamicThreatClassification.MALWARE_C2 -> "MALWARE C2 SERVER"
        DynamicThreatClassification.SUSPICIOUS_INFRASTRUCTURE -> "SUSPICIOUS SERVER"
        DynamicThreatClassification.RAW_IP_EXFILTRATION -> "DIRECT IP CONNECTION"
        DynamicThreatClassification.PLAINTEXT_PII -> "UNENCRYPTED LEAK"
        DynamicThreatClassification.COMMERCIAL_TRACKER ->
            if (event.isOwnerUnverified) "EXTERNAL SERVER (OWNER UNVERIFIED)" else "AD / TRACKER"
        DynamicThreatClassification.UNKNOWN_THIRD_PARTY ->
            if (event.isOwnerUnverified) "EXTERNAL SERVER (OWNER UNVERIFIED)" else "CONTENT / CLOUD SERVICE"
        DynamicThreatClassification.FIRST_PARTY -> "APP / SAFE SERVER"
    }

    val (accentColor, badgeLabel, icon) = when (event.threatLevel) {
        DynamicThreatLevel.CRITICAL -> Triple(Color(0xFFD32F2F), friendlyClassification, Icons.Default.Error)
        DynamicThreatLevel.HIGH -> Triple(Color(0xFFE65100), friendlyClassification, Icons.Default.Warning)
        DynamicThreatLevel.MEDIUM -> Triple(Color(0xFFF9A825), friendlyClassification, Icons.Default.Public)
        DynamicThreatLevel.BENIGN -> Triple(Color(0xFF2E7D32), "APP / SAFE CDN", Icons.Default.VerifiedUser)
        DynamicThreatLevel.LOW -> Triple(Color(0xFF546E7A), friendlyClassification, Icons.Default.Public)
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(
            width = if (event.correlatedRisk || event.threatLevel == DynamicThreatLevel.CRITICAL) 1.5.dp else 1.dp,
            color = accentColor.copy(alpha = 0.45f)
        ),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surface
        )
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.weight(1f)
                ) {
                    Surface(
                        shape = RoundedCornerShape(6.dp),
                        color = accentColor.copy(alpha = 0.15f)
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 3.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(icon, contentDescription = null, tint = accentColor, modifier = Modifier.size(12.dp))
                            Spacer(modifier = Modifier.width(4.dp))
                            Text(
                                text = badgeLabel,
                                fontSize = 9.5.sp,
                                fontWeight = FontWeight.Bold,
                                color = accentColor,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }

                    if (event.classification == DynamicThreatClassification.PLAINTEXT_PII || event.correlatedRisk) {
                        val isConfirmedCleartext = event.classification == DynamicThreatClassification.PLAINTEXT_PII
                        Spacer(modifier = Modifier.width(5.dp))
                        Surface(
                            shape = RoundedCornerShape(6.dp),
                            color = if (isConfirmedCleartext) Color(0xFFB71C1C) else Color(0xFFD84315)
                        ) {
                            Text(
                                text = if (isConfirmedCleartext) "CONFIRMED LEAK" else "CORRELATED RISK",
                                fontSize = 8.5.sp,
                                fontWeight = FontWeight.ExtraBold,
                                color = Color.White,
                                maxLines = 1,
                                modifier = Modifier.padding(horizontal = 5.dp, vertical = 3.dp)
                            )
                        }
                    }
                }

                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = "$timeStr • ${event.packet.protocol.name}:${event.packet.dstPort}",
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    maxLines = 1,
                    color = MaterialTheme.colorScheme.outline
                )
            }

            Spacer(modifier = Modifier.height(6.dp))

            Text(
                text = event.domain ?: event.packet.dstIp,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurface
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    if (!event.entity.isNullOrBlank() || !event.category.isNullOrBlank()) {
                        Text(
                            text = "${event.entity ?: "Unknown"} • ${event.category ?: "Network"}",
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = accentColor
                        )
                    }
                }
                if (bytesSent > 0L || bytesRecv > 0L) {
                    Text(
                        text = "↑ ${formatByteCount(bytesSent)}  ↓ ${formatByteCount(bytesRecv)}",
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Medium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            if (event.reason.isNotBlank()) {
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = event.reason,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 12.sp
                )
            }

            if (!event.correlatedStaticSource.isNullOrBlank()) {
                Spacer(modifier = Modifier.height(6.dp))
                Surface(
                    shape = RoundedCornerShape(6.dp),
                    color = Color(0xFFD32F2F).copy(alpha = 0.08f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "Static Taint Link: ${event.correlatedStaticSource}",
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.SemiBold,
                        color = Color(0xFFB71C1C),
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                    )
                }
            }
        }
    }
}
