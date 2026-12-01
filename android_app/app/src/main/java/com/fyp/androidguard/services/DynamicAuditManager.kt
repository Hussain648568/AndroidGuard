package com.fyp.androidguard.services

import com.fyp.androidguard.models.AnalysisReport
import com.fyp.androidguard.network.dynamic.DynamicAuditResult
import com.fyp.androidguard.network.dynamic.DynamicAuditSessionSummary
import com.fyp.androidguard.network.dynamic.DynamicFlowSummary
import com.fyp.androidguard.network.dynamic.DynamicProtocolType
import com.fyp.androidguard.network.dynamic.DynamicThreatClassification
import com.fyp.androidguard.network.dynamic.DynamicThreatLevel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.util.concurrent.ConcurrentHashMap

data class DynamicPacketStats(
    val totalPackets: Int = 0,
    val dnsQueries: Int = 0,
    val tlsConnections: Int = 0,
    val trackerCount: Int = 0,
    val ownerUnverifiedCount: Int = 0,
    val criticalAlerts: Int = 0,
    val correlatedRiskCount: Int = 0
)

/**
 * Thread-safe Singleton State Holder for Live VPN Network Auditing.
 * Correlates live network telemetry with cached static analysis taint traces.
 */
object DynamicAuditManager {

    private val _isMonitoring = MutableStateFlow(false)
    val isMonitoring: StateFlow<Boolean> = _isMonitoring

    private val _targetPackageName = MutableStateFlow<String?>(null)
    val targetPackageName: StateFlow<String?> = _targetPackageName

    private val _targetAppName = MutableStateFlow<String?>(null)
    val targetAppName: StateFlow<String?> = _targetAppName

    private val _capturedEvents = MutableStateFlow<List<DynamicAuditResult>>(emptyList())
    val capturedEvents: StateFlow<List<DynamicAuditResult>> = _capturedEvents

    private val _stats = MutableStateFlow(DynamicPacketStats())
    val stats: StateFlow<DynamicPacketStats> = _stats

    // Domain/Endpoint -> (BytesSent, BytesReceived)
    private val byteTotalsMap = ConcurrentHashMap<String, LongArray>()
    private val _domainByteStats = MutableStateFlow<Map<String, Pair<Long, Long>>>(emptyMap())
    val domainByteStats: StateFlow<Map<String, Pair<Long, Long>>> = _domainByteStats
    @Volatile private var lastByteEmitMs = 0L

    // Single source of truth for unique observed endpoints in the active session
    private val uniqueEndpointsMap = LinkedHashMap<String, DynamicAuditResult>()

    // Package -> List of static taint source descriptions & full report
    private val staticSourcesCache = ConcurrentHashMap<String, List<String>>()
    private val staticReportCache = ConcurrentHashMap<String, AnalysisReport>()

    // First-party domain hints derived from packageName (e.g., com.whatsapp -> whatsapp.com)
    private val firstPartyHints = mutableListOf<String>()

    private val networkSinkKeywords = listOf(
        "httpurlconnection", "okhttp", "retrofit", "url;->openconnection",
        "socket", "webview", "outputstream", "dataoutputstream",
        "httpclient", "httppost", "httpget", "write(", "append(", "sendtextmessage"
    )

    private fun isNetworkSink(sig: String): Boolean {
        val lower = sig.lowercase()
        if (lower.contains("intent;->setaction") ||
            lower.contains("sharedpreferences") ||
            lower.contains("printstacktrace") ||
            lower.contains("util/log;") ||
            lower.contains("basebundle")
        ) {
            return false
        }
        return networkSinkKeywords.any { lower.contains(it) }
    }

    private fun describePlainPrivacySource(sig: String, rawCat: String?): String? {
        val lower = sig.lowercase()
        return when {
            lower.contains("telephony") || lower.contains("getdeviceid") || lower.contains("getimei") ||
                lower.contains("getsubscriberid") || lower.contains("getsimserial") -> "Device Hardware ID (IMEI / SIM)"
            lower.contains("location") || lower.contains("getlatitude") || lower.contains("getlongitude") -> "GPS Location Data"
            lower.contains("contact") -> "Contacts List"
            lower.contains("account") -> "Device Account / Email Info"
            lower.contains("wifi") || lower.contains("macaddress") || lower.contains("bluetooth") -> "Wi-Fi / MAC Identifier"
            lower.contains("advertisingid") || lower.contains("settings\$secure") -> "Advertising / Android ID"
            lower.contains("audiorecord") || lower.contains("mediarecorder") || lower.contains("camera") -> "Camera / Microphone Input"
            lower.contains("clipboard") -> "Clipboard Text"
            lower.contains("cursor;->getstring") || lower.contains("contentresolver") -> "Stored App Database / User Records"
            lower.contains("fileinputstream") || lower.contains("externalstorage") -> "Device Files & Storage"
            rawCat != null && !rawCat.equals("UNKNOWN", ignoreCase = true) && !rawCat.equals("TAINT_SOURCE", ignoreCase = true) -> rawCat
            else -> null
        }
    }

    private val sourcePriorityOrder = listOf(
        "Device Hardware ID (IMEI / SIM)",
        "GPS Location Data",
        "Contacts List",
        "Device Account / Email Info",
        "Advertising / Android ID",
        "Wi-Fi / MAC Identifier",
        "Camera / Microphone Input",
        "Clipboard Text",
        "Stored App Database / User Records",
        "Device Files & Storage"
    )

    fun summarizeNetworkSources(report: AnalysisReport): Triple<Int, Int, Int> {
        report.static_sources_by_category?.let {
            return Triple(it.identified_sensitive_paths, it.network_sink_paths, it.UNKNOWN)
        }
        var netTotal = 0
        var identified = 0
        for (finding in report.findings) {
            val srcSig = finding.source?.target_signature ?: finding.source?.method ?: continue
            val snkSig = finding.sink?.target_signature ?: finding.sink?.method ?: continue
            if (!isNetworkSink(snkSig)) continue
            netTotal++
            if (describePlainPrivacySource(srcSig, finding.source?.category) != null) {
                identified++
            }
        }
        return Triple(identified, netTotal, netTotal - identified)
    }

    fun hasOnlyGenericStaticSources(report: AnalysisReport?): Boolean {
        if (report == null) return false
        val hasAnyStaticPaths = report.definitive_leaks_count > 0 || report.findings.isNotEmpty()
        if (!hasAnyStaticPaths) return false

        for (finding in report.findings) {
            val srcSig = finding.source?.target_signature ?: finding.source?.method ?: continue
            val snkSig = finding.sink?.target_signature ?: finding.sink?.method ?: continue
            if (!isNetworkSink(snkSig)) continue
            val mapped = describePlainPrivacySource(srcSig, finding.source?.category) ?: continue
            val lower = mapped.lowercase()
            if (!(lower.contains("file") && lower.contains("storage"))) {
                return false
            }
        }
        return true
    }

    fun registerStaticReport(packageName: String, report: AnalysisReport) {
        staticReportCache[packageName] = report
        val networkPrivacySources = report.findings.mapNotNull { finding ->
            val srcSig = finding.source?.target_signature ?: finding.source?.method ?: return@mapNotNull null
            val snkSig = finding.sink?.target_signature ?: finding.sink?.method ?: return@mapNotNull null
            if (!isNetworkSink(snkSig)) return@mapNotNull null
            describePlainPrivacySource(srcSig, finding.source?.category)
        }.distinct().sortedBy { label ->
            val idx = sourcePriorityOrder.indexOf(label)
            if (idx >= 0) idx else sourcePriorityOrder.size
        }

        if (networkPrivacySources.isNotEmpty()) {
            staticSourcesCache[packageName] = networkPrivacySources
        } else {
            staticSourcesCache.remove(packageName)
        }
    }

    fun getStaticReportForPackage(packageName: String?): AnalysisReport? {
        if (packageName == null) return null
        return staticReportCache[packageName]
    }

    fun getStaticSourcesForPackage(packageName: String?): List<String> {
        if (packageName == null) return emptyList()
        return staticSourcesCache[packageName] ?: emptyList()
    }

    fun getFirstPartyHints(): List<String> = firstPartyHints.toList()

    @Synchronized
    fun startSession(packageName: String, appName: String) {
        _targetPackageName.value = packageName
        _targetAppName.value = appName
        uniqueEndpointsMap.clear()
        _capturedEvents.value = emptyList()
        _stats.value = DynamicPacketStats()
        byteTotalsMap.clear()
        _domainByteStats.value = emptyMap()
        firstPartyHints.clear()

        // Derive strict reverse-DNS company domain only (e.g. com.yandex.yango -> yandex.com)
        // Avoid guessing product segments or app display names to prevent false-negative first-party whitelisting.
        val parts = packageName.lowercase().split(".").filter { it.isNotBlank() }
        val topTlds = setOf("com", "org", "net", "io", "co", "pk", "ru", "tech", "app")
        if (parts.size >= 2 && parts[0] in topTlds) {
            firstPartyHints.add("${parts[1]}.${parts[0]}")
        }
        _isMonitoring.value = true
    }

    fun stopSession() {
        _isMonitoring.value = false
        emitByteSnapshot(force = true)
    }

    @Synchronized
    fun clearSession() {
        uniqueEndpointsMap.clear()
        _capturedEvents.value = emptyList()
        _stats.value = DynamicPacketStats()
        byteTotalsMap.clear()
        _domainByteStats.value = emptyMap()
    }

    fun recordFlowBytes(endpoint: String?, sentDelta: Long, recvDelta: Long) {
        if (endpoint.isNullOrBlank()) return
        val key = endpoint.lowercase()
        val counters = byteTotalsMap.getOrPut(key) { longArrayOf(0L, 0L) }
        synchronized(counters) {
            counters[0] += sentDelta
            counters[1] += recvDelta
        }
        emitByteSnapshot(force = false)
    }

    private fun emitByteSnapshot(force: Boolean) {
        val now = System.currentTimeMillis()
        if (!force && (now - lastByteEmitMs) < 350L) return
        lastByteEmitMs = now
        val snapshot = HashMap<String, Pair<Long, Long>>(byteTotalsMap.size)
        for ((k, arr) in byteTotalsMap) {
            synchronized(arr) {
                snapshot[k] = Pair(arr[0], arr[1])
            }
        }
        _domainByteStats.value = snapshot
    }

    private fun threatRank(result: DynamicAuditResult): Int {
        val base = when (result.threatLevel) {
            DynamicThreatLevel.CRITICAL -> 50
            DynamicThreatLevel.HIGH -> 40
            DynamicThreatLevel.MEDIUM -> 30
            DynamicThreatLevel.LOW -> 20
            DynamicThreatLevel.BENIGN -> 10
        }
        val verifiedBonus = if (result.correlatedRisk) 100 else 0
        val tlsOrHttpBonus = if (result.packet.dstPort != 53 && result.packet.srcPort != 53) 5 else 0
        return base + verifiedBonus + tlsOrHttpBonus
    }

    @Synchronized
    fun recordEvent(result: DynamicAuditResult) {
        val packet = result.packet
        val isCritical = result.threatLevel == DynamicThreatLevel.CRITICAL || result.threatLevel == DynamicThreatLevel.HIGH

        // Only track meaningful endpoints: resolved domain flows (DNS/SNI/HTTP) or HIGH/CRITICAL IP alerts
        if (packet.domain == null && !isCritical) return

        val endpointKey = (result.domain ?: packet.dstIp).lowercase()
        val existing = uniqueEndpointsMap[endpointKey]
        val chosen = if (existing == null || threatRank(result) >= threatRank(existing)) {
            result
        } else {
            existing
        }
        // Re-insert so the most recently active/updated endpoints stay at the top of the reversed feed
        uniqueEndpointsMap.remove(endpointKey)
        uniqueEndpointsMap[endpointKey] = chosen

        val snapshotList = uniqueEndpointsMap.values.toList()
        _capturedEvents.value = snapshotList.reversed()

        _stats.value = DynamicPacketStats(
            totalPackets = snapshotList.size,
            dnsQueries = snapshotList.count { it.packet.protocol == DynamicProtocolType.UDP && (it.packet.dstPort == 53 || it.packet.srcPort == 53) },
            tlsConnections = snapshotList.count { it.packet.sni != null },
            trackerCount = snapshotList.count { it.classification == DynamicThreatClassification.COMMERCIAL_TRACKER && !it.isOwnerUnverified },
            ownerUnverifiedCount = snapshotList.count { it.isOwnerUnverified },
            criticalAlerts = snapshotList.count { it.threatLevel == DynamicThreatLevel.CRITICAL || it.threatLevel == DynamicThreatLevel.HIGH },
            correlatedRiskCount = snapshotList.count { it.correlatedRisk }
        )
    }

    @Synchronized
    fun buildSessionSummary(): DynamicAuditSessionSummary? {
        val pkg = _targetPackageName.value ?: return null
        val appName = _targetAppName.value ?: pkg
        val snapshotList = uniqueEndpointsMap.values.toList()
        val byteSnap = _domainByteStats.value

        val totalSent = byteSnap.values.sumOf { it.first }
        val totalRecv = byteSnap.values.sumOf { it.second }

        val distinctFlows = snapshotList
            .sortedWith(
                compareByDescending<DynamicAuditResult> { it.correlatedRisk }
                    .thenBy {
                        when (it.threatLevel) {
                            DynamicThreatLevel.CRITICAL -> 0
                            DynamicThreatLevel.HIGH -> 1
                            DynamicThreatLevel.MEDIUM -> 2
                            DynamicThreatLevel.LOW -> 3
                            DynamicThreatLevel.BENIGN -> 4
                        }
                    }
            )
            .map { ev ->
                val dom = ev.domain ?: ev.packet.dstIp
                val bytes = byteSnap[dom.lowercase()]
                DynamicFlowSummary(
                    domain = dom,
                    classification = ev.classification.name,
                    threatLevel = ev.threatLevel.name,
                    category = ev.category ?: "Network",
                    entity = ev.entity ?: "Third Party",
                    protocol = ev.packet.protocol.name,
                    dstPort = ev.packet.dstPort,
                    bytesSent = bytes?.first ?: ev.bytesSent,
                    bytesReceived = bytes?.second ?: ev.bytesReceived,
                    correlatedRisk = ev.correlatedRisk,
                    isOwnerUnverified = ev.isOwnerUnverified,
                    correlatedStaticSource = ev.correlatedStaticSource,
                    reason = ev.reason,
                    timestampMs = ev.packet.timestampMs
                )
            }

        val currentStats = _stats.value
        return DynamicAuditSessionSummary(
            appName = appName,
            packageName = pkg,
            timestampMs = System.currentTimeMillis(),
            totalPackets = distinctFlows.size,
            dnsTlsCount = currentStats.dnsQueries + currentStats.tlsConnections,
            trackerCount = distinctFlows.count { it.classification == DynamicThreatClassification.COMMERCIAL_TRACKER.name && !it.isOwnerUnverified },
            ownerUnverifiedCount = distinctFlows.count { it.isOwnerUnverified },
            criticalAlertsCount = distinctFlows.count { it.threatLevel == DynamicThreatLevel.CRITICAL.name || it.threatLevel == DynamicThreatLevel.HIGH.name },
            correlatedRiskCount = distinctFlows.count { it.correlatedRisk },
            totalBytesSent = totalSent,
            totalBytesReceived = totalRecv,
            rulesVersion = com.fyp.androidguard.BuildConfig.RULES_VERSION,
            flows = distinctFlows
        )
    }
}
