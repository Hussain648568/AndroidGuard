package com.fyp.androidguard.services

import com.fyp.androidguard.models.AnalysisReport
import com.fyp.androidguard.network.dynamic.DynamicAuditResult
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
    val criticalAlerts: Int = 0,
    val verifiedExfiltrationCount: Int = 0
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

    // Package -> List of static taint source descriptions
    private val staticSourcesCache = ConcurrentHashMap<String, List<String>>()

    // First-party domain hints derived from packageName (e.g., com.whatsapp -> whatsapp.com)
    private val firstPartyHints = mutableListOf<String>()

    fun registerStaticReport(packageName: String, report: AnalysisReport) {
        val sources = report.findings.mapNotNull { finding ->
            val src = finding.source ?: return@mapNotNull null
            val cat = src.category ?: "Sensitive Data"
            val sig = src.target_signature ?: src.method ?: src.className ?: return@mapNotNull cat
            "$cat ($sig)"
        }.distinct()
        if (sources.isNotEmpty()) {
            staticSourcesCache[packageName] = sources
        }
    }

    fun getStaticSourcesForPackage(packageName: String?): List<String> {
        if (packageName == null) return emptyList()
        return staticSourcesCache[packageName] ?: emptyList()
    }

    fun getFirstPartyHints(): List<String> = firstPartyHints.toList()

    fun startSession(packageName: String, appName: String) {
        _targetPackageName.value = packageName
        _targetAppName.value = appName
        _capturedEvents.value = emptyList()
        _stats.value = DynamicPacketStats()
        byteTotalsMap.clear()
        _domainByteStats.value = emptyMap()
        firstPartyHints.clear()

        // Derive basic domain hint from reverse DNS package name (e.g. com.example.app -> example.com)
        val parts = packageName.lowercase().split(".")
        if (parts.size >= 2 && parts[0] in listOf("com", "org", "net", "io")) {
            firstPartyHints.add("${parts[1]}.${parts[0]}")
        }
        _isMonitoring.value = true
    }

    fun stopSession() {
        _isMonitoring.value = false
        emitByteSnapshot(force = true)
    }

    fun clearSession() {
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

    @Synchronized
    fun recordEvent(result: DynamicAuditResult) {
        val currentStats = _stats.value
        val packet = result.packet

        val isDns = packet.protocol == DynamicProtocolType.UDP && (packet.dstPort == 53 || packet.srcPort == 53)
        val isTls = packet.sni != null
        val isTracker = result.classification == DynamicThreatClassification.COMMERCIAL_TRACKER
        val isCritical = result.threatLevel == DynamicThreatLevel.CRITICAL || result.threatLevel == DynamicThreatLevel.HIGH
        val isVerified = result.isVerifiedExfiltration

        _stats.value = currentStats.copy(
            totalPackets = currentStats.totalPackets + 1,
            dnsQueries = currentStats.dnsQueries + if (isDns) 1 else 0,
            tlsConnections = currentStats.tlsConnections + if (isTls) 1 else 0,
            trackerCount = currentStats.trackerCount + if (isTracker) 1 else 0,
            criticalAlerts = currentStats.criticalAlerts + if (isCritical) 1 else 0,
            verifiedExfiltrationCount = currentStats.verifiedExfiltrationCount + if (isVerified) 1 else 0
        )

        // Only log meaningful flows: packets with an extracted domain (DNS/SNI/HTTP) or HIGH/CRITICAL alerts
        if (packet.domain != null || isCritical) {
            val currentList = _capturedEvents.value
            // Avoid flooding the feed with identical domain+classification duplicates within 5 seconds
            val recentDuplicate = currentList.take(20).any {
                it.domain == result.domain &&
                    it.classification == result.classification &&
                    (result.packet.timestampMs - it.packet.timestampMs) < 5000L
            }
            if (!recentDuplicate) {
                val updated = listOf(result) + currentList.take(299)
                _capturedEvents.value = updated
            }
        }
    }
}
