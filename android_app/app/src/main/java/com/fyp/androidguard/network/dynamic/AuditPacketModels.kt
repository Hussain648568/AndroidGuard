package com.fyp.androidguard.network.dynamic

import com.google.gson.annotations.SerializedName

enum class DynamicProtocolType {
    TCP,
    UDP,
    ICMP,
    OTHER
}

enum class DynamicThreatLevel {
    BENIGN,
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL
}

enum class DynamicThreatClassification {
    FIRST_PARTY,
    COMMERCIAL_TRACKER,
    PLAINTEXT_PII,
    SUSPICIOUS_INFRASTRUCTURE,
    MALWARE_C2,
    RAW_IP_EXFILTRATION,
    UNKNOWN_THIRD_PARTY
}

data class ParsedNetworkPacket(
    val protocol: DynamicProtocolType,
    val srcIp: String,
    val dstIp: String,
    val srcPort: Int,
    val dstPort: Int,
    val rawLength: Int,
    val payloadLength: Int,
    val domain: String? = null,
    val dnsQtype: Int? = null,
    val sni: String? = null,
    val httpMethod: String? = null,
    val httpHost: String? = null,
    val httpPath: String? = null,
    val isPlaintextHttp: Boolean = false,
    val detectedPii: List<String> = emptyList(),
    val isRawIpConnection: Boolean = false,
    val timestampMs: Long = System.currentTimeMillis()
)

data class DynamicAuditResult(
    val packet: ParsedNetworkPacket,
    val classification: DynamicThreatClassification,
    val threatLevel: DynamicThreatLevel,
    val domain: String?,
    val category: String? = null,
    val entity: String? = null,
    val reason: String = "",
    val correlatedStaticSource: String? = null,
    @SerializedName(value = "correlatedRisk", alternate = ["isVerifiedExfiltration"])
    val correlatedRisk: Boolean = false,
    val isOwnerUnverified: Boolean = false,
    val bytesSent: Long = 0L,
    val bytesReceived: Long = 0L,
    val id: String = java.util.UUID.randomUUID().toString()
)

data class ThreatIntelligenceCatalog(
    @SerializedName("version") val version: String,
    @SerializedName("generated_at") val generatedAt: String,
    @SerializedName("trackers") val trackers: Map<String, TrackerMetadata>,
    @SerializedName("easyprivacy_domains") val easyprivacyDomains: List<String>? = emptyList(),
    @SerializedName("benign_cdn_domains") val benignCdnDomains: List<String>? = emptyList(),
    @SerializedName("dynamic_dns_suffixes") val dynamicDnsSuffixes: List<String>,
    @SerializedName("exfiltration_bins") val exfiltrationBins: List<String>,
    @SerializedName("suspicious_ports") val suspiciousPorts: List<Int>,
    @SerializedName("malware_c2_domains") val malwareC2Domains: List<String>
)

data class TrackerMetadata(
    @SerializedName("category") val category: String,
    @SerializedName("entity") val entity: String
)

data class DynamicFlowSummary(
    val domain: String,
    val classification: String,
    val threatLevel: String,
    val category: String,
    val entity: String,
    val protocol: String,
    val dstPort: Int,
    val bytesSent: Long,
    val bytesReceived: Long,
    @SerializedName(value = "correlatedRisk", alternate = ["isVerifiedExfiltration"])
    val correlatedRisk: Boolean,
    val isOwnerUnverified: Boolean = false,
    val correlatedStaticSource: String?,
    val reason: String,
    val timestampMs: Long
)

data class DynamicAuditSessionSummary(
    val appName: String,
    val packageName: String,
    val timestampMs: Long,
    val totalPackets: Int,
    val dnsTlsCount: Int,
    val trackerCount: Int,
    val ownerUnverifiedCount: Int = 0,
    val criticalAlertsCount: Int,
    @SerializedName(value = "correlatedRiskCount", alternate = ["verifiedExfiltrationCount"])
    val correlatedRiskCount: Int,
    val totalBytesSent: Long,
    val totalBytesReceived: Long,
    val rulesVersion: String = com.fyp.androidguard.BuildConfig.RULES_VERSION,
    val flows: List<DynamicFlowSummary>
)
