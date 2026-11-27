package com.fyp.androidguard.network.dynamic

import android.content.Context
import com.google.gson.Gson
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets

class ThreatIntelligenceMatcher(private val context: Context? = null) {

    private var catalog: ThreatIntelligenceCatalog? = null
    private val trackersMap = mutableMapOf<String, TrackerMetadata>()
    private val easyprivacySet = mutableSetOf<String>()
    private val malwareC2Set = mutableSetOf<String>()
    private val dynamicDnsList = mutableListOf<String>()
    private val exfilBinsList = mutableListOf<String>()
    private val suspiciousPortsSet = mutableSetOf(21, 23, 1337, 4444, 5555, 6667, 8888, 9999, 31337)

    init {
        loadIntelligenceCatalog()
    }

    private fun loadIntelligenceCatalog() {
        if (context == null) {
            loadMinimalFallbacks()
            return
        }

        try {
            context.assets.open("threat_intelligence.json").use { stream ->
                InputStreamReader(stream, StandardCharsets.UTF_8).use { reader ->
                    catalog = Gson().fromJson(reader, ThreatIntelligenceCatalog::class.java)
                    catalog?.let { cat ->
                        trackersMap.putAll(cat.trackers)
                        cat.easyprivacyDomains?.let { easyprivacySet.addAll(it) }
                        malwareC2Set.addAll(cat.malwareC2Domains)
                        dynamicDnsList.addAll(cat.dynamicDnsSuffixes)
                        exfilBinsList.addAll(cat.exfiltrationBins)
                        suspiciousPortsSet.addAll(cat.suspiciousPorts)
                    }
                }
            }
        } catch (e: Exception) {
            loadMinimalFallbacks()
        }
    }

    private fun loadMinimalFallbacks() {
        trackersMap["google-analytics.com"] = TrackerMetadata("Analytics", "Google")
        trackersMap["adservice.google.com"] = TrackerMetadata("Advertising", "Google")
        trackersMap["facebook.com"] = TrackerMetadata("Social", "Meta")
        trackersMap["graph.facebook.com"] = TrackerMetadata("Social", "Meta")
        trackersMap["appsflyer.com"] = TrackerMetadata("Analytics", "AppsFlyer")
        trackersMap["adjust.com"] = TrackerMetadata("Analytics", "Adjust")
        trackersMap["branch.io"] = TrackerMetadata("Analytics", "Branch")

        easyprivacySet.addAll(listOf("et.nytimes.com", "metrics.icloud.com", "pixel.advertising.com"))

        malwareC2Set.add("evil-c2-server.duckdns.org")
        malwareC2Set.add("stealer-exfil.ngrok.io")
        malwareC2Set.add("0x0x0pp.duckdns.org")

        dynamicDnsList.addAll(listOf("duckdns.org", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "loca.lt", "serveo.net", "no-ip.com", "ddns.net"))
        exfilBinsList.addAll(listOf("webhook.site", "requestcatcher.com", "pipedream.net", "beeceptor.com"))
    }

    fun evaluatePacket(
        packet: ParsedNetworkPacket,
        firstPartyDomains: List<String> = emptyList(),
        staticTaintSources: List<String> = emptyList()
    ): DynamicAuditResult {
        val domain = packet.domain?.lowercase()

        // 1. Check Malware C2
        if (domain != null && malwareC2Set.contains(domain)) {
            return DynamicAuditResult(
                packet = packet,
                classification = DynamicThreatClassification.MALWARE_C2,
                threatLevel = DynamicThreatLevel.CRITICAL,
                domain = domain,
                category = "Malware C2",
                entity = "Abuse.ch / URLhaus",
                reason = "Destination matches confirmed active malware Command & Control infrastructure.",
                isVerifiedExfiltration = staticTaintSources.isNotEmpty(),
                correlatedStaticSource = staticTaintSources.firstOrNull()
            )
        }

        // 2. Check Dynamic DNS & Out-of-Band Exfiltration Bins
        if (domain != null) {
            for (ddns in dynamicDnsList) {
                if (domain == ddns || domain.endsWith(".$ddns")) {
                    return DynamicAuditResult(
                        packet = packet,
                        classification = DynamicThreatClassification.SUSPICIOUS_INFRASTRUCTURE,
                        threatLevel = DynamicThreatLevel.CRITICAL,
                        domain = domain,
                        category = "Dynamic DNS / Tunneling",
                        entity = "Free/Disposable Host",
                        reason = "Destination uses dynamic DNS/tunneling service ($ddns), characteristic of attacker exfiltration.",
                        isVerifiedExfiltration = staticTaintSources.isNotEmpty(),
                        correlatedStaticSource = staticTaintSources.firstOrNull()
                    )
                }
            }

            for (bin in exfilBinsList) {
                if (domain == bin || domain.endsWith(".$bin")) {
                    return DynamicAuditResult(
                        packet = packet,
                        classification = DynamicThreatClassification.SUSPICIOUS_INFRASTRUCTURE,
                        threatLevel = DynamicThreatLevel.CRITICAL,
                        domain = domain,
                        category = "Exfiltration Webhook Bin",
                        entity = "Disposable Collector",
                        reason = "Destination uses out-of-band request collector ($bin) commonly employed for data theft.",
                        isVerifiedExfiltration = staticTaintSources.isNotEmpty(),
                        correlatedStaticSource = staticTaintSources.firstOrNull()
                    )
                }
            }
        }

        // 2b. Check Strict DNS Tunneling Heuristic
        if (domain != null) {
            val tunnelReason = detectDnsTunneling(domain, packet)
            if (tunnelReason != null) {
                return DynamicAuditResult(
                    packet = packet,
                    classification = DynamicThreatClassification.SUSPICIOUS_INFRASTRUCTURE,
                    threatLevel = if (staticTaintSources.isNotEmpty()) DynamicThreatLevel.CRITICAL else DynamicThreatLevel.HIGH,
                    domain = domain,
                    category = "DNS Exfiltration / Tunneling",
                    entity = "Protocol Anomaly",
                    reason = tunnelReason,
                    isVerifiedExfiltration = staticTaintSources.isNotEmpty(),
                    correlatedStaticSource = staticTaintSources.firstOrNull()
                )
            }
        }

        // 3. Check Raw IP Sockets / Backdoor Ports
        if (packet.isRawIpConnection || suspiciousPortsSet.contains(packet.dstPort)) {
            return DynamicAuditResult(
                packet = packet,
                classification = DynamicThreatClassification.RAW_IP_EXFILTRATION,
                threatLevel = DynamicThreatLevel.HIGH,
                domain = packet.dstIp,
                category = "Raw IP Socket",
                entity = "Port ${packet.dstPort}",
                reason = "Application connects directly to raw IP address ${packet.dstIp}:${packet.dstPort} bypassing standard domain resolution.",
                isVerifiedExfiltration = staticTaintSources.isNotEmpty(),
                correlatedStaticSource = staticTaintSources.firstOrNull()
            )
        }

        // 4. Plaintext HTTP Transmission of Sensitive PII
        if (packet.isPlaintextHttp && packet.detectedPii.isNotEmpty()) {
            val piiStr = packet.detectedPii.joinToString(", ")
            return DynamicAuditResult(
                packet = packet,
                classification = DynamicThreatClassification.PLAINTEXT_PII,
                threatLevel = DynamicThreatLevel.HIGH,
                domain = domain ?: packet.dstIp,
                category = "Unencrypted PII Leak",
                entity = packet.httpHost ?: "Plaintext Server",
                reason = "Cleartext HTTP request exposes sensitive PII indicators ($piiStr) vulnerable to MITM interception.",
                isVerifiedExfiltration = true,
                correlatedStaticSource = staticTaintSources.firstOrNull() ?: packet.detectedPii.firstOrNull()
            )
        }

        // 5. First-Party App Backend
        if (domain != null) {
            for (fp in firstPartyDomains) {
                val cleanFp = fp.lowercase()
                if (domain == cleanFp || domain.endsWith(".$cleanFp")) {
                    return DynamicAuditResult(
                        packet = packet,
                        classification = DynamicThreatClassification.FIRST_PARTY,
                        threatLevel = DynamicThreatLevel.BENIGN,
                        domain = domain,
                        category = "Application Backend",
                        entity = "First Party",
                        reason = "Destination belongs to verified first-party app backend.",
                        isVerifiedExfiltration = false
                    )
                }
            }
        }

        // 6. Commercial Trackers & Ad Networks (Disconnect.me + EasyPrivacy Suffix Matching)
        if (domain != null) {
            val trackerMatch = matchDomainSuffix(domain)
            if (trackerMatch != null) {
                val (_, meta) = trackerMatch
                val isVerified = staticTaintSources.isNotEmpty()
                val reasonSuffix = if (isVerified) " Correlated with static source: ${staticTaintSources.first()}." else ""

                return DynamicAuditResult(
                    packet = packet,
                    classification = DynamicThreatClassification.COMMERCIAL_TRACKER,
                    threatLevel = if (isVerified) DynamicThreatLevel.HIGH else DynamicThreatLevel.MEDIUM,
                    domain = domain,
                    category = meta.category,
                    entity = meta.entity,
                    reason = "Known commercial ${meta.category.lowercase()} tracker (${meta.entity}).$reasonSuffix",
                    isVerifiedExfiltration = isVerified,
                    correlatedStaticSource = staticTaintSources.firstOrNull()
                )
            }

            val epMatch = matchSetSuffix(domain, easyprivacySet)
            if (epMatch != null) {
                val isVerified = staticTaintSources.isNotEmpty()
                val reasonSuffix = if (isVerified) " Correlated with static source: ${staticTaintSources.first()}." else ""

                return DynamicAuditResult(
                    packet = packet,
                    classification = DynamicThreatClassification.COMMERCIAL_TRACKER,
                    threatLevel = if (isVerified) DynamicThreatLevel.HIGH else DynamicThreatLevel.MEDIUM,
                    domain = domain,
                    category = "Privacy / Telemetry",
                    entity = "EasyPrivacy Filter",
                    reason = "Known tracking/telemetry domain via EasyPrivacy ($epMatch).$reasonSuffix",
                    isVerifiedExfiltration = isVerified,
                    correlatedStaticSource = staticTaintSources.firstOrNull()
                )
            }
        }

        // 7. Unclassified Third Party (Promote if Static Taint Exists)
        if (domain != null && staticTaintSources.isNotEmpty()) {
            return DynamicAuditResult(
                packet = packet,
                classification = DynamicThreatClassification.UNKNOWN_THIRD_PARTY,
                threatLevel = DynamicThreatLevel.MEDIUM,
                domain = domain,
                category = "Undeclared Endpoint + Static Leak",
                entity = "Third Party",
                reason = "App accesses sensitive data statically (${staticTaintSources.first()}) and connects to undeclared external endpoint.",
                isVerifiedExfiltration = true,
                correlatedStaticSource = staticTaintSources.first()
            )
        }

        return DynamicAuditResult(
            packet = packet,
            classification = DynamicThreatClassification.UNKNOWN_THIRD_PARTY,
            threatLevel = DynamicThreatLevel.LOW,
            domain = domain ?: packet.dstIp,
            category = "Unclassified",
            entity = "Third Party",
            reason = "Unclassified external endpoint.",
            isVerifiedExfiltration = false
        )
    }

    private fun detectDnsTunneling(domain: String, packet: ParsedNetworkPacket): String? {
        if (packet.dnsQtype == null) return null
        val labels = domain.split(".")
        val maxLabel = labels.maxOfOrNull { it.length } ?: 0
        if (domain.length > 100 || maxLabel > 50) {
            return "Abnormally long DNS query (${domain.length} chars, max label $maxLabel chars) indicative of DNS tunneling."
        }
        return null
    }

    private fun matchSetSuffix(domain: String, catalog: Set<String>): String? {
        val parts = domain.lowercase().split(".")
        for (i in 0 until parts.size - 1) {
            val candidate = parts.subList(i, parts.size).joinToString(".")
            if (catalog.contains(candidate)) {
                return candidate
            }
        }
        return null
    }

    private fun matchDomainSuffix(domain: String): Pair<String, TrackerMetadata>? {
        val parts = domain.lowercase().split(".")
        for (i in 0 until parts.size - 1) {
            val candidate = parts.subList(i, parts.size).joinToString(".")
            val match = trackersMap[candidate]
            if (match != null) {
                return Pair(candidate, match)
            }
        }
        return null
    }
}
