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
    private val benignCdnDomains = setOf(
        "fonts.gstatic.com", "fonts.googleapis.com", "www.gstatic.com",
        "lh3.googleusercontent.com", "lh4.googleusercontent.com",
        "lh5.googleusercontent.com", "lh6.googleusercontent.com",
        "redirector.gvt1.com", "redirector.gvt1-cn.com"
    )

    private fun isBenignContentCategory(category: String): Boolean {
        return category.equals("Content", ignoreCase = true)
    }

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

        // 5. First-Party App Backend (Inferred via package reverse-DNS; explicit telemetry subdomains still checked)
        if (domain != null && !isExplicitTrackerSubdomain(domain)) {
            for (fp in firstPartyDomains) {
                val cleanFp = fp.lowercase()
                if (domain == cleanFp || domain.endsWith(".$cleanFp")) {
                    return DynamicAuditResult(
                        packet = packet,
                        classification = DynamicThreatClassification.FIRST_PARTY,
                        threatLevel = DynamicThreatLevel.BENIGN,
                        domain = domain,
                        category = "Application Backend (Inferred)",
                        entity = "First-Party (Inferred)",
                        reason = "Domain inferred as first-party backend via app package reverse-DNS.",
                        isVerifiedExfiltration = false
                    )
                }
            }
        }

        // 5b. Benign Static Font / Image / System Asset CDNs
        if (domain != null && benignCdnDomains.contains(domain)) {
            return DynamicAuditResult(
                packet = packet,
                classification = DynamicThreatClassification.UNKNOWN_THIRD_PARTY,
                threatLevel = DynamicThreatLevel.LOW,
                domain = domain,
                category = "Static Asset / Font CDN",
                entity = "Content Delivery",
                reason = "Fetches standard fonts, images, or app media assets.",
                isVerifiedExfiltration = false
            )
        }

        // 6. Commercial Trackers & Ad Networks (Disconnect.me + EasyPrivacy Suffix Matching)
        if (domain != null) {
            val trackerMatch = matchDomainSuffix(domain)
            val epMatch = matchSetSuffix(domain, easyprivacySet)
            if (trackerMatch != null) {
                val (matchedKey, meta) = trackerMatch
                if (isBenignContentCategory(meta.category) && epMatch == null) {
                    return DynamicAuditResult(
                        packet = packet,
                        classification = DynamicThreatClassification.UNKNOWN_THIRD_PARTY,
                        threatLevel = DynamicThreatLevel.LOW,
                        domain = domain,
                        category = "Content / Cloud Service",
                        entity = meta.entity,
                        reason = "Connects to ${meta.entity} cloud/content service.",
                        isVerifiedExfiltration = false
                    )
                }

                val displayCategory = if (isBenignContentCategory(meta.category)) "Telemetry / Analytics" else meta.category
                val isVerified = staticTaintSources.isNotEmpty()
                val sourceSummary = staticTaintSources.take(2).joinToString(", ")
                val isSingleFeedDomainLevelOnly = isRootDomainKey(matchedKey) && epMatch == null && !hasTrackerKeyword(domain)
                val effectiveThreatLevel = when {
                    isSingleFeedDomainLevelOnly -> DynamicThreatLevel.MEDIUM
                    isVerified -> DynamicThreatLevel.HIGH
                    else -> DynamicThreatLevel.MEDIUM
                }
                val reasonText = when {
                    isSingleFeedDomainLevelOnly && isVerified ->
                        "Listed as $displayCategory (domain-level), owner unverified. Correlated static access: $sourceSummary."
                    isSingleFeedDomainLevelOnly ->
                        "Listed as $displayCategory (domain-level), owner unverified."
                    isVerified ->
                        "Correlated risk: App code accesses $sourceSummary toward a network sink and contacted ${meta.entity} ($displayCategory)."
                    else ->
                        "Contacts ${meta.entity} ${displayCategory.lowercase()} network (commonly used for ads or analytics)."
                }

                return DynamicAuditResult(
                    packet = packet,
                    classification = DynamicThreatClassification.COMMERCIAL_TRACKER,
                    threatLevel = effectiveThreatLevel,
                    domain = domain,
                    category = displayCategory,
                    entity = meta.entity,
                    reason = reasonText,
                    isVerifiedExfiltration = isVerified,
                    correlatedStaticSource = if (sourceSummary.isNotEmpty()) sourceSummary else null
                )
            }

            if (epMatch != null) {
                val isVerified = staticTaintSources.isNotEmpty()
                val sourceSummary = staticTaintSources.take(2).joinToString(", ")
                val reasonText = if (isVerified) {
                    "Correlated risk: App code accesses $sourceSummary and contacted tracking service ($epMatch)."
                } else {
                    "Contacts known tracking/telemetry domain ($epMatch)."
                }

                return DynamicAuditResult(
                    packet = packet,
                    classification = DynamicThreatClassification.COMMERCIAL_TRACKER,
                    threatLevel = if (isVerified) DynamicThreatLevel.HIGH else DynamicThreatLevel.MEDIUM,
                    domain = domain,
                    category = "Privacy / Telemetry",
                    entity = "Tracking Network",
                    reason = reasonText,
                    isVerifiedExfiltration = isVerified,
                    correlatedStaticSource = if (sourceSummary.isNotEmpty()) sourceSummary else null
                )
            }
        }

        // 7. Unclassified Third Party (Promote as correlated risk only when real privacy-to-network taint exists)
        if (domain != null && staticTaintSources.isNotEmpty()) {
            val sourceSummary = staticTaintSources.take(2).joinToString(", ")
            return DynamicAuditResult(
                packet = packet,
                classification = DynamicThreatClassification.UNKNOWN_THIRD_PARTY,
                threatLevel = DynamicThreatLevel.MEDIUM,
                domain = domain,
                category = "External Server + Privacy Path",
                entity = "External Server",
                reason = "Correlated risk: App code accesses $sourceSummary and connects to an external server.",
                isVerifiedExfiltration = true,
                correlatedStaticSource = sourceSummary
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

    private val trackerKeywordTokens = listOf(
        "analytics", "telemetry", "metrics", "appmetrica", "crashlytics",
        "pixel", "tracking", "tracker", "adservice", "adserver", "adsdk",
        "doubleclick", "logging", "beacon", "stats"
    )

    private fun hasTrackerKeyword(domain: String): Boolean {
        val labels = domain.lowercase().split(".")
        return labels.any { lbl ->
            lbl == "ad" || lbl == "ads" ||
                lbl.startsWith("ad-") || lbl.startsWith("ads-") || lbl.endsWith("-ads") || lbl.startsWith("ads") ||
                trackerKeywordTokens.any { tok -> lbl.contains(tok) }
        }
    }

    private fun isRootDomainKey(key: String): Boolean {
        val parts = key.lowercase().split(".")
        return parts.size <= 2 || (parts.size == 3 && parts[1].length <= 3 && parts[2].length == 2)
    }

    private fun isExplicitTrackerSubdomain(domain: String): Boolean {
        val labels = domain.lowercase().split(".")
        if (labels.size < 3) return easyprivacySet.contains(domain)
        val subLabels = labels.dropLast(2)
        if (subLabels.any { lbl -> lbl == "ad" || lbl == "ads" || trackerKeywordTokens.any { lbl.contains(it) } }) {
            return true
        }
        return easyprivacySet.contains(domain)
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
