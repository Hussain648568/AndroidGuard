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
        staticTaintSources: List<String> = emptyList(),
        packageName: String? = null,
        appLabel: String? = null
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
                correlatedRisk = staticTaintSources.isNotEmpty(),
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
                        correlatedRisk = staticTaintSources.isNotEmpty(),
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
                        correlatedRisk = staticTaintSources.isNotEmpty(),
                        correlatedStaticSource = staticTaintSources.firstOrNull()
                    )
                }
            }
        }

        // 2b. Check DNS Tunneling Heuristic (chosen thresholds: label > 50 or domain > 100)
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
                    correlatedRisk = staticTaintSources.isNotEmpty(),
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
                correlatedRisk = staticTaintSources.isNotEmpty(),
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
                correlatedRisk = staticTaintSources.isNotEmpty(),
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
                        correlatedRisk = false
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
                correlatedRisk = false
            )
        }

        // 6. Commercial Trackers & Ad Networks (Disconnect.me + EasyPrivacy Suffix Matching)
        if (domain != null) {
            val trackerMatch = matchDomainSuffix(domain)
            val epMatch = matchSetSuffix(domain, easyprivacySet)
            val sensitivity = classifySourceSensitivity(staticTaintSources)
            val hasStaticTaint = staticTaintSources.isNotEmpty()
            val sourceSummary = staticTaintSources.take(2).joinToString(", ")

            if (trackerMatch != null) {
                val (matchedKey, meta) = trackerMatch
                val hasKw = hasTrackerKeyword(domain)
                if (isBenignContentCategory(meta.category) && epMatch == null && !hasKw) {
                    return DynamicAuditResult(
                        packet = packet,
                        classification = DynamicThreatClassification.UNKNOWN_THIRD_PARTY,
                        threatLevel = DynamicThreatLevel.LOW,
                        domain = domain,
                        category = "Content / Cloud Service",
                        entity = meta.entity,
                        reason = "Connects to ${meta.entity} cloud/content service.",
                        correlatedRisk = false
                    )
                }

                val displayCategory = if (isBenignContentCategory(meta.category)) "Telemetry / Analytics" else meta.category
                val appTokens = extractAppIdentityTokens(packageName, appLabel)
                val regLabel = extractRegistrableLabel(matchedKey)
                val isPossibleOwnBrand = isRootDomainKey(matchedKey) &&
                    epMatch == null &&
                    !hasKw &&
                    regLabel.isNotEmpty() &&
                    appTokens.contains(regLabel)

                if (isPossibleOwnBrand) {
                    return DynamicAuditResult(
                        packet = packet,
                        classification = DynamicThreatClassification.COMMERCIAL_TRACKER,
                        threatLevel = if (hasStaticTaint && sensitivity == DynamicThreatLevel.LOW) DynamicThreatLevel.LOW else DynamicThreatLevel.MEDIUM,
                        domain = domain,
                        category = displayCategory,
                        entity = meta.entity,
                        reason = "Listed as $displayCategory (domain-level), owner unverified.",
                        correlatedRisk = false,
                        isOwnerUnverified = true,
                        correlatedStaticSource = null
                    )
                }

                val effectiveThreatLevel = if (!hasStaticTaint) DynamicThreatLevel.MEDIUM else sensitivity
                val reasonText = if (hasStaticTaint) {
                    "Correlated risk: App code accesses $sourceSummary toward a network sink and contacted ${meta.entity} ($displayCategory)."
                } else {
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
                    correlatedRisk = hasStaticTaint,
                    correlatedStaticSource = if (hasStaticTaint) sourceSummary else null
                )
            }

            if (epMatch != null) {
                val effectiveThreatLevel = if (!hasStaticTaint) DynamicThreatLevel.MEDIUM else sensitivity
                val reasonText = if (hasStaticTaint) {
                    "Correlated risk: App code accesses $sourceSummary and contacted tracking service ($epMatch)."
                } else {
                    "Contacts known tracking/telemetry domain ($epMatch)."
                }

                return DynamicAuditResult(
                    packet = packet,
                    classification = DynamicThreatClassification.COMMERCIAL_TRACKER,
                    threatLevel = effectiveThreatLevel,
                    domain = domain,
                    category = "Privacy / Telemetry",
                    entity = "Tracking Network",
                    reason = reasonText,
                    correlatedRisk = hasStaticTaint,
                    correlatedStaticSource = if (hasStaticTaint) sourceSummary else null
                )
            }
        }

        // 7. Unclassified External Host (no CORRELATED RISK tag and owner unverified)
        return DynamicAuditResult(
            packet = packet,
            classification = DynamicThreatClassification.UNKNOWN_THIRD_PARTY,
            threatLevel = DynamicThreatLevel.LOW,
            domain = domain ?: packet.dstIp,
            category = "External server (owner unverified)",
            entity = "External server (owner unverified)",
            reason = "External server contacted by app; domain ownership unverified.",
            correlatedRisk = false,
            isOwnerUnverified = true
        )
    }

    private val genericPackageTokens = setOf(
        "com", "org", "net", "io", "co", "pk", "ru", "uk", "de",
        "app", "android", "mobile", "client", "free", "pro", "lite",
        "beta", "main", "ui", "sdk", "official", "new", "the",
        "for", "and", "inc", "ltd", "llc", "dev", "studio", "apps", "tech"
    )

    private fun extractAppIdentityTokens(packageName: String?, appLabel: String?): Set<String> {
        val tokens = mutableSetOf<String>()
        packageName?.lowercase()?.split(Regex("[^a-z0-9]+"))?.forEach { tok ->
            if (tok.length >= 3 && !genericPackageTokens.contains(tok)) tokens.add(tok)
        }
        appLabel?.lowercase()?.split(Regex("[^a-z0-9]+"))?.forEach { tok ->
            if (tok.length >= 3 && !genericPackageTokens.contains(tok)) tokens.add(tok)
        }
        return tokens
    }

    private fun extractRegistrableLabel(matchedKey: String): String {
        val parts = matchedKey.lowercase().split(".")
        if (parts.size <= 2) return parts.firstOrNull() ?: ""
        if (parts.size == 3 && parts[1].length <= 3 && parts[2].length == 2) return parts[0]
        return parts[parts.size - 2]
    }

    private fun classifySourceSensitivity(sources: List<String>): DynamicThreatLevel {
        if (sources.isEmpty()) return DynamicThreatLevel.MEDIUM
        val highKeywords = listOf(
            "imei", "sim", "telephony", "getdeviceid", "getsubscriberid",
            "gps", "location", "contact", "account", "email",
            "advertising", "android id", "gaid", "wi-fi", "mac",
            "camera", "microphone", "clipboard", "device hardware id"
        )
        val mediumKeywords = listOf("database", "cursor", "contentresolver", "sqlite", "user records")

        var hasMedium = false
        for (src in sources) {
            val lower = src.lowercase()
            if (highKeywords.any { lower.contains(it) }) return DynamicThreatLevel.HIGH
            if (mediumKeywords.any { lower.contains(it) }) hasMedium = true
            else if (!lower.contains("file") && !lower.contains("storage")) hasMedium = true
        }
        return if (hasMedium) DynamicThreatLevel.MEDIUM else DynamicThreatLevel.LOW
    }

    private fun detectDnsTunneling(domain: String, packet: ParsedNetworkPacket): String? {
        if (packet.dnsQtype == null) return null
        val labels = domain.split(".")
        val maxLabel = labels.maxOfOrNull { it.length } ?: 0
        // Conservative heuristic thresholds chosen below RFC 1035 maximums (63-char label, 253-char domain name)
        if (domain.length > 100 || maxLabel > 50) {
            return "Abnormally long DNS query (${domain.length} chars, max label $maxLabel chars; heuristic thresholds 100/50 below RFC 1035 limits 253/63) indicative of DNS tunneling."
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
