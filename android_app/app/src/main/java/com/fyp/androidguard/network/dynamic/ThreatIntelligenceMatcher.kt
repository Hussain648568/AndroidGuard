package com.fyp.androidguard.network.dynamic

import android.content.Context
import com.google.gson.Gson
import java.io.File
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets

class ThreatIntelligenceMatcher(
    private val context: Context? = null,
    private val catalogFilePath: String? = null
) {

    private var catalog: ThreatIntelligenceCatalog? = null
    private val trackersMap = mutableMapOf<String, TrackerMetadata>()
    private val easyprivacySet = mutableSetOf<String>()
    private val benignCdnSet = mutableSetOf<String>()
    private val malwareC2Set = mutableSetOf<String>()
    private val dynamicDnsList = mutableListOf<String>()
    private val exfilBinsList = mutableListOf<String>()
    private val suspiciousPortsSet = mutableSetOf(21, 23, 1337, 4444, 5555, 6667, 8888, 9999, 31337)

    private fun isBenignContentCategory(category: String): Boolean {
        return category.equals("Content", ignoreCase = true)
    }

    init {
        loadIntelligenceCatalog()
    }

    private fun applyCatalog(cat: ThreatIntelligenceCatalog) {
        catalog = cat
        trackersMap.putAll(cat.trackers)
        cat.easyprivacyDomains?.let { easyprivacySet.addAll(it) }
        cat.benignCdnDomains?.let { list -> list.forEach { benignCdnSet.add(it.lowercase()) } }
        malwareC2Set.addAll(cat.malwareC2Domains)
        dynamicDnsList.addAll(cat.dynamicDnsSuffixes)
        exfilBinsList.addAll(cat.exfiltrationBins)
        suspiciousPortsSet.addAll(cat.suspiciousPorts)
    }

    private fun loadIntelligenceCatalog() {
        if (!catalogFilePath.isNullOrBlank()) {
            try {
                File(catalogFilePath).inputStream().use { stream ->
                    InputStreamReader(stream, StandardCharsets.UTF_8).use { reader ->
                        Gson().fromJson(reader, ThreatIntelligenceCatalog::class.java)?.let { applyCatalog(it) }
                        return
                    }
                }
            } catch (_: Exception) {
                loadMinimalFallbacks()
                return
            }
        }

        if (context == null) {
            loadMinimalFallbacks()
            return
        }

        try {
            context.assets.open("threat_intelligence.json").use { stream ->
                InputStreamReader(stream, StandardCharsets.UTF_8).use { reader ->
                    Gson().fromJson(reader, ThreatIntelligenceCatalog::class.java)?.let { applyCatalog(it) }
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
        benignCdnSet.addAll(listOf(
            "fonts.gstatic.com", "fonts.googleapis.com", "www.gstatic.com",
            "lh3.googleusercontent.com", "redirector.gvt1.com"
        ))

        malwareC2Set.add("evil-c2-server.duckdns.org")
        malwareC2Set.add("stealer-exfil.ngrok.io")
        malwareC2Set.add("0x0x0pp.duckdns.org")

        dynamicDnsList.addAll(listOf("duckdns.org", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "loca.lt", "serveo.net", "no-ip.com", "ddns.net"))
        exfilBinsList.addAll(listOf("webhook.site", "requestcatcher.com", "pipedream.net", "beeceptor.com"))
    }

    companion object {
        // Chosen heuristic thresholds (not a protocol standard): flags unclassified hosts uploading
        // >= 100 KB and >= 5x the median upload volume of peer hosts in the session.
        const val HIGH_UPLOAD_MIN_BYTES = 100L * 1024L
        const val HIGH_UPLOAD_MEDIAN_MULTIPLIER = 5L

        fun isHighUploadUnclassified(
            bytesSent: Long,
            isOwnerUnverified: Boolean,
            otherBytesSent: List<Long>
        ): Boolean {
            if (!isOwnerUnverified || bytesSent < HIGH_UPLOAD_MIN_BYTES || otherBytesSent.isEmpty()) {
                return false
            }
            val sorted = otherBytesSent.sorted()
            val median = sorted[sorted.size / 2]
            val threshold = maxOf(HIGH_UPLOAD_MIN_BYTES, HIGH_UPLOAD_MEDIAN_MULTIPLIER * maxOf(1L, median))
            return bytesSent >= threshold
        }
    }

    fun evaluatePacket(
        packet: ParsedNetworkPacket,
        firstPartyDomains: List<String> = emptyList(),
        staticTaintSources: List<String> = emptyList(),
        packageName: String? = null,
        appLabel: String? = null
    ): DynamicAuditResult {
        val domain = packet.domain?.lowercase()
        val hasIdentifiedSensitive = hasIdentifiedSensitiveSource(staticTaintSources)
        val identifiedSources = filterIdentifiedSources(staticTaintSources)
        val identifiedSummary = identifiedSources.take(2).joinToString(", ")
        val firstIdentified = identifiedSources.firstOrNull()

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
                correlatedRisk = hasIdentifiedSensitive,
                correlatedStaticSource = firstIdentified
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
                        correlatedRisk = hasIdentifiedSensitive,
                        correlatedStaticSource = firstIdentified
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
                        correlatedRisk = hasIdentifiedSensitive,
                        correlatedStaticSource = firstIdentified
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
                    threatLevel = if (hasIdentifiedSensitive) DynamicThreatLevel.CRITICAL else DynamicThreatLevel.HIGH,
                    domain = domain,
                    category = "DNS Exfiltration / Tunneling",
                    entity = "Protocol Anomaly",
                    reason = tunnelReason,
                    correlatedRisk = hasIdentifiedSensitive,
                    correlatedStaticSource = firstIdentified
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
                correlatedRisk = hasIdentifiedSensitive,
                correlatedStaticSource = firstIdentified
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
                correlatedRisk = hasIdentifiedSensitive,
                correlatedStaticSource = firstIdentified ?: packet.detectedPii.firstOrNull()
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

        // 5b. Benign Static Font / Image / Library / Media CDNs (catalog-loaded, suffix-matched)
        if (domain != null && !hasTrackerKeyword(domain) && matchSetSuffix(domain, benignCdnSet) != null) {
            return DynamicAuditResult(
                packet = packet,
                classification = DynamicThreatClassification.UNKNOWN_THIRD_PARTY,
                threatLevel = DynamicThreatLevel.LOW,
                domain = domain,
                category = "Static Asset / Font CDN",
                entity = "Content Delivery",
                reason = "Fetches standard fonts, images, libraries, or media assets.",
                correlatedRisk = false
            )
        }

        // 6. Commercial Trackers & Ad Networks (Disconnect.me + EasyPrivacy Suffix Matching)
        if (domain != null) {
            val trackerMatch = matchDomainSuffix(domain)
            val epMatch = matchSetSuffix(domain, easyprivacySet)
            val sensitivity = classifySourceSensitivity(staticTaintSources)
            val hasStaticTaint = staticTaintSources.isNotEmpty()
            val hasKw = hasTrackerKeyword(domain)

            if (trackerMatch != null) {
                val (matchedKey, meta) = trackerMatch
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
                val reasonText = if (hasIdentifiedSensitive) {
                    "Correlated risk: App code accesses $identifiedSummary toward a network sink and contacted ${meta.entity} ($displayCategory)."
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
                    correlatedRisk = hasIdentifiedSensitive,
                    correlatedStaticSource = if (hasIdentifiedSensitive) identifiedSummary else null
                )
            }

            if (epMatch != null) {
                val effectiveThreatLevel = if (!hasStaticTaint) DynamicThreatLevel.MEDIUM else sensitivity
                val reasonText = if (hasIdentifiedSensitive) {
                    "Correlated risk: App code accesses $identifiedSummary and contacted tracking service ($epMatch)."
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
                    correlatedRisk = hasIdentifiedSensitive,
                    correlatedStaticSource = if (hasIdentifiedSensitive) identifiedSummary else null
                )
            }

            // 6b. Hardened Brand-token First-Party Inference (applied ONLY after feeds; strict label & TLD guards)
            val brandTokens = extractBrandTokens(packageName, appLabel)
            val domainRegLabel = extractRegistrableLabel(domain)
            if (!hasKw && brandTokens.isNotEmpty() && domainRegLabel.isNotEmpty() &&
                isBrandTokenEligibleDomain(domain) &&
                brandTokens.any { tok -> matchesBrandTokenLabel(domainRegLabel, tok) }
            ) {
                return DynamicAuditResult(
                    packet = packet,
                    classification = DynamicThreatClassification.FIRST_PARTY,
                    threatLevel = DynamicThreatLevel.BENIGN,
                    domain = domain,
                    category = "Application Backend (Inferred)",
                    entity = "First-Party (Inferred)",
                    reason = "Domain matched distinctive brand token from app package or label.",
                    correlatedRisk = false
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

    private val brandExtraStoplist = setOf(
        "startup", "google", "apple", "amazon", "microsoft", "meta", "facebook",
        "yahoo", "example", "sample", "demo", "test", "testing", "dummy",
        "calendar", "compass", "viewer", "browser", "player", "reader",
        "manager", "helper", "weather", "camera", "gallery", "music",
        "video", "media", "cloud", "server", "service", "services", "online",
        "store", "shop", "tools", "local", "localhost", "global", "smart", "digital"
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

    private val brandBackendWords = listOf("app", "apps", "api", "cdn", "cloud", "mobile", "services")

    private val suspiciousFreeTlds = setOf(
        "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click",
        "work", "buzz", "rest", "cfd", "icu", "cam", "cyou", "kim",
        "bid", "win", "loan", "download", "review", "racing", "party",
        "trade", "date", "faith", "science", "men", "stream", "pw"
    )

    private fun matchesBrandTokenLabel(regLabel: String, tok: String): Boolean {
        if (regLabel.length < 5 || genericPackageTokens.contains(regLabel) || brandExtraStoplist.contains(regLabel)) {
            return false
        }
        if (regLabel == tok) return true
        for (word in brandBackendWords) {
            if (regLabel == "$tok$word" || regLabel == "$word$tok" ||
                regLabel == "$tok-$word" || regLabel == "$word-$tok"
            ) {
                return true
            }
            if (tok == "$regLabel$word" || tok == "$word$regLabel" ||
                tok == "$regLabel-$word" || tok == "$word-$regLabel"
            ) {
                return true
            }
        }
        return false
    }

    private fun isBrandTokenEligibleDomain(domain: String): Boolean {
        if (!domain.contains(".")) return false
        val tld = domain.substringAfterLast(".").lowercase()
        if (suspiciousFreeTlds.contains(tld)) return false
        if (malwareC2Set.contains(domain)) return false
        if (dynamicDnsList.any { ddns -> domain == ddns || domain.endsWith(".$ddns") }) return false
        if (exfilBinsList.any { bin -> domain == bin || domain.endsWith(".$bin") }) return false
        if (matchDomainSuffix(domain) != null || matchSetSuffix(domain, easyprivacySet) != null) return false
        return true
    }

    private fun extractBrandTokens(packageName: String?, appLabel: String?): Set<String> {
        val tokens = mutableSetOf<String>()
        packageName?.lowercase()?.split(Regex("[^a-z0-9]+"))?.forEach { tok ->
            if (tok.length >= 5 && !genericPackageTokens.contains(tok) && !brandExtraStoplist.contains(tok)) tokens.add(tok)
        }
        appLabel?.lowercase()?.split(Regex("[^a-z0-9]+"))?.forEach { tok ->
            if (tok.length >= 5 && !genericPackageTokens.contains(tok) && !brandExtraStoplist.contains(tok)) tokens.add(tok)
        }
        return tokens
    }

    private fun extractRegistrableLabel(matchedKey: String): String {
        val parts = matchedKey.lowercase().split(".")
        if (parts.size <= 2) return parts.firstOrNull() ?: ""
        if (parts.size >= 3 && parts[parts.size - 2].length <= 3 && parts.last().length == 2) {
            return parts[parts.size - 3]
        }
        return parts[parts.size - 2]
    }

    private fun filterIdentifiedSources(sources: List<String>): List<String> {
        return sources.filter { src ->
            val low = src.lowercase()
            !(low.contains("file") && low.contains("storage"))
        }
    }

    private fun hasIdentifiedSensitiveSource(sources: List<String>): Boolean {
        return filterIdentifiedSources(sources).isNotEmpty()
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

    private val trackerExactTokens = setOf(
        "ad", "ads", "analytics", "telemetry", "metrics", "appmetrica", "crashlytics",
        "pixel", "tracking", "tracker", "adservice", "adserver", "adsdk",
        "doubleclick", "logging", "beacon", "stats"
    )

    private val trackerTokenSuffixes = listOf(
        "appmetrica", "crashlytics", "doubleclick", "adservice", "adserver", "adsdk"
    )

    private fun labelHasTrackerToken(label: String): Boolean {
        val tokens = label.lowercase().split('-', '_')
        return tokens.any { tok ->
            tok.isNotEmpty() && (
                trackerExactTokens.contains(tok) ||
                    trackerTokenSuffixes.any { sfx -> tok.endsWith(sfx) }
                )
        }
    }

    private fun hasTrackerKeyword(domain: String): Boolean {
        return domain.lowercase().split(".").any { lbl -> labelHasTrackerToken(lbl) }
    }

    private fun isRootDomainKey(key: String): Boolean {
        val parts = key.lowercase().split(".")
        return parts.size <= 2 || (parts.size == 3 && parts[1].length <= 3 && parts[2].length == 2)
    }

    private fun isExplicitTrackerSubdomain(domain: String): Boolean {
        val labels = domain.lowercase().split(".")
        if (labels.size < 3) return easyprivacySet.contains(domain)
        val subLabels = labels.dropLast(2)
        if (subLabels.any { lbl -> labelHasTrackerToken(lbl) }) {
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
