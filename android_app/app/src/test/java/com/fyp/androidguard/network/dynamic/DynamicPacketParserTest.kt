package com.fyp.androidguard.network.dynamic

import com.fyp.androidguard.services.DynamicAuditManager
import org.junit.Assert.*
import org.junit.Test
import java.nio.ByteBuffer

class DynamicPacketParserTest {

    private fun buildIpv4Packet(proto: Int, srcIp: ByteArray, dstIp: ByteArray, payload: ByteArray): ByteArray {
        val totalLen = 20 + payload.size
        val buffer = ByteBuffer.allocate(totalLen)
        buffer.put(((4 shl 4) or 5).toByte()) // version 4, IHL 5
        buffer.put(0.toByte()) // TOS
        buffer.putShort(totalLen.toShort())
        buffer.putShort(12345.toShort()) // ID
        buffer.putShort(0.toShort()) // Flags/Frag
        buffer.put(64.toByte()) // TTL
        buffer.put(proto.toByte())
        buffer.putShort(0.toShort()) // Checksum
        buffer.put(srcIp)
        buffer.put(dstIp)
        buffer.put(payload)
        return buffer.array()
    }

    private fun buildUdpDnsQuery(qname: String, qtype: Short = 1): ByteArray {
        val qnameBytes = mutableListOf<Byte>()
        for (part in qname.split(".")) {
            val partBytes = part.toByteArray(Charsets.US_ASCII)
            qnameBytes.add(partBytes.size.toByte())
            for (b in partBytes) qnameBytes.add(b)
        }
        qnameBytes.add(0.toByte()) // null terminator
        val qnameArr = qnameBytes.toByteArray()

        val dnsPayloadLen = 12 + qnameArr.size + 4
        val udpLen = 8 + dnsPayloadLen
        val buffer = ByteBuffer.allocate(udpLen)

        // UDP Header
        buffer.putShort(54321.toShort()) // SrcPort
        buffer.putShort(53.toShort()) // DstPort
        buffer.putShort(udpLen.toShort())
        buffer.putShort(0.toShort()) // Checksum

        // DNS Header (12 bytes)
        buffer.putShort(0x1234.toShort()) // ID
        buffer.putShort(0x0100.toShort()) // Flags (RD=1)
        buffer.putShort(1.toShort()) // QDCOUNT
        buffer.putShort(0.toShort())
        buffer.putShort(0.toShort())
        buffer.putShort(0.toShort())

        buffer.put(qnameArr)
        buffer.putShort(qtype) // QTYPE
        buffer.putShort(1.toShort()) // QCLASS IN

        return buffer.array()
    }

    @Test
    fun testUdpDnsParsing() {
        val srcIp = byteArrayOf(10, 0, 0, 2)
        val dstIp = byteArrayOf(8, 8, 8, 8)
        val udpDns = buildUdpDnsQuery("graph.facebook.com")
        val packet = buildIpv4Packet(17, srcIp, dstIp, udpDns)

        val parsed = DynamicPacketParser.parse(packet)
        assertNotNull(parsed)
        assertEquals(DynamicProtocolType.UDP, parsed?.protocol)
        assertEquals("10.0.0.2", parsed?.srcIp)
        assertEquals("8.8.8.8", parsed?.dstIp)
        assertEquals(53, parsed?.dstPort)
        assertEquals("graph.facebook.com", parsed?.domain)
        assertEquals(1, parsed?.dnsQtype)
    }

    @Test
    fun testThreatMatcherEvaluation() {
        val matcher = ThreatIntelligenceMatcher() // uses bundled minimal fallbacks
        val packet = ParsedNetworkPacket(
            protocol = DynamicProtocolType.TCP,
            srcIp = "10.0.0.1",
            dstIp = "142.250.1.1",
            srcPort = 40001,
            dstPort = 443,
            rawLength = 120,
            payloadLength = 100,
            domain = "graph.facebook.com",
            sni = "graph.facebook.com"
        )

        // 1. Without static taint
        val res1 = matcher.evaluatePacket(packet)
        assertEquals(DynamicThreatClassification.COMMERCIAL_TRACKER, res1.classification)
        assertEquals(DynamicThreatLevel.MEDIUM, res1.threatLevel)
        assertEquals("Meta", res1.entity)
        assertFalse(res1.correlatedRisk)

        // 2. With static taint correlation
        val res2 = matcher.evaluatePacket(packet, staticTaintSources = listOf("TelephonyManager.getDeviceId() -> IMEI"))
        assertEquals(DynamicThreatClassification.COMMERCIAL_TRACKER, res2.classification)
        assertEquals(DynamicThreatLevel.HIGH, res2.threatLevel)
        assertTrue(res2.correlatedRisk)
        assertEquals("TelephonyManager.getDeviceId() -> IMEI", res2.correlatedStaticSource)
    }

    @Test
    fun testAttackerDynamicDnsDetection() {
        val matcher = ThreatIntelligenceMatcher()
        val packet = ParsedNetworkPacket(
            protocol = DynamicProtocolType.TCP,
            srcIp = "10.0.0.1",
            dstIp = "192.0.2.1",
            srcPort = 40003,
            dstPort = 443,
            rawLength = 150,
            payloadLength = 110,
            domain = "exfil-stealer.duckdns.org",
            sni = "exfil-stealer.duckdns.org"
        )
        val res = matcher.evaluatePacket(packet)
        assertEquals(DynamicThreatClassification.SUSPICIOUS_INFRASTRUCTURE, res.classification)
        assertEquals(DynamicThreatLevel.CRITICAL, res.threatLevel)
    }

    @Test
    fun testVpnPacketBuilderRoundTrip() {
        val srcIp = byteArrayOf(8, 8, 8, 8)
        val dstIp = byteArrayOf(10, 0, 0, 2)
        val payload = "hello-dns".toByteArray()

        val udpPacket = VpnPacketBuilder.buildUdpPacket(srcIp, dstIp, 53, 54321, payload)
        val parsedUdp = DynamicPacketParser.parse(udpPacket)
        assertNotNull(parsedUdp)
        assertEquals(DynamicProtocolType.UDP, parsedUdp?.protocol)
        assertEquals("8.8.8.8", parsedUdp?.srcIp)
        assertEquals("10.0.0.2", parsedUdp?.dstIp)
        assertEquals(53, parsedUdp?.srcPort)
        assertEquals(54321, parsedUdp?.dstPort)
        assertEquals(payload.size, parsedUdp?.payloadLength)

        val tcpPacket = VpnPacketBuilder.buildTcpPacket(
            srcIp, dstIp, 443, 49152, 1000L, 2000L,
            VpnPacketBuilder.TCP_SYN or VpnPacketBuilder.TCP_ACK
        )
        val parsedTcp = DynamicPacketParser.parse(tcpPacket)
        assertNotNull(parsedTcp)
        assertEquals(DynamicProtocolType.TCP, parsedTcp?.protocol)
        assertEquals(443, parsedTcp?.srcPort)
        assertEquals(49152, parsedTcp?.dstPort)
    }

    @Test
    fun testEasyPrivacyDnsTunnelingAndTaintPromotion() {
        val matcher = ThreatIntelligenceMatcher()

        // 1. EasyPrivacy match
        val epPacket = ParsedNetworkPacket(
            protocol = DynamicProtocolType.TCP,
            srcIp = "10.0.0.1",
            dstIp = "151.101.65.164",
            srcPort = 40007,
            dstPort = 443,
            rawLength = 150,
            payloadLength = 110,
            domain = "a.et.nytimes.com",
            sni = "a.et.nytimes.com"
        )
        val epRes = matcher.evaluatePacket(epPacket)
        assertEquals(DynamicThreatClassification.COMMERCIAL_TRACKER, epRes.classification)
        assertEquals("Tracking Network", epRes.entity)

        // 2. Strict DNS Tunneling (>50 char label)
        val longLabel = "b".repeat(55) + ".custom-exfil.org"
        val dnsPacket = ParsedNetworkPacket(
            protocol = DynamicProtocolType.UDP,
            srcIp = "10.0.0.1",
            dstIp = "8.8.8.8",
            srcPort = 52000,
            dstPort = 53,
            rawLength = 140,
            payloadLength = 110,
            domain = longLabel,
            dnsQtype = 1
        )
        val dnsRes = matcher.evaluatePacket(dnsPacket)
        assertEquals(DynamicThreatClassification.SUSPICIOUS_INFRASTRUCTURE, dnsRes.classification)
        assertEquals(DynamicThreatLevel.HIGH, dnsRes.threatLevel)

        // 3. Unknown third-party never receives CORRELATED RISK tag even with static taint
        val undeclaredPacket = ParsedNetworkPacket(
            protocol = DynamicProtocolType.TCP,
            srcIp = "10.0.0.1",
            dstIp = "203.0.113.50",
            srcPort = 40008,
            dstPort = 443,
            rawLength = 150,
            payloadLength = 110,
            domain = "api.undeclared-endpoint.io",
            sni = "api.undeclared-endpoint.io"
        )
        val taintedRes = matcher.evaluatePacket(
            undeclaredPacket,
            staticTaintSources = listOf("LocationManager.getLastKnownLocation()")
        )
        assertEquals(DynamicThreatClassification.UNKNOWN_THIRD_PARTY, taintedRes.classification)
        assertEquals(DynamicThreatLevel.LOW, taintedRes.threatLevel)
        assertFalse(taintedRes.correlatedRisk)
        assertTrue(taintedRes.isOwnerUnverified)
        assertNull(taintedRes.correlatedStaticSource)
    }

    @Test
    fun testDynamicAuditSessionSummaryAggregation() {
        DynamicAuditManager.startSession("com.test.demo", "Demo App")
        val matcher = ThreatIntelligenceMatcher()

        val p1 = ParsedNetworkPacket(
            protocol = DynamicProtocolType.TCP,
            srcIp = "10.0.0.1",
            dstIp = "1.1.1.1",
            srcPort = 40010,
            dstPort = 443,
            rawLength = 120,
            payloadLength = 80,
            domain = "graph.facebook.com",
            sni = "graph.facebook.com"
        )
        val p2 = ParsedNetworkPacket(
            protocol = DynamicProtocolType.TCP,
            srcIp = "10.0.0.1",
            dstIp = "2.2.2.2",
            srcPort = 40011,
            dstPort = 443,
            rawLength = 120,
            payloadLength = 80,
            domain = "exfil.webhook.site",
            sni = "exfil.webhook.site"
        )

        DynamicAuditManager.recordEvent(matcher.evaluatePacket(p1))
        DynamicAuditManager.recordEvent(matcher.evaluatePacket(p2))
        DynamicAuditManager.recordFlowBytes("graph.facebook.com", 500L, 1200L)
        DynamicAuditManager.recordFlowBytes("exfil.webhook.site", 2048L, 256L)
        DynamicAuditManager.stopSession()

        val summary = DynamicAuditManager.buildSessionSummary()
        assertNotNull(summary)
        assertEquals("Demo App", summary?.appName)
        assertEquals(2, summary?.totalPackets)
        assertEquals(1, summary?.trackerCount)
        assertEquals(1, summary?.criticalAlertsCount)
        assertEquals(2548L, summary?.totalBytesSent)
        assertEquals(1456L, summary?.totalBytesReceived)
        assertEquals(2, summary?.flows?.size)
        // Highest threat (CRITICAL) sorts first
        assertEquals("exfil.webhook.site", summary?.flows?.first()?.domain)
    }

    @Test
    fun testConfirmedVsCorrelatedAndBenignCdnZeroFalsePositives() {
        val matcher = ThreatIntelligenceMatcher()

        // 1. Plaintext HTTP PII -> Confirmed cleartext leak (no static taint needed)
        val httpLeak = ParsedNetworkPacket(
            protocol = DynamicProtocolType.TCP,
            srcIp = "10.0.0.2",
            dstIp = "203.0.113.10",
            srcPort = 41000,
            dstPort = 80,
            rawLength = 220,
            payloadLength = 180,
            domain = "collect.test-http.com",
            httpHost = "collect.test-http.com",
            isPlaintextHttp = true,
            detectedPii = listOf("imei", "lat")
        )
        val resHttp = matcher.evaluatePacket(httpLeak)
        assertEquals(DynamicThreatClassification.PLAINTEXT_PII, resHttp.classification)
        assertEquals(DynamicThreatLevel.HIGH, resHttp.threatLevel)
        assertFalse(resHttp.correlatedRisk)

        // 2. HTTPS Tracker + static source -> Correlated risk with clear explanation
        val trackerHttps = ParsedNetworkPacket(
            protocol = DynamicProtocolType.TCP,
            srcIp = "10.0.0.2",
            dstIp = "142.250.1.5",
            srcPort = 41001,
            dstPort = 443,
            rawLength = 140,
            payloadLength = 100,
            domain = "graph.facebook.com",
            sni = "graph.facebook.com"
        )
        val resCorr = matcher.evaluatePacket(trackerHttps, staticTaintSources = listOf("GPS Location Data"))
        assertEquals(DynamicThreatClassification.COMMERCIAL_TRACKER, resCorr.classification)
        assertEquals(DynamicThreatLevel.HIGH, resCorr.threatLevel)
        assertTrue(resCorr.correlatedRisk)
        assertTrue(resCorr.reason.contains("Correlated risk"))

        // 3. Benign font CDN even when static file taint exists -> Zero false positive
        val fontCdn = ParsedNetworkPacket(
            protocol = DynamicProtocolType.TCP,
            srcIp = "10.0.0.2",
            dstIp = "142.250.1.9",
            srcPort = 41002,
            dstPort = 443,
            rawLength = 130,
            payloadLength = 90,
            domain = "fonts.gstatic.com",
            sni = "fonts.gstatic.com"
        )
        val resFont = matcher.evaluatePacket(fontCdn, staticTaintSources = listOf("Device Files & Storage"))
        assertEquals(DynamicThreatLevel.LOW, resFont.threatLevel)
        assertFalse(resFont.correlatedRisk)
    }

    @Test
    fun testOwnBrandRootCapSensitivityAndKeywordRules() {
        val matcher = ThreatIntelligenceMatcher()

        // 1. Generic product word must NOT whitelist weather.com
        DynamicAuditManager.startSession("com.mystudio.weather", "Weather Pro")
        val weatherHints = DynamicAuditManager.getFirstPartyHints()
        assertEquals(listOf("mystudio.com"), weatherHints)
        val basePacket = ParsedNetworkPacket(
            protocol = DynamicProtocolType.TCP,
            srcIp = "10.0.0.2",
            dstIp = "23.1.2.3",
            srcPort = 42000,
            dstPort = 443,
            rawLength = 120,
            payloadLength = 80,
            domain = "weather.com",
            sni = "weather.com"
        )
        assertNotEquals(
            DynamicThreatClassification.FIRST_PARTY,
            matcher.evaluatePacket(basePacket, firstPartyDomains = weatherHints).classification
        )
        DynamicAuditManager.stopSession()

        // 2. Own-brand root Disconnect match is NEVER whitelisted and capped at MEDIUM (no CORRELATED RISK)
        val ownBrandPacket = basePacket.copy(domain = "m.facebook.com", sni = "m.facebook.com")
        val resOwn = matcher.evaluatePacket(
            ownBrandPacket,
            packageName = "com.acme.facebook",
            appLabel = "Facebook Lite",
            staticTaintSources = listOf("GPS Location Data")
        )
        assertEquals(DynamicThreatClassification.COMMERCIAL_TRACKER, resOwn.classification)
        assertEquals(DynamicThreatLevel.MEDIUM, resOwn.threatLevel)
        assertTrue(resOwn.isOwnerUnverified)
        assertFalse(resOwn.correlatedRisk)

        // 3. Unrelated Disconnect root match keeps normal sensitivity-based HIGH severity
        val nonOwnRes = matcher.evaluatePacket(
            ownBrandPacket,
            packageName = "com.acme.shop",
            appLabel = "ShopDemo",
            staticTaintSources = listOf("GPS Location Data")
        )
        assertEquals(DynamicThreatClassification.COMMERCIAL_TRACKER, nonOwnRes.classification)
        assertEquals(DynamicThreatLevel.HIGH, nonOwnRes.threatLevel)
        assertTrue(nonOwnRes.correlatedRisk)
        assertFalse(nonOwnRes.isOwnerUnverified)

        // 4. Source sensitivity tiers on trackers: DB -> MEDIUM, files-only -> LOW
        val resDb = matcher.evaluatePacket(
            ownBrandPacket,
            packageName = "com.acme.shop",
            staticTaintSources = listOf("Stored App Database / User Records")
        )
        assertEquals(DynamicThreatLevel.MEDIUM, resDb.threatLevel)
        assertTrue(resDb.correlatedRisk)

        val resFiles = matcher.evaluatePacket(
            ownBrandPacket,
            packageName = "com.acme.shop",
            staticTaintSources = listOf("Device Files & Storage")
        )
        assertEquals(DynamicThreatLevel.LOW, resFiles.threatLevel)
        assertFalse(resFiles.correlatedRisk)
        assertNull(resFiles.correlatedStaticSource)

        // 5. Tracker keyword keeps HIGH even when domain matches own brand token
        val kwPacket = basePacket.copy(domain = "analytics.facebook.com", sni = "analytics.facebook.com")
        val resKw = matcher.evaluatePacket(
            kwPacket,
            packageName = "com.acme.facebook",
            staticTaintSources = listOf("GPS Location Data")
        )
        assertEquals(DynamicThreatLevel.HIGH, resKw.threatLevel)
        assertTrue(resKw.correlatedRisk)
    }

    @Test
    fun testV13TokenKeywordsBrandInferenceSeedsAndHeuristics() {
        val catalogPath = listOf(
            "src/main/assets/threat_intelligence.json",
            "app/src/main/assets/threat_intelligence.json"
        ).firstOrNull { java.io.File(it).exists() }
        assertNotNull("Catalog JSON must exist for unit tests", catalogPath)

        val matcher = ThreatIntelligenceMatcher(catalogFilePath = catalogPath)
        fun pkt(dom: String) = ParsedNetworkPacket(
            protocol = DynamicProtocolType.TCP,
            srcIp = "10.0.0.2",
            dstIp = "93.184.216.34",
            srcPort = 43000,
            dstPort = 443,
            rawLength = 120,
            payloadLength = 80,
            domain = dom,
            sni = dom
        )

        // 1. Token-level keyword matching avoids substring false positives like issuetracker
        val issueRes = matcher.evaluatePacket(pkt("issuetracker.google.com"), staticTaintSources = listOf("GPS Location Data"))
        assertEquals(DynamicThreatClassification.UNKNOWN_THIRD_PARTY, issueRes.classification)
        assertEquals(DynamicThreatLevel.LOW, issueRes.threatLevel)
        assertFalse(issueRes.correlatedRisk)

        listOf("report.appmetrica.yandex.net", "ads.vungle.com", "firebase-settings.crashlytics.com").forEach { tr ->
            assertEquals(DynamicThreatClassification.COMMERCIAL_TRACKER, matcher.evaluatePacket(pkt(tr)).classification)
        }

        // 2. Brand-token first-party inference (hardened: exact or controlled backend word; free TLDs & feeds rejected)
        val inDriverRes = matcher.evaluatePacket(
            pkt("api-gw-cf.sa.apse1.aws.indriverapp.com"),
            packageName = "sinet.startup.inDriver",
            appLabel = "inDrive"
        )
        assertEquals(DynamicThreatClassification.FIRST_PARTY, inDriverRes.classification)
        assertEquals(DynamicThreatLevel.BENIGN, inDriverRes.threatLevel)

        val inDriveRes = matcher.evaluatePacket(
            pkt("indrive.com"),
            packageName = "sinet.startup.inDriver",
            appLabel = "inDrive"
        )
        assertEquals(DynamicThreatClassification.FIRST_PARTY, inDriveRes.classification)

        val samsungRes = matcher.evaluatePacket(
            pkt("vas.samsungapps.com"),
            packageName = "com.samsung.android.calendar",
            appLabel = "Calendar"
        )
        assertEquals(DynamicThreatClassification.FIRST_PARTY, samsungRes.classification)

        val youtubeAdRes = matcher.evaluatePacket(
            pkt("doubleclick.net"),
            firstPartyDomains = listOf("google.com"),
            packageName = "com.google.android.youtube",
            appLabel = "YouTube"
        )
        assertEquals(DynamicThreatClassification.COMMERCIAL_TRACKER, youtubeAdRes.classification)

        val exampleRes = matcher.evaluatePacket(
            pkt("example.com"),
            packageName = "com.example.app",
            appLabel = "Example"
        )
        assertNotEquals(DynamicThreatClassification.FIRST_PARTY, exampleRes.classification)

        listOf(
            Triple("samsung-update.top", "com.samsung.android.calendar", "Calendar"),
            Triple("indrive-login.xyz", "sinet.startup.inDriver", "inDrive"),
            Triple("indriver-tracker.com", "sinet.startup.inDriver", "inDrive"),
            Triple("samsung.xyz", "com.samsung.android.calendar", "Calendar")
        ).forEach { (badHost, pkg, lbl) ->
            assertNotEquals(
                DynamicThreatClassification.FIRST_PARTY,
                matcher.evaluatePacket(pkt(badHost), packageName = pkg, appLabel = lbl).classification
            )
        }

        // 3. v1.3 catalog seeds (AppsFlyer SDK, Adikteev, public JS/media CDNs)
        assertEquals(DynamicThreatClassification.COMMERCIAL_TRACKER, matcher.evaluatePacket(pkt("jn8dkc.launches.appsflyersdk.com")).classification)
        assertEquals(DynamicThreatClassification.COMMERCIAL_TRACKER, matcher.evaluatePacket(pkt("impression-eu.adikteev.com")).classification)

        listOf(
            "code.jquery.com", "cdnjs.cloudflare.com", "unpkg.com",
            "cdn.jsdelivr.net", "images-eu.ssl-images-amazon.com", "occ-0-2186-2164.1.nflxso.net"
        ).forEach { cdn ->
            val r = matcher.evaluatePacket(pkt(cdn))
            assertEquals(DynamicThreatClassification.UNKNOWN_THIRD_PARTY, r.classification)
            assertEquals(DynamicThreatLevel.LOW, r.threatLevel)
            assertFalse(r.correlatedRisk)
        }

        // 4. High-upload unclassified heuristic
        assertTrue(
            ThreatIntelligenceMatcher.isHighUploadUnclassified(
                bytesSent = 420_000L,
                isOwnerUnverified = true,
                otherBytesSent = listOf(1_100L, 2_700L, 3_900L, 10_800L)
            )
        )
        assertFalse(
            ThreatIntelligenceMatcher.isHighUploadUnclassified(
                bytesSent = 32_800L,
                isOwnerUnverified = true,
                otherBytesSent = listOf(1_800L, 3_000L, 5_900L)
            )
        )
    }
}
