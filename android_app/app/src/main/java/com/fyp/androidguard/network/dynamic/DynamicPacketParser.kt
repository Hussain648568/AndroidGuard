package com.fyp.androidguard.network.dynamic

import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.util.regex.Pattern

object DynamicPacketParser {

    private val PII_REGEX = Pattern.compile(
        "(?i)\\b(imei|imsi|mac|mac_address|android_id|advertising_id|gaid|idfa|device_id|" +
        "lat|latitude|lon|longitude|gps|gps_lat|gps_lon|location|location_data|" +
        "email|user_email|phone|phone_number|msisdn|contacts|" +
        "token|auth_token|access_token|password|bearer|secret)\\b"
    )

    fun parse(packetBytes: ByteArray): ParsedNetworkPacket? {
        if (packetBytes.size < 20) return null

        val buffer = ByteBuffer.wrap(packetBytes)
        val firstByte = buffer.get(0).toInt() and 0xFF
        val version = (firstByte ushr 4) and 0x0F
        if (version != 4) return null // Only IPv4 packets

        val ihl = (firstByte and 0x0F) * 4
        if (packetBytes.size < ihl) return null

        val protoNum = buffer.get(9).toInt() and 0xFF

        val srcIpBytes = ByteArray(4)
        val dstIpBytes = ByteArray(4)
        buffer.position(12)
        buffer.get(srcIpBytes)
        buffer.get(dstIpBytes)

        val srcIp = InetAddress.getByAddress(srcIpBytes).hostAddress ?: "0.0.0.0"
        val dstIp = InetAddress.getByAddress(dstIpBytes).hostAddress ?: "0.0.0.0"

        val transportPayload = ByteArray(packetBytes.size - ihl)
        buffer.position(ihl)
        buffer.get(transportPayload)

        return when (protoNum) {
            17 -> parseUdp(packetBytes, srcIp, dstIp, transportPayload)
            6 -> parseTcp(packetBytes, srcIp, dstIp, transportPayload)
            else -> ParsedNetworkPacket(
                protocol = DynamicProtocolType.OTHER,
                srcIp = srcIp,
                dstIp = dstIp,
                srcPort = 0,
                dstPort = 0,
                rawLength = packetBytes.size,
                payloadLength = transportPayload.size
            )
        }
    }

    private fun parseUdp(
        rawPacket: ByteArray,
        srcIp: String,
        dstIp: String,
        udpBytes: ByteArray
    ): ParsedNetworkPacket? {
        if (udpBytes.size < 8) return null
        val buffer = ByteBuffer.wrap(udpBytes)
        val srcPort = buffer.short.toInt() and 0xFFFF
        val dstPort = buffer.short.toInt() and 0xFFFF
        val length = buffer.short.toInt() and 0xFFFF

        val payloadSize = Math.max(0, Math.min(length - 8, udpBytes.size - 8))
        val payload = ByteArray(payloadSize)
        buffer.position(8)
        buffer.get(payload)

        var dnsDomain: String? = null
        var dnsQtype: Int? = null

        if (dstPort == 53 || srcPort == 53 || dstPort == 5353) {
            val (qname, qtype) = extractDnsQuery(payload)
            dnsDomain = qname
            dnsQtype = qtype
        }

        return ParsedNetworkPacket(
            protocol = DynamicProtocolType.UDP,
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            rawLength = rawPacket.size,
            payloadLength = payload.size,
            domain = dnsDomain,
            dnsQtype = dnsQtype
        )
    }

    private fun parseTcp(
        rawPacket: ByteArray,
        srcIp: String,
        dstIp: String,
        tcpBytes: ByteArray
    ): ParsedNetworkPacket? {
        if (tcpBytes.size < 20) return null
        val buffer = ByteBuffer.wrap(tcpBytes)
        val srcPort = buffer.short.toInt() and 0xFFFF
        val dstPort = buffer.short.toInt() and 0xFFFF

        val dataOffset = ((buffer.get(12).toInt() and 0xFF) ushr 4) * 4
        if (tcpBytes.size < dataOffset) return null

        val payloadSize = tcpBytes.size - dataOffset
        val payload = ByteArray(payloadSize)
        buffer.position(dataOffset)
        buffer.get(payload)

        var sni: String? = null
        var httpMethod: String? = null
        var httpHost: String? = null
        var httpPath: String? = null
        var isPlaintextHttp = false
        val detectedPii = mutableListOf<String>()

        // 1. Inspect TLS Handshake ClientHello (SNI)
        if (payload.size > 5 && (payload[0].toInt() and 0xFF) == 0x16) {
            sni = extractTlsSni(payload)
        }

        // 2. Inspect Plaintext HTTP
        if (sni == null && payload.size > 4) {
            val textPreview = String(payload, 0, Math.min(payload.size, 1024), StandardCharsets.ISO_8859_1)
            val firstLine = textPreview.substringBefore("\r\n")
            val parts = firstLine.split(" ")
            if (parts.size >= 2 && parts[0] in listOf("GET", "POST", "PUT", "HEAD", "DELETE", "OPTIONS", "PATCH")) {
                isPlaintextHttp = true
                httpMethod = parts[0]
                httpPath = parts[1]

                val hostPattern = Pattern.compile("(?i)\\r?\\nHost:\\s*([^\\r\\n:]+)")
                val hostMatcher = hostPattern.matcher(textPreview)
                if (hostMatcher.find()) {
                    httpHost = hostMatcher.group(1)?.trim()?.lowercase()
                }

                val fullText = String(payload, StandardCharsets.ISO_8859_1)
                val piiMatcher = PII_REGEX.matcher(fullText)
                while (piiMatcher.find()) {
                    piiMatcher.group(1)?.lowercase()?.let {
                        if (!detectedPii.contains(it)) detectedPii.add(it)
                    }
                }
            }
        }

        val effectiveDomain = sni ?: httpHost

        return ParsedNetworkPacket(
            protocol = DynamicProtocolType.TCP,
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            rawLength = rawPacket.size,
            payloadLength = payload.size,
            domain = effectiveDomain,
            sni = sni,
            httpMethod = httpMethod,
            httpHost = httpHost,
            httpPath = httpPath,
            isPlaintextHttp = isPlaintextHttp,
            detectedPii = detectedPii,
            isRawIpConnection = (effectiveDomain == null && payload.isNotEmpty() && dstPort !in listOf(53, 80, 443, 853))
        )
    }

    fun extractDnsQuery(dnsBytes: ByteArray): Pair<String?, Int?> {
        if (dnsBytes.size < 12) return Pair(null, null)
        val buffer = ByteBuffer.wrap(dnsBytes)
        val qdcount = buffer.getShort(4).toInt() and 0xFFFF
        if (qdcount < 1) return Pair(null, null)

        var offset = 12
        val labels = mutableListOf<String>()
        var hops = 100

        while (offset < dnsBytes.size && hops > 0) {
            val len = dnsBytes[offset].toInt() and 0xFF
            offset += 1
            if (len == 0) break // null byte terminator
            if ((len and 0xC0) == 0xC0) {
                // Compression pointer
                offset += 1
                break
            }
            if (offset + len > dnsBytes.size) return Pair(null, null)
            val labelBytes = ByteArray(len)
            System.arraycopy(dnsBytes, offset, labelBytes, 0, len)
            labels.add(String(labelBytes, StandardCharsets.US_ASCII))
            offset += len
            hops -= 1
        }

        if (labels.isEmpty()) return Pair(null, null)
        val domain = labels.joinToString(".").lowercase()

        var qtype: Int? = null
        if (offset + 2 <= dnsBytes.size) {
            qtype = ((dnsBytes[offset].toInt() and 0xFF) shl 8) or (dnsBytes[offset + 1].toInt() and 0xFF)
        }

        return Pair(domain, qtype)
    }

    fun extractTlsSni(payload: ByteArray): String? {
        if (payload.size < 43 || (payload[0].toInt() and 0xFF) != 0x16) return null
        try {
            var offset = 5
            val handshakeType = payload[offset].toInt() and 0xFF
            if (handshakeType != 0x01) return null // ClientHello

            // Skip Handshake Header (4 bytes) + Client Version (2 bytes) + Random (32 bytes)
            offset += 4 + 2 + 32
            if (offset >= payload.size) return null

            // Session ID
            val sessionIdLen = payload[offset].toInt() and 0xFF
            offset += 1 + sessionIdLen
            if (offset + 2 > payload.size) return null

            // Cipher Suites
            val cipherSuitesLen = ((payload[offset].toInt() and 0xFF) shl 8) or (payload[offset + 1].toInt() and 0xFF)
            offset += 2 + cipherSuitesLen
            if (offset + 1 > payload.size) return null

            // Compression Methods
            val compLen = payload[offset].toInt() and 0xFF
            offset += 1 + compLen
            if (offset + 2 > payload.size) return null

            // Extensions Length
            val extensionsTotalLen = ((payload[offset].toInt() and 0xFF) shl 8) or (payload[offset + 1].toInt() and 0xFF)
            offset += 2
            val extensionsEnd = Math.min(payload.size, offset + extensionsTotalLen)

            while (offset + 4 <= extensionsEnd) {
                val extType = ((payload[offset].toInt() and 0xFF) shl 8) or (payload[offset + 1].toInt() and 0xFF)
                val extLen = ((payload[offset + 2].toInt() and 0xFF) shl 8) or (payload[offset + 3].toInt() and 0xFF)
                offset += 4
                val extDataEnd = offset + extLen
                if (extDataEnd > extensionsEnd) break

                if (extType == 0x0000) { // server_name (SNI)
                    var sniOffset = offset
                    if (sniOffset + 2 > extDataEnd) break
                    sniOffset += 2 // Skip server_name_list length
                    if (sniOffset + 3 > extDataEnd) break
                    val nameType = payload[sniOffset].toInt() and 0xFF
                    sniOffset += 1
                    if (nameType == 0x00) { // host_name
                        val nameLen = ((payload[sniOffset].toInt() and 0xFF) shl 8) or (payload[sniOffset + 1].toInt() and 0xFF)
                        sniOffset += 2
                        if (sniOffset + nameLen <= extDataEnd) {
                            val sniBytes = ByteArray(nameLen)
                            System.arraycopy(payload, sniOffset, sniBytes, 0, nameLen)
                            return String(sniBytes, StandardCharsets.US_ASCII).lowercase()
                        }
                    }
                }
                offset = extDataEnd
            }
        } catch (e: Exception) {
            return null
        }
        return null
    }
}
