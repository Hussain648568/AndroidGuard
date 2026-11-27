package com.fyp.androidguard.network.dynamic

import java.nio.ByteBuffer

/**
 * Pure Kotlin RFC-compliant IPv4 / UDP / TCP Packet Builder & Checksum Calculator.
 * Used by AndroidGuardVpnService to construct valid return packets written back to the TUN fd.
 */
object VpnPacketBuilder {

    const val TCP_FIN = 0x01
    const val TCP_SYN = 0x02
    const val TCP_RST = 0x04
    const val TCP_PSH = 0x08
    const val TCP_ACK = 0x10

    fun computeChecksum(data: ByteArray, offset: Int = 0, length: Int = data.size - offset): Int {
        var sum = 0L
        var i = offset
        var remaining = length

        while (remaining > 1) {
            val word = ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            sum += word
            if ((sum and 0xFFFF0000L) != 0L) {
                sum = (sum and 0xFFFFL) + (sum ushr 16)
            }
            i += 2
            remaining -= 2
        }

        if (remaining > 0) {
            sum += (data[i].toInt() and 0xFF) shl 8
            if ((sum and 0xFFFF0000L) != 0L) {
                sum = (sum and 0xFFFFL) + (sum ushr 16)
            }
        }

        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }

        return (sum.inv() and 0xFFFFL).toInt()
    }

    fun computeTransportChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        protocol: Int,
        transportSegment: ByteArray
    ): Int {
        val pseudoSize = 12 + transportSegment.size
        val pseudo = ByteArray(pseudoSize)
        val buf = ByteBuffer.wrap(pseudo)

        buf.put(srcIp, 0, 4)
        buf.put(dstIp, 0, 4)
        buf.put(0.toByte())
        buf.put(protocol.toByte())
        buf.putShort(transportSegment.size.toShort())
        buf.put(transportSegment)

        val checksum = computeChecksum(pseudo)
        // RFC 768: UDP checksum 0x0000 means no checksum; if computed as 0, transmit 0xFFFF
        return if (protocol == 17 && checksum == 0) 0xFFFF else checksum
    }

    fun buildIpv4Header(
        srcIp: ByteArray,
        dstIp: ByteArray,
        protocol: Int,
        payloadLen: Int,
        packetId: Int = 0
    ): ByteArray {
        val totalLen = 20 + payloadLen
        val header = ByteArray(20)
        val buf = ByteBuffer.wrap(header)

        buf.put(((4 shl 4) or 5).toByte()) // Version 4, IHL 5 (20 bytes)
        buf.put(0.toByte()) // DSCP / ECN
        buf.putShort(totalLen.toShort())
        buf.putShort(packetId.toShort())
        buf.putShort(0x4000.toShort()) // Don't Fragment
        buf.put(64.toByte()) // TTL
        buf.put(protocol.toByte())
        buf.putShort(0.toShort()) // Checksum placeholder
        buf.put(srcIp, 0, 4)
        buf.put(dstIp, 0, 4)

        val checksum = computeChecksum(header)
        buf.putShort(10, checksum.toShort())
        return header
    }

    fun buildUdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
        packetId: Int = 0
    ): ByteArray {
        val udpLen = 8 + payload.size
        val udpSegment = ByteArray(udpLen)
        val udpBuf = ByteBuffer.wrap(udpSegment)

        udpBuf.putShort(srcPort.toShort())
        udpBuf.putShort(dstPort.toShort())
        udpBuf.putShort(udpLen.toShort())
        udpBuf.putShort(0.toShort()) // Checksum placeholder
        udpBuf.put(payload)

        val udpChecksum = computeTransportChecksum(srcIp, dstIp, 17, udpSegment)
        udpBuf.putShort(6, udpChecksum.toShort())

        val ipHeader = buildIpv4Header(srcIp, dstIp, 17, udpLen, packetId)
        return ipHeader + udpSegment
    }

    fun buildTcpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        seqNum: Long,
        ackNum: Long,
        flags: Int,
        payload: ByteArray = ByteArray(0),
        windowSize: Int = 65535,
        packetId: Int = 0
    ): ByteArray {
        val tcpHeaderLen = 20
        val tcpLen = tcpHeaderLen + payload.size
        val tcpSegment = ByteArray(tcpLen)
        val tcpBuf = ByteBuffer.wrap(tcpSegment)

        tcpBuf.putShort(srcPort.toShort())
        tcpBuf.putShort(dstPort.toShort())
        tcpBuf.putInt((seqNum and 0xFFFFFFFFL).toInt())
        tcpBuf.putInt((ackNum and 0xFFFFFFFFL).toInt())
        tcpBuf.put(((5 shl 4) and 0xF0).toByte()) // Data offset = 5 (20 bytes)
        tcpBuf.put((flags and 0xFF).toByte())
        tcpBuf.putShort(windowSize.toShort())
        tcpBuf.putShort(0.toShort()) // Checksum placeholder
        tcpBuf.putShort(0.toShort()) // Urgent pointer

        if (payload.isNotEmpty()) {
            tcpBuf.put(payload)
        }

        val tcpChecksum = computeTransportChecksum(srcIp, dstIp, 6, tcpSegment)
        tcpBuf.putShort(16, tcpChecksum.toShort())

        val ipHeader = buildIpv4Header(srcIp, dstIp, 6, tcpLen, packetId)
        return ipHeader + tcpSegment
    }
}
