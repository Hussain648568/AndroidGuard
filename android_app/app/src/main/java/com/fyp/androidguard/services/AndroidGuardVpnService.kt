package com.fyp.androidguard.services

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import com.fyp.androidguard.network.dynamic.DynamicPacketParser
import com.fyp.androidguard.network.dynamic.DynamicProtocolType
import com.fyp.androidguard.network.dynamic.ParsedNetworkPacket
import com.fyp.androidguard.network.dynamic.ThreatIntelligenceMatcher
import com.fyp.androidguard.network.dynamic.VpnPacketBuilder
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import java.io.ByteArrayOutputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * Non-Root Local VpnService for Per-App Dynamic Network Telemetry.
 * Isolates traffic using addAllowedApplication(), extracts DNS QNAME / TLS SNI / HTTP PII,
 * matches against ThreatIntelligenceMatcher, and relays packets cleanly via protected sockets.
 */
class AndroidGuardVpnService : VpnService() {

    companion object {
        private const val TAG = "AndroidGuardVPN"
        const val ACTION_START = "com.fyp.androidguard.vpn.START"
        const val ACTION_STOP = "com.fyp.androidguard.vpn.STOP"
        const val EXTRA_PACKAGE_NAME = "extra_package_name"
        const val EXTRA_APP_NAME = "extra_app_name"

        fun start(context: Context, packageName: String, appName: String) {
            val intent = Intent(context, AndroidGuardVpnService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_PACKAGE_NAME, packageName)
                putExtra(EXTRA_APP_NAME, appName)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, AndroidGuardVpnService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }
    }

    private var vpnInterface: ParcelFileDescriptor? = null
    private val serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private var monitorJob: Job? = null

    private lateinit var threatMatcher: ThreatIntelligenceMatcher
    private var tunOutput: FileOutputStream? = null
    private val tunWriteLock = Any()
    private val packetIdGenerator = AtomicInteger(1)

    // Active NAT Sessions
    private val udpSessions = ConcurrentHashMap<String, UdpRelaySession>()
    private val tcpSessions = ConcurrentHashMap<String, TcpRelaySession>()

    private var currentTargetPackage: String? = null

    override fun onCreate() {
        super.onCreate()
        threatMatcher = ThreatIntelligenceMatcher(applicationContext)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpnMonitor()
            return START_NOT_STICKY
        }

        val targetPkg = intent?.getStringExtra(EXTRA_PACKAGE_NAME) ?: return START_NOT_STICKY
        val targetAppName = intent.getStringExtra(EXTRA_APP_NAME) ?: targetPkg

        startForegroundNotification(targetAppName)
        startVpnMonitor(targetPkg, targetAppName)

        return START_STICKY
    }

    private fun startForegroundNotification(appName: String) {
        val stopIntent = Intent(this, AndroidGuardVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPendingIntent = PendingIntent.getService(
            this,
            101,
            stopIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val notification = NotificationHelper.buildVpnForegroundNotification(this, appName, stopPendingIntent)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NotificationHelper.VPN_FOREGROUND_NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            )
        } else {
            startForeground(NotificationHelper.VPN_FOREGROUND_NOTIFICATION_ID, notification)
        }
    }

    private fun startVpnMonitor(targetPkg: String, appName: String) {
        monitorJob?.cancel()
        closeAllSessions()
        try {
            vpnInterface?.close()
        } catch (_: Exception) {}

        currentTargetPackage = targetPkg
        DynamicAuditManager.startSession(targetPkg, appName)

        val builder = Builder()
            .setSession("AndroidGuard ($appName)")
            .addAddress("10.0.0.2", 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("8.8.8.8")
            .setMtu(1500)
            .setBlocking(true)

        // Route IPv6 into the TUN interface so non-IPv4 packets are cleanly dropped,
        // forcing dual-stack apps onto IPv4 where DNS/SNI telemetry is observable.
        try {
            builder.addAddress("fd00:1::2", 128)
            builder.addRoute("::", 0)
        } catch (e: Exception) {
            Log.w(TAG, "IPv6 TUN route not applied: ${e.message}")
        }

        // Isolate strictly to target app UID (non-root per-app telemetry)
        try {
            builder.addAllowedApplication(targetPkg)
            Log.i(TAG, "Isolated VPN TUN to package: $targetPkg")
        } catch (e: PackageManager.NameNotFoundException) {
            Log.w(TAG, "Target package not found; excluding AndroidGuard self instead", e)
            try {
                builder.addDisallowedApplication(packageName)
            } catch (_: Exception) {}
        }

        vpnInterface = builder.establish()
        val fd = vpnInterface
        if (fd == null) {
            Log.e(TAG, "Failed to establish VPN interface (permission missing or revoked)")
            stopVpnMonitor()
            return
        }

        val tunInput = FileInputStream(fd.fileDescriptor)
        tunOutput = FileOutputStream(fd.fileDescriptor)

        monitorJob = serviceScope.launch {
            val buffer = ByteArray(32767)
            try {
                while (isActive && DynamicAuditManager.isMonitoring.value) {
                    val length = tunInput.read(buffer)
                    if (length > 0) {
                        val rawPacket = buffer.copyOf(length)
                        processAndForwardPacket(rawPacket)
                    } else if (length < 0) {
                        break
                    }
                }
            } catch (e: Exception) {
                if (isActive) {
                    Log.e(TAG, "TUN read loop terminated: ${e.message}")
                }
            }
        }
    }

    private fun processAndForwardPacket(rawPacket: ByteArray) {
        if (rawPacket.size < 20) return
        val version = (rawPacket[0].toInt() ushr 4) and 0x0F
        if (version != 4) return

        // 1. Telemetry Inspection via Step 1 Parser & Threat Matcher
        val parsed = DynamicPacketParser.parse(rawPacket)
        var parsedDomain: String? = null
        if (parsed != null) {
            parsedDomain = parsed.domain
            val result = threatMatcher.evaluatePacket(
                packet = parsed,
                firstPartyDomains = DynamicAuditManager.getFirstPartyHints(),
                staticTaintSources = DynamicAuditManager.getStaticSourcesForPackage(currentTargetPackage),
                packageName = currentTargetPackage,
                appLabel = DynamicAuditManager.targetAppName.value
            )
            DynamicAuditManager.recordEvent(result)
        }

        // 2. Relay packet via protected real socket so the audited app keeps working normally
        val ihl = (rawPacket[0].toInt() and 0x0F) * 4
        val proto = rawPacket[9].toInt() and 0xFF
        val srcIpBytes = rawPacket.copyOfRange(12, 16)
        val dstIpBytes = rawPacket.copyOfRange(16, 20)

        when (proto) {
            17 -> handleUdpPacket(rawPacket, ihl, srcIpBytes, dstIpBytes, parsedDomain)
            6 -> handleTcpPacket(rawPacket, ihl, srcIpBytes, dstIpBytes, parsedDomain)
        }
    }

    private fun handleUdpPacket(rawPacket: ByteArray, ihl: Int, srcIp: ByteArray, dstIp: ByteArray, parsedDomain: String? = null) {
        if (rawPacket.size < ihl + 8) return
        val buf = ByteBuffer.wrap(rawPacket, ihl, rawPacket.size - ihl)
        val srcPort = buf.short.toInt() and 0xFFFF
        val dstPort = buf.short.toInt() and 0xFFFF
        val udpLen = buf.short.toInt() and 0xFFFF

        // Drop QUIC (UDP:443) to seamlessly force browsers onto TCP:443 TLS where SNI is observable
        if (dstPort == 443) return

        val payloadLen = (udpLen - 8).coerceAtLeast(0).coerceAtMost(rawPacket.size - ihl - 8)
        val payload = rawPacket.copyOfRange(ihl + 8, ihl + 8 + payloadLen)

        val dstAddrStr = InetAddress.getByAddress(dstIp).hostAddress ?: return
        val sessionKey = "$srcPort->$dstAddrStr:$dstPort"

        val session = udpSessions.getOrPut(sessionKey) {
            UdpRelaySession(srcIp, dstIp, srcPort, dstPort, sessionKey, dstAddrStr).also {
                it.startListening()
            }
        }
        if (parsedDomain != null) session.flowDomain = parsedDomain
        session.send(payload)
    }

    private fun handleTcpPacket(rawPacket: ByteArray, ihl: Int, srcIp: ByteArray, dstIp: ByteArray, parsedDomain: String? = null) {
        if (rawPacket.size < ihl + 20) return
        val buf = ByteBuffer.wrap(rawPacket, ihl, rawPacket.size - ihl)
        val srcPort = buf.short.toInt() and 0xFFFF
        val dstPort = buf.short.toInt() and 0xFFFF
        val seqNum = buf.int.toLong() and 0xFFFFFFFFL
        val ackNum = buf.int.toLong() and 0xFFFFFFFFL
        val dataOffset = ((buf.get().toInt() and 0xFF) ushr 4) * 4
        val flags = buf.get().toInt() and 0xFF

        if (rawPacket.size < ihl + dataOffset) return
        val payload = rawPacket.copyOfRange(ihl + dataOffset, rawPacket.size)

        val dstAddrStr = InetAddress.getByAddress(dstIp).hostAddress ?: return
        val sessionKey = "$srcPort->$dstAddrStr:$dstPort"

        val isSyn = (flags and VpnPacketBuilder.TCP_SYN) != 0
        val isAck = (flags and VpnPacketBuilder.TCP_ACK) != 0
        val isFin = (flags and VpnPacketBuilder.TCP_FIN) != 0
        val isRst = (flags and VpnPacketBuilder.TCP_RST) != 0

        if (isRst) {
            tcpSessions.remove(sessionKey)?.close()
            return
        }

        if (isSyn && !isAck) {
            tcpSessions.remove(sessionKey)?.close()
            val newSession = TcpRelaySession(srcIp, dstIp, srcPort, dstPort, seqNum, sessionKey, dstAddrStr)
            tcpSessions[sessionKey] = newSession
            newSession.connectAndRelay()
            return
        }

        val session = tcpSessions[sessionKey] ?: return
        if (parsedDomain != null) session.flowDomain = parsedDomain

        if (payload.isNotEmpty()) {
            session.forwardClientPayload(seqNum, payload)
        }

        if (isFin) {
            session.handleClientFin(seqNum, payload.size)
        }
    }

    private fun writeToTun(packetBytes: ByteArray) {
        val out = tunOutput ?: return
        synchronized(tunWriteLock) {
            try {
                out.write(packetBytes)
            } catch (_: Exception) {
                // Ignore if TUN closed
            }
        }
    }

    inner class UdpRelaySession(
        private val clientIp: ByteArray,
        private val remoteIp: ByteArray,
        private val clientPort: Int,
        private val remotePort: Int,
        private val sessionKey: String,
        private val dstAddrStr: String
    ) {
        private var socket: DatagramSocket? = null
        private var readerJob: Job? = null
        private var writerJob: Job? = null
        private val outboundChannel = Channel<ByteArray>(Channel.UNLIMITED)
        @Volatile var flowDomain: String? = null

        fun startListening() {
            val sock = DatagramSocket()
            protect(sock)
            sock.soTimeout = 15000 // 15s idle timeout
            socket = sock

            writerJob = serviceScope.launch {
                val destAddr = InetAddress.getByAddress(remoteIp)
                try {
                    for (payload in outboundChannel) {
                        sock.send(DatagramPacket(payload, payload.size, destAddr, remotePort))
                        DynamicAuditManager.recordFlowBytes(flowDomain ?: dstAddrStr, payload.size.toLong(), 0L)
                    }
                } catch (_: Exception) {
                    close()
                }
            }

            readerJob = serviceScope.launch {
                try {
                    val recvBuf = ByteArray(1472) // fits cleanly inside 1500 MTU
                    val dp = DatagramPacket(recvBuf, recvBuf.size)
                    while (isActive) {
                        sock.receive(dp)
                        val replyPayload = dp.data.copyOf(dp.length)
                        DynamicAuditManager.recordFlowBytes(flowDomain ?: dstAddrStr, 0L, dp.length.toLong())
                        val replyPacket = VpnPacketBuilder.buildUdpPacket(
                            srcIp = remoteIp,
                            dstIp = clientIp,
                            srcPort = remotePort,
                            dstPort = clientPort,
                            payload = replyPayload,
                            packetId = packetIdGenerator.getAndIncrement()
                        )
                        writeToTun(replyPacket)
                    }
                } catch (_: Exception) {
                    close()
                }
            }
        }

        fun send(payload: ByteArray) {
            outboundChannel.trySend(payload)
        }

        fun close() {
            udpSessions.remove(sessionKey)
            outboundChannel.close()
            readerJob?.cancel()
            writerJob?.cancel()
            try { socket?.close() } catch (_: Exception) {}
        }
    }

    inner class TcpRelaySession(
        private val clientIp: ByteArray,
        private val remoteIp: ByteArray,
        private val clientPort: Int,
        private val remotePort: Int,
        clientInitialSeq: Long,
        private val sessionKey: String,
        private val dstAddrStr: String
    ) {
        private var socket: Socket? = null
        private var job: Job? = null
        private var writerJob: Job? = null
        private val outboundChannel = Channel<ByteArray>(Channel.UNLIMITED)

        @Volatile private var ourSeq: Long = 10000L
        @Volatile private var clientExpectedSeq: Long = (clientInitialSeq + 1L) and 0xFFFFFFFFL
        @Volatile var flowDomain: String? = null

        // Buffer first TLS ClientHello up to 4KB to handle Post-Quantum split handshakes
        private val tlsBuffer = ByteArrayOutputStream()
        @Volatile private var tlsInspected = false

        fun connectAndRelay() {
            job = serviceScope.launch {
                try {
                    val sock = Socket()
                    protect(sock)
                    sock.tcpNoDelay = true
                    val destAddr = InetAddress.getByAddress(remoteIp)
                    sock.connect(InetSocketAddress(destAddr, remotePort), 8000)
                    sock.soTimeout = 120000 // 2 min idle timeout
                    socket = sock
                    val remoteOut: OutputStream = sock.getOutputStream()

                    // Send SYN-ACK back to TUN
                    val synAck = VpnPacketBuilder.buildTcpPacket(
                        srcIp = remoteIp,
                        dstIp = clientIp,
                        srcPort = remotePort,
                        dstPort = clientPort,
                        seqNum = ourSeq,
                        ackNum = clientExpectedSeq,
                        flags = VpnPacketBuilder.TCP_SYN or VpnPacketBuilder.TCP_ACK,
                        packetId = packetIdGenerator.getAndIncrement()
                    )
                    ourSeq = (ourSeq + 1L) and 0xFFFFFFFFL
                    writeToTun(synAck)

                    // Single FIFO writer coroutine guarantees strict in-order TCP delivery!
                    writerJob = serviceScope.launch {
                        try {
                            for (payload in outboundChannel) {
                                remoteOut.write(payload)
                                remoteOut.flush()
                                DynamicAuditManager.recordFlowBytes(flowDomain ?: dstAddrStr, payload.size.toLong(), 0L)
                            }
                        } catch (_: Exception) {
                            close()
                        }
                    }

                    // Relay server -> client TUN stream
                    val remoteIn: InputStream = sock.getInputStream()
                    val buf = ByteArray(1400)
                    while (isActive) {
                        val readBytes = remoteIn.read(buf)
                        if (readBytes <= 0) {
                            val finAck = VpnPacketBuilder.buildTcpPacket(
                                srcIp = remoteIp,
                                dstIp = clientIp,
                                srcPort = remotePort,
                                dstPort = clientPort,
                                seqNum = ourSeq,
                                ackNum = clientExpectedSeq,
                                flags = VpnPacketBuilder.TCP_FIN or VpnPacketBuilder.TCP_ACK,
                                packetId = packetIdGenerator.getAndIncrement()
                            )
                            ourSeq = (ourSeq + 1L) and 0xFFFFFFFFL
                            writeToTun(finAck)
                            break
                        }
                        val chunk = buf.copyOf(readBytes)
                        DynamicAuditManager.recordFlowBytes(flowDomain ?: dstAddrStr, 0L, chunk.size.toLong())
                        val dataPacket = VpnPacketBuilder.buildTcpPacket(
                            srcIp = remoteIp,
                            dstIp = clientIp,
                            srcPort = remotePort,
                            dstPort = clientPort,
                            seqNum = ourSeq,
                            ackNum = clientExpectedSeq,
                            flags = VpnPacketBuilder.TCP_PSH or VpnPacketBuilder.TCP_ACK,
                            payload = chunk,
                            packetId = packetIdGenerator.getAndIncrement()
                        )
                        ourSeq = (ourSeq + chunk.size.toLong()) and 0xFFFFFFFFL
                        writeToTun(dataPacket)
                    }
                } catch (_: Exception) {
                    val rst = VpnPacketBuilder.buildTcpPacket(
                        srcIp = remoteIp,
                        dstIp = clientIp,
                        srcPort = remotePort,
                        dstPort = clientPort,
                        seqNum = ourSeq,
                        ackNum = clientExpectedSeq,
                        flags = VpnPacketBuilder.TCP_RST or VpnPacketBuilder.TCP_ACK,
                        packetId = packetIdGenerator.getAndIncrement()
                    )
                    writeToTun(rst)
                } finally {
                    close()
                }
            }
        }

        fun forwardClientPayload(seqNum: Long, payload: ByteArray) {
            if (seqNum == clientExpectedSeq) {
                clientExpectedSeq = (clientExpectedSeq + payload.size.toLong()) and 0xFFFFFFFFL

                // Send ACK back to TUN
                val ack = VpnPacketBuilder.buildTcpPacket(
                    srcIp = remoteIp,
                    dstIp = clientIp,
                    srcPort = remotePort,
                    dstPort = clientPort,
                    seqNum = ourSeq,
                    ackNum = clientExpectedSeq,
                    flags = VpnPacketBuilder.TCP_ACK,
                    packetId = packetIdGenerator.getAndIncrement()
                )
                writeToTun(ack)

                // Reassemble split TLS ClientHello (e.g. Chrome PQ Kyber >1400 bytes)
                if (!tlsInspected && remotePort == 443) {
                    val wasEmpty = tlsBuffer.size() == 0
                    if (tlsBuffer.size() < 4096) {
                        tlsBuffer.write(payload)
                        val accumulated = tlsBuffer.toByteArray()
                        val sni = DynamicPacketParser.extractTlsSni(accumulated)
                        if (sni != null) {
                            tlsInspected = true
                            flowDomain = sni
                            // Only record if it required multi-packet reassembly (single-packet SNI was already recorded in parse())
                            if (!wasEmpty) {
                                val srcAddr = InetAddress.getByAddress(clientIp).hostAddress ?: "10.0.0.2"
                                val dstAddr = InetAddress.getByAddress(remoteIp).hostAddress ?: "0.0.0.0"
                                val parsed = ParsedNetworkPacket(
                                    protocol = DynamicProtocolType.TCP,
                                    srcIp = srcAddr,
                                    dstIp = dstAddr,
                                    srcPort = clientPort,
                                    dstPort = remotePort,
                                    rawLength = accumulated.size,
                                    payloadLength = accumulated.size,
                                    domain = sni,
                                    sni = sni
                                )
                                val result = threatMatcher.evaluatePacket(
                                    packet = parsed,
                                    firstPartyDomains = DynamicAuditManager.getFirstPartyHints(),
                                    staticTaintSources = DynamicAuditManager.getStaticSourcesForPackage(currentTargetPackage),
                                    packageName = currentTargetPackage,
                                    appLabel = DynamicAuditManager.targetAppName.value
                                )
                                DynamicAuditManager.recordEvent(result)
                            }
                        } else if (accumulated.size >= 4096) {
                            tlsInspected = true
                        }
                    } else {
                        tlsInspected = true
                    }
                }

                // Queue into strict FIFO channel
                outboundChannel.trySend(payload)
            } else {
                // Out-of-order / duplicate retransmission: re-ACK expected seq
                val ack = VpnPacketBuilder.buildTcpPacket(
                    srcIp = remoteIp,
                    dstIp = clientIp,
                    srcPort = remotePort,
                    dstPort = clientPort,
                    seqNum = ourSeq,
                    ackNum = clientExpectedSeq,
                    flags = VpnPacketBuilder.TCP_ACK,
                    packetId = packetIdGenerator.getAndIncrement()
                )
                writeToTun(ack)
            }
        }

        fun handleClientFin(seqNum: Long, payloadSize: Int) {
            clientExpectedSeq = (seqNum + payloadSize.toLong() + 1L) and 0xFFFFFFFFL
            val ack = VpnPacketBuilder.buildTcpPacket(
                srcIp = remoteIp,
                dstIp = clientIp,
                srcPort = remotePort,
                dstPort = clientPort,
                seqNum = ourSeq,
                ackNum = clientExpectedSeq,
                flags = VpnPacketBuilder.TCP_ACK,
                packetId = packetIdGenerator.getAndIncrement()
            )
            writeToTun(ack)
            close()
        }

        fun close() {
            tcpSessions.remove(sessionKey)
            outboundChannel.close()
            writerJob?.cancel()
            job?.cancel()
            try { socket?.close() } catch (_: Exception) {}
        }
    }

    private fun closeAllSessions() {
        udpSessions.values.forEach { it.close() }
        udpSessions.clear()
        tcpSessions.values.forEach { it.close() }
        tcpSessions.clear()
    }

    private fun stopVpnMonitor() {
        val wasMonitoring = DynamicAuditManager.isMonitoring.value
        DynamicAuditManager.stopSession()
        if (wasMonitoring) {
            DynamicAuditManager.buildSessionSummary()?.let { summary ->
                AuditHistoryManager.saveDynamicSession(applicationContext, summary)
            }
        }
        monitorJob?.cancel()
        closeAllSessions()
        try { vpnInterface?.close() } catch (_: Exception) {}
        vpnInterface = null
        tunOutput = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        super.onRevoke()
        stopVpnMonitor()
    }

    override fun onDestroy() {
        super.onDestroy()
        stopVpnMonitor()
        serviceScope.cancel()
    }
}
