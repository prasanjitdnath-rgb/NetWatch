package com.netwatch.monitor.vpn

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.netwatch.monitor.core.AppInfo
import com.netwatch.monitor.core.AppResolver
import com.netwatch.monitor.core.Info
import com.netwatch.monitor.core.LogStore
import com.netwatch.monitor.core.Monitor
import com.netwatch.monitor.core.Prefs
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import kotlin.concurrent.thread

/**
 * Local VPN that sees the traffic of the monitored apps. Packets read from the TUN interface are
 * relayed to the internet through protected sockets and described in [LogStore].
 */
class MonitorVpnService : VpnService(), TunHost {

    companion object {
        const val ACTION_START = "com.netwatch.monitor.START"
        const val ACTION_STOP = "com.netwatch.monitor.STOP"
        const val ACTION_RESTART = "com.netwatch.monitor.RESTART"
        private const val MTU = 1500
        private const val CLIENT_ADDR = "10.8.0.2"

        fun send(ctx: Context, action: String) {
            ctx.startService(Intent(ctx, MonitorVpnService::class.java).setAction(action))
        }
    }

    override var pool: ExecutorService = Executors.newCachedThreadPool()
        private set

    private val tcpSessions = ConcurrentHashMap<Long, TcpSession>()
    private val udpFlows = ConcurrentHashMap<Long, UdpFlow>()
    private val tunLock = Any()

    private var iface: ParcelFileDescriptor? = null
    private var tunOut: FileOutputStream? = null
    @Volatile private var active = false
    @Volatile private var generation = 0
    @Volatile private var blockQuic = true
    private lateinit var resolver: AppResolver

    // ------------------------------------------------------------------ service lifecycle

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> { stopMonitoring(); stopSelf() }
            ACTION_RESTART -> { stopMonitoring(); startMonitoring() }
            else -> startMonitoring()
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {          // user turned the VPN off, or another VPN took over
        stopMonitoring()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopMonitoring()
        super.onDestroy()
    }

    @Synchronized
    private fun startMonitoring() {
        if (active) return
        val prefs = Prefs(this)
        val builder = Builder()
            .setSession("NetWatch")
            .setMtu(MTU)
            .setBlocking(true)
            .addAddress(CLIENT_ADDR, 32)
            .addRoute("0.0.0.0", 0)
        try { builder.addDnsServer(prefs.dnsServer) } catch (_: Exception) { builder.addDnsServer(Prefs.DEFAULT_DNS) }
        if (prefs.blockIpv6) {
            builder.addAddress("fd00:8::2", 128)
            builder.addRoute("::", 0)       // IPv6 enters the tunnel and is dropped -> apps use IPv4
        }
        var added = 0
        val wanted = prefs.monitoredPackages
        for (pkg in wanted) {
            try { builder.addAllowedApplication(pkg); added++ } catch (_: PackageManager.NameNotFoundException) { }
        }
        if (added == 0) {
            try { builder.addDisallowedApplication(packageName) } catch (_: Exception) { }
        }
        val fd = try { builder.establish() } catch (_: Exception) { null }
        if (fd == null) { Monitor.setRunning(false); stopSelf(); return }

        blockQuic = prefs.blockQuic
        resolver = AppResolver(this, if (added > 0) wanted else emptySet())
        pool = Executors.newCachedThreadPool()
        iface = fd
        tunOut = FileOutputStream(fd.fileDescriptor)
        active = true
        LogStore.begin(applicationContext, prefs.saveToFile, prefs.logFolderUri)
        Monitor.setRunning(true)

        val gen = ++generation
        val input = FileInputStream(fd.fileDescriptor)
        thread(isDaemon = true, name = "netwatch-tun") { tunLoop(input, gen) }
        thread(isDaemon = true, name = "netwatch-sweep") { sweepLoop(gen) }
    }

    @Synchronized
    private fun stopMonitoring() {
        if (!active) return
        active = false
        Monitor.setRunning(false)
        tcpSessions.values.forEach { it.close() }
        udpFlows.values.forEach { it.close() }
        tcpSessions.clear()
        udpFlows.clear()
        try { iface?.close() } catch (_: Exception) { }
        iface = null
        tunOut = null
        pool.shutdownNow()
        LogStore.end()
    }

    // ------------------------------------------------------------------ TunHost

    override fun writeTun(pkt: ByteArray) {
        try {
            synchronized(tunLock) { tunOut?.write(pkt) }
        } catch (_: Exception) {
        }
    }

    override fun protect(s: Socket): Boolean = super<VpnService>.protect(s)
    override fun protect(s: DatagramSocket): Boolean = super<VpnService>.protect(s)

    override fun resolveApp(proto: Int, srcIp: ByteArray, srcPort: Int, dstIp: ByteArray, dstPort: Int): AppInfo =
        resolver.resolve(proto, srcIp, srcPort, dstIp, dstPort)

    override fun tcpClosed(key: Long, s: TcpSession) { tcpSessions.remove(key, s) }
    override fun udpClosed(key: Long, f: UdpFlow) { udpFlows.remove(key, f) }

    // ------------------------------------------------------------------ packet loop

    private fun tunLoop(input: FileInputStream, gen: Int) {
        val buf = ByteArray(32767)
        try {
            while (active && gen == generation) {
                val n = input.read(buf)
                if (n < 0) break
                if (n >= 20) handleIp(buf, n)
            }
        } catch (_: Exception) {
        }
        if (gen == generation) stopMonitoring()      // a restart must not be stopped by the old loop
    }

    private fun handleIp(p: ByteArray, n: Int) {
        if ((p[0].toInt() ushr 4) != 4) return                    // IPv6 is dropped
        val ihl = (p[0].toInt() and 0x0F) * 4
        val total = minOf(Net.u16(p, 2), n)
        if (ihl < 20 || total < ihl + 8) return
        if ((Net.u16(p, 6) and 0x3FFF) != 0) return               // fragments are not supported
        when (Net.u8(p, 9)) {
            6 -> handleTcp(p, ihl, total)
            17 -> handleUdp(p, ihl, total)
        }                                                          // ICMP etc. is ignored
    }

    private fun handleTcp(p: ByteArray, ihl: Int, total: Int) {
        if (total < ihl + 20) return
        val srcPort = Net.u16(p, ihl)
        val dstPort = Net.u16(p, ihl + 2)
        val flags = Net.u8(p, ihl + 13)
        val seq = Net.u32(p, ihl + 4)
        val dstIp = p.copyOfRange(16, 20)
        val key = Net.tcpKey(srcPort, dstIp, dstPort)
        val isSyn = (flags and Net.SYN) != 0 && (flags and Net.ACK) == 0

        var s = tcpSessions[key]
        if (s != null && isSyn) {
            if (s.clientIsn == seq) return                         // retransmitted SYN
            s.close()                                              // port reused for a new connection
            s = null
        }
        if (s == null) {
            if (isSyn) {
                val ns = TcpSession(this, key, p.copyOfRange(12, 16), srcPort, dstIp, dstPort)
                tcpSessions[key] = ns
                ns.start(seq)
            } else if ((flags and Net.RST) == 0) {
                sendRstFor(p, ihl, total, srcPort, dstPort, dstIp)
            }
            return
        }
        s.onPacket(p, ihl, total)
    }

    /** Answer a stray packet (unknown connection) with RST so the app does not hang. */
    private fun sendRstFor(p: ByteArray, ihl: Int, total: Int, srcPort: Int, dstPort: Int, dstIp: ByteArray) {
        val flags = Net.u8(p, ihl + 13)
        val seq = Net.u32(p, ihl + 4)
        val ack = Net.u32(p, ihl + 8)
        val plen = total - ihl - (Net.u8(p, ihl + 12) ushr 4) * 4
        val client = p.copyOfRange(12, 16)
        val pkt = if ((flags and Net.ACK) != 0) {
            Net.tcp(dstIp, client, dstPort, srcPort, ack, 0, Net.RST)
        } else {
            val extra = if ((flags and (Net.SYN or Net.FIN)) != 0) 1 else 0
            Net.tcp(dstIp, client, dstPort, srcPort, 0, seq + plen + extra, Net.RST or Net.ACK)
        }
        writeTun(pkt)
    }

    private fun handleUdp(p: ByteArray, ihl: Int, total: Int) {
        val srcPort = Net.u16(p, ihl)
        val dstPort = Net.u16(p, ihl + 2)
        val payload = minOf(Net.u16(p, ihl + 4), total - ihl) - 8
        if (payload < 0) return
        val dstIp = p.copyOfRange(16, 20)
        val clientIp = p.copyOfRange(12, 16)
        if (dstPort == 443 && blockQuic) {
            val app = resolveApp(17, clientIp, srcPort, dstIp, dstPort)
            LogStore.record(app, "UDP", "SENT", Net.ipString(dstIp, 0), 443,
                com.netwatch.monitor.core.Analyzer.dnsCache[Net.ipString(dstIp, 0)] ?: "",
                payload, Info("QUIC blocked", "QUIC blocked (app falls back to TCP/TLS)", isData = false))
            return
        }
        val key = Net.tcpKey(srcPort, dstIp, dstPort)
        var f = udpFlows[key]
        if (f == null) {
            f = UdpFlow(this, key, clientIp, srcPort, dstIp, dstPort, MTU)
            udpFlows[key] = f
            if (!f.open()) return
        }
        f.send(p, ihl + 8, payload)
    }

    private fun sweepLoop(gen: Int) {
        try {
            while (active && gen == generation) {
                Thread.sleep(5000)
                val now = System.nanoTime() / 1_000_000
                tcpSessions.values.forEach { if (now - it.lastActive > 300_000) it.reset() }
                udpFlows.values.forEach { if (now - it.lastActive > 90_000) it.close() }
            }
        } catch (_: InterruptedException) {
        }
    }
}
