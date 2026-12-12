package com.netwatch.monitor.vpn

import com.netwatch.monitor.core.Analyzer
import com.netwatch.monitor.core.AppInfo
import com.netwatch.monitor.core.DIR_RECEIVED
import com.netwatch.monitor.core.DIR_SENT
import com.netwatch.monitor.core.Info
import com.netwatch.monitor.core.LogStore
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException

/** One app-side UDP "connection" (same source port + destination), relayed through a protected socket. */
class UdpFlow(
    private val host: TunHost,
    private val key: Long,
    private val clientIp: ByteArray,
    private val clientPort: Int,
    private val serverIp: ByteArray,
    private val serverPort: Int,
    private val mtu: Int,
) {
    @Volatile var closed = false; private set
    @Volatile var lastActive = now(); private set

    private val socket = DatagramSocket()
    private val remoteIp = Net.ipString(serverIp, 0)
    private val isDns = serverPort == 53
    private val app: AppInfo = host.resolveApp(17, clientIp, clientPort, serverIp, serverPort)

    private fun now() = System.nanoTime() / 1_000_000

    /** Returns false when the flow could not be set up. */
    fun open(): Boolean {
        return try {
            if (!host.protect(socket)) throw IllegalStateException("protect failed")
            socket.connect(InetAddress.getByAddress(serverIp), serverPort)
            socket.soTimeout = 1000
            host.pool.execute { readLoop() }
            true
        } catch (e: Exception) {
            close()
            false
        }
    }

    fun send(buf: ByteArray, off: Int, len: Int) {
        if (closed) return
        lastActive = now()
        try {
            socket.send(DatagramPacket(buf, off, len))
        } catch (e: Exception) {
            close()
            return
        }
        note(DIR_SENT, buf, off, len)
    }

    private fun readLoop() {
        val rb = ByteArray(2048)
        val dp = DatagramPacket(rb, rb.size)
        try {
            while (!closed) {
                try {
                    dp.length = rb.size
                    socket.receive(dp)
                } catch (e: SocketTimeoutException) {
                    val idle = now() - lastActive
                    if (idle > (if (isDns) 5_000 else 60_000)) break
                    continue
                }
                lastActive = now()
                val len = dp.length
                if (len + 28 > mtu) continue            // would need fragmentation; not supported
                note(DIR_RECEIVED, rb, 0, len)
                host.writeTun(Net.udp(serverIp, clientIp, serverPort, clientPort, rb, 0, len))
                if (isDns) break                        // one answer per lookup
            }
        } catch (_: Exception) {
        }
        close()
    }

    fun close() {
        if (closed) return
        closed = true
        try { socket.close() } catch (_: Exception) { }
        host.udpClosed(key, this)
    }

    private fun note(dir: String, b: ByteArray, off: Int, len: Int) {
        val dns: Info? = if (isDns) Analyzer.dns(b, off, len) else null
        val info = dns ?: Info("UDP data", "UDP data", isData = true)
        val domain = if (dns != null) "" else (Analyzer.dnsCache[remoteIp] ?: "")
        LogStore.record(app, "UDP", dir, remoteIp, serverPort, domain, len, info)
    }
}
