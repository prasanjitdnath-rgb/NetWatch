package com.netwatch.monitor.vpn

import com.netwatch.monitor.core.Analyzer
import com.netwatch.monitor.core.AppInfo
import com.netwatch.monitor.core.DIR_RECEIVED
import com.netwatch.monitor.core.DIR_SENT
import com.netwatch.monitor.core.Info
import com.netwatch.monitor.core.LogStore
import com.netwatch.monitor.vpn.Net.ACK
import com.netwatch.monitor.vpn.Net.FIN
import com.netwatch.monitor.vpn.Net.MASK
import com.netwatch.monitor.vpn.Net.PSH
import com.netwatch.monitor.vpn.Net.RST
import com.netwatch.monitor.vpn.Net.SYN
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.SocketChannel
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * One app-side TCP connection. The app talks to us as if we were the remote server; we open a real
 * (VPN-protected) socket to the destination and relay bytes both ways, logging what passes.
 * Deliberately simple: the TUN is lossless, so there is no retransmission or reordering logic.
 */
class TcpSession(
    private val host: TunHost,
    private val key: Long,
    private val clientIp: ByteArray,
    private val clientPort: Int,
    private val serverIp: ByteArray,
    private val serverPort: Int,
) {
    private class Chunk(val data: ByteArray?, val endSeq: Long)   // data == null -> app sent FIN

    @Volatile var closed = false; private set
    @Volatile var lastActive = now(); private set
    var clientIsn = 0L; private set

    @Volatile private var rcvNext = 0L        // next byte expected from the app
    @Volatile private var sndNext = 0L        // next byte we send to the app
    @Volatile private var sndUna = 0L         // oldest byte the app has not acknowledged
    @Volatile private var peerWin = 65535
    @Volatile private var established = false
    @Volatile private var finSent = false
    @Volatile private var appFin = false

    private val lock = ReentrantLock()
    private val winOpen = lock.newCondition()
    private val queue = LinkedBlockingQueue<Chunk>()
    @Volatile private var channel: SocketChannel? = null
    private var app = AppInfo("unknown", "Unknown")
    private val remoteIp = Net.ipString(serverIp, 0)
    @Volatile private var sni = ""
    private val tlsOut = Analyzer.TlsTracker()
    private val tlsIn = Analyzer.TlsTracker()

    private fun now() = System.nanoTime() / 1_000_000

    /** Called on the TUN thread for the app's SYN. */
    fun start(isn: Long) {
        clientIsn = isn
        rcvNext = (isn + 1) and MASK
        host.pool.execute { connectAndRelay() }
    }

    // ---------------------------------------------------------------- app -> remote (TUN thread)

    fun onPacket(p: ByteArray, ihl: Int, total: Int) {
        if (closed) return
        lastActive = now()
        val flags = Net.u8(p, ihl + 13)
        if ((flags and RST) != 0) { close(); return }
        if (!established) return                       // still connecting; app will retransmit
        val seq = Net.u32(p, ihl + 4)
        val ack = Net.u32(p, ihl + 8)
        val dataOff = (Net.u8(p, ihl + 12) ushr 4) * 4
        val plen = total - ihl - dataOff
        if (plen < 0) return

        if ((flags and ACK) != 0) {
            lock.withLock {
                val advance = (ack - sndUna) and MASK
                val inFlight = (sndNext - sndUna) and MASK
                if (advance in 1..inFlight) sndUna = ack
                peerWin = Net.u16(p, ihl + 14)
                winOpen.signalAll()
            }
        }
        if (plen > 0) {
            if (seq == rcvNext) {
                val data = p.copyOfRange(ihl + dataOff, ihl + dataOff + plen)
                rcvNext = (rcvNext + plen) and MASK
                note(DIR_SENT, data, data.size, tlsOut)
                queue.put(Chunk(data, rcvNext))
            } else {
                sendAck()                              // duplicate or out of order: ask again
                return
            }
        }
        if ((flags and FIN) != 0 && !appFin && ((seq + plen) and MASK) == rcvNext) {
            appFin = true
            rcvNext = (rcvNext + 1) and MASK
            queue.put(Chunk(null, rcvNext))
            sendAck()
        }
        checkDone()
    }

    private fun writerLoop(ch: SocketChannel) {
        try {
            while (!closed) {
                val c = queue.poll(1, TimeUnit.SECONDS) ?: continue
                val data = c.data
                if (data == null) {
                    try { ch.shutdownOutput() } catch (_: Exception) { }
                    return
                }
                val bb = ByteBuffer.wrap(data)
                while (bb.hasRemaining()) ch.write(bb)
                // acknowledge only after the bytes reached the real socket (natural back-pressure)
                host.writeTun(Net.tcp(serverIp, clientIp, serverPort, clientPort, sndNext, c.endSeq, ACK))
            }
        } catch (e: Exception) {
            if (!closed) reset()
        }
    }

    // ---------------------------------------------------------------- remote -> app

    private fun connectAndRelay() {
        val ch: SocketChannel
        try {
            app = host.resolveApp(6, clientIp, clientPort, serverIp, serverPort)
            ch = SocketChannel.open()
            channel = ch
            if (!host.protect(ch.socket())) throw IOException("protect failed")
            ch.socket().tcpNoDelay = true
            ch.socket().connect(InetSocketAddress(InetAddress.getByAddress(serverIp), serverPort), 8000)
        } catch (e: Exception) {
            if (!closed) {
                host.writeTun(Net.tcp(serverIp, clientIp, serverPort, clientPort, 0, rcvNext, RST or ACK))
                close()
            }
            return
        }
        if (closed) { close(); return }
        val isn = (System.nanoTime() and 0x7FFFFFFF)
        sndUna = isn
        sndNext = (isn + 1) and MASK
        established = true
        host.writeTun(Net.tcp(serverIp, clientIp, serverPort, clientPort, isn, rcvNext, SYN or ACK, mss = MSS))
        host.pool.execute { writerLoop(ch) }
        readerLoop(ch)
    }

    private fun readerLoop(ch: SocketChannel) {
        val bb = ByteBuffer.allocate(MSS)
        try {
            while (!closed) {
                bb.clear()
                val n = ch.read(bb)
                if (n < 0) break
                if (n == 0) continue
                waitForWindow(n)
                if (closed) return
                lastActive = now()
                val data = bb.array()
                note(DIR_RECEIVED, data, n, tlsIn)
                val seq = sndNext
                sndNext = (seq + n) and MASK
                host.writeTun(Net.tcp(serverIp, clientIp, serverPort, clientPort, seq, rcvNext, PSH or ACK, data, 0, n))
            }
            sendFin()
        } catch (e: Exception) {
            if (!closed) reset()
        }
    }

    private fun waitForWindow(n: Int) {
        val deadline = now() + 30_000
        lock.withLock {
            while (!closed && ((sndNext - sndUna) and MASK) + n > peerWin && now() < deadline) {
                winOpen.await(200, TimeUnit.MILLISECONDS)
            }
        }
    }

    private fun sendFin() {
        if (closed || finSent) return
        val seq = sndNext
        sndNext = (seq + 1) and MASK
        finSent = true
        host.writeTun(Net.tcp(serverIp, clientIp, serverPort, clientPort, seq, rcvNext, FIN or ACK))
        checkDone()
    }

    private fun sendAck() {
        host.writeTun(Net.tcp(serverIp, clientIp, serverPort, clientPort, sndNext, rcvNext, ACK))
    }

    private fun checkDone() {
        if (finSent && appFin && sndUna == sndNext) close()
    }

    // ---------------------------------------------------------------- lifecycle

    /** Tell the app the connection is gone, then clean up. */
    fun reset() {
        if (closed) return
        if (established) host.writeTun(Net.tcp(serverIp, clientIp, serverPort, clientPort, sndNext, rcvNext, RST or ACK))
        close()
    }

    fun close() {
        if (closed) return
        closed = true
        try { channel?.close() } catch (_: Exception) { }
        queue.clear()
        lock.withLock { winOpen.signalAll() }
        host.tcpClosed(key, this)
    }

    // ---------------------------------------------------------------- logging

    private fun note(dir: String, data: ByteArray, len: Int, tls: Analyzer.TlsTracker) {
        val info: Info = Analyzer.tcp(data, 0, len, tls, dir == DIR_SENT)
        info.domain?.let { sni = it }
        val domain = sni.ifEmpty { Analyzer.dnsCache[remoteIp] ?: "" }
        LogStore.record(app, "TCP", dir, remoteIp, serverPort, domain, len, info)
    }

    private companion object {
        const val MSS = 1400
    }
}
