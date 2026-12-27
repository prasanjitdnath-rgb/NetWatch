package com.pj.netwatch

import android.net.VpnService
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Loopback TLS interception proxy. The VPN relay hands port-443 connections to it; it terminates
 * TLS with a certificate signed by the NetWatch CA, opens a verified TLS session to the real
 * server and exposes the plaintext HTTP to the URL recorder. Hosts that reject our certificate
 * (pinned apps) are remembered and passed through untouched from then on.
 */
class MitmProxy(private val vpn: VpnService, private val pool: ExecutorService) {

    class Ctx(val info: ConnInfo, val dst: InetAddress, val dp: Int)

    val ctxMap = ConcurrentHashMap<Int, Ctx>()
    private var server: ServerSocket? = null
    val port: Int get() = server?.localPort ?: 0
    val running: Boolean get() = server?.isClosed == false

    fun start() {
        val ss = ServerSocket(0, 256, InetAddress.getByName("127.0.0.1"))
        server = ss
        pool.execute {
            while (!ss.isClosed) {
                try {
                    val s = ss.accept()
                    pool.execute { handle(s) }
                } catch (e: Exception) {
                    break
                }
            }
        }
    }

    fun stop() {
        try { server?.close() } catch (e: Exception) { }
        ctxMap.clear()
    }

    private fun closeQuiet(s: Socket?) { try { s?.close() } catch (e: Exception) { } }

    private fun readFully(i: InputStream, n: Int): ByteArray? {
        val b = ByteArray(n)
        var o = 0
        while (o < n) {
            val r = i.read(b, o, n - o)
            if (r < 0) return null
            o += r
        }
        return b
    }

    private fun handle(s: Socket) {
        var ctx: Ctx? = null
        for (i in 0 until 40) {
            ctx = ctxMap.remove(s.port)
            if (ctx != null) break
            try { Thread.sleep(50) } catch (e: Exception) { }
        }
        if (ctx == null) { closeQuiet(s); return }
        val info = ctx.info
        try {
            val cin = s.getInputStream()
            val hdr = readFully(cin, 5) ?: return
            var first = hdr
            val isTls = (hdr[0].toInt() and 0xFF) == 0x16 && (hdr[1].toInt() and 0xFF) == 3
            if (isTls) {
                val l = Pkt.u16(hdr, 3)
                if (l in 1..16640) {
                    val body = readFully(cin, l) ?: return
                    first = hdr + body
                }
            }
            val sni = if (isTls) Analyzer.parseSni(first) else null
            if (sni != null) info.host = sni
            val hostForBlock = sni ?: LogStore.dnsCache[info.ip]
            if (LogStore.isBlocked(hostForBlock)) {
                Traffic.note(info, "Blocked connection to $hostForBlock")
                return
            }
            if (!isTls || sni == null || LogStore.isBypassed(sni) || !CertAuthority.ready) {
                passthrough(ctx, s, first, sni)
            } else {
                intercept(ctx, s, first, sni)
            }
        } catch (e: Exception) {
        } finally {
            closeQuiet(s)
        }
    }

    private fun pipe(inp: InputStream, out: OutputStream, onData: (ByteArray) -> Unit) {
        val buf = ByteArray(16384)
        while (true) {
            val n = inp.read(buf)
            if (n < 0) break
            val d = buf.copyOf(n)
            onData(d)
            out.write(d)
            out.flush()
        }
    }

    private fun passthrough(ctx: Ctx, s: Socket, first: ByteArray, sni: String?) {
        val info = ctx.info
        val up = Socket()
        try {
            vpn.protect(up)
            up.connect(InetSocketAddress(ctx.dst, ctx.dp), 10000)
            if (sni != null) LogStore.touchHost(info, sni)
            Traffic.log(info, "TCP", true, first)
            val uo = up.getOutputStream()
            uo.write(first); uo.flush()
            val t = pool.submit {
                try { pipe(up.getInputStream(), s.getOutputStream()) { Traffic.log(info, "TCP", false, it) } }
                catch (e: Exception) { } finally { closeQuiet(s) }
            }
            try { pipe(s.getInputStream(), uo) { Traffic.log(info, "TCP", true, it) } } catch (e: Exception) { }
            t.cancel(false)
        } finally {
            closeQuiet(up)
        }
    }

    private fun intercept(ctx: Ctx, s: Socket, first: ByteArray, sni: String) {
        val info = ctx.info
        val raw = Socket()
        vpn.protect(raw)
        raw.connect(InetSocketAddress(ctx.dst, ctx.dp), 10000)
        val up: SSLSocket
        try {
            up = (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(raw, sni, ctx.dp, true) as SSLSocket
            val p = up.sslParameters
            p.applicationProtocols = arrayOf("http/1.1")
            p.endpointIdentificationAlgorithm = "HTTPS"
            up.sslParameters = p
            up.startHandshake()
        } catch (e: Exception) {
            closeQuiet(raw)
            Traffic.note(info, "Upstream TLS to $sni failed: ${e.message}")
            return
        }
        val eng = CertAuthority.sslContextFor(sni).createSSLEngine().apply {
            useClientMode = false
            val sp = sslParameters
            sp.applicationProtocols = arrayOf("http/1.1")
            sslParameters = sp
        }
        val ec = EngineConn(eng, s.getInputStream(), s.getOutputStream(), first)
        try {
            ec.handshake()
        } catch (e: Exception) {
            LogStore.addBypass(sni)
            Traffic.note(info, "$sni rejected the NetWatch certificate (pinned app or CA not trusted). Host will pass through unencrypted-view from now on.")
            LogStore.touchHost(info, sni)
            closeQuiet(up)
            return
        }
        val http = HttpSession(info, true, true, sni)
        val upIn = up.inputStream
        val upOut = up.outputStream
        val t = pool.submit {
            try {
                val buf = ByteArray(16384)
                while (true) {
                    val n = upIn.read(buf)
                    if (n < 0) break
                    val d = buf.copyOf(n)
                    http.onServerData(d)
                    Traffic.log(info, "HTTPS", false, d)
                    ec.write(d)
                }
            } catch (e: Exception) {
            } finally {
                closeQuiet(s)
            }
        }
        try {
            while (true) {
                val d = ec.read() ?: break
                http.onClientData(d)
                Traffic.log(info, "HTTPS", true, d)
                upOut.write(d)
                upOut.flush()
            }
        } catch (e: Exception) {
        }
        http.close()
        ec.close()
        closeQuiet(up)
        closeQuiet(s)
        t.cancel(false)
    }
}
