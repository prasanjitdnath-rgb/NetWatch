package com.netwatch.monitor.core

import java.util.concurrent.ConcurrentHashMap

/**
 * Light-weight payload inspection: DNS, TLS (SNI) and plain HTTP.
 * HTTPS content is encrypted, so for TLS only metadata (SNI, record type, size) is available.
 */
object Analyzer {
    /** ip -> domain, learned from DNS answers. */
    val dnsCache = ConcurrentHashMap<String, String>()

    /** Tracks TLS record boundaries across TCP segments (one per direction). */
    class TlsTracker {
        var remaining = 0
        var type = 0
    }

    private fun u8(b: ByteArray, i: Int) = b[i].toInt() and 0xFF
    private fun u16(b: ByteArray, i: Int) = (u8(b, i) shl 8) or u8(b, i + 1)

    // ---------------------------------------------------------------- DNS

    fun dns(b: ByteArray, off: Int, len: Int): Info? =
        try { parseDns(b, off, len) } catch (e: Exception) { null }

    private fun parseDns(b: ByteArray, off: Int, len: Int): Info? {
        if (len < 12) return null
        val end = off + len
        val flags = u16(b, off + 2)
        val response = (flags and 0x8000) != 0
        val rcode = flags and 0xF
        val qd = u16(b, off + 4)
        val an = u16(b, off + 6)
        var p = off + 12
        var qname = ""
        if (qd > 0) {
            val r = readName(b, off, end, p)
            qname = r.first
            p = r.second + 4
        }
        if (qname.isEmpty()) return null
        if (!response) return Info("DNS query: $qname", "DNS query: $qname")
        if (rcode == 3) return Info("DNS answer: $qname", "DNS answer: $qname -> NXDOMAIN")

        val addrs = ArrayList<String>()
        var i = 0
        while (i < an && p < end) {
            p = readName(b, off, end, p).second
            if (p + 10 > end) break
            val type = u16(b, p)
            val rdlen = u16(b, p + 8)
            p += 10
            if (p + rdlen > end) break
            if (type == 1 && rdlen == 4) {
                addrs.add("${u8(b, p)}.${u8(b, p + 1)}.${u8(b, p + 2)}.${u8(b, p + 3)}")
            } else if (type == 28 && rdlen == 16) {
                addrs.add((0 until 8).joinToString(":") { Integer.toHexString(u16(b, p + it * 2)) })
            }
            p += rdlen
            i++
        }
        if (dnsCache.size > 4096) dnsCache.clear()
        for (a in addrs) if (a.indexOf(':') < 0) dnsCache[a] = qname
        val text = if (addrs.isEmpty()) "DNS answer: $qname (no address records)"
        else "DNS answer: $qname -> ${addrs.joinToString(", ")}"
        return Info("DNS answer: $qname", text)
    }

    private fun readName(b: ByteArray, base: Int, end: Int, start: Int): Pair<String, Int> {
        val sb = StringBuilder()
        var p = start
        var next = -1
        var hops = 0
        while (p < end) {
            val l = u8(b, p)
            if (l == 0) { p++; break }
            if ((l and 0xC0) == 0xC0) {
                if (p + 1 >= end) break
                if (next < 0) next = p + 2
                p = base + (((l and 0x3F) shl 8) or u8(b, p + 1))
                if (++hops > 10) break
                continue
            }
            p++
            if (p + l > end) break
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(b, p, l, Charsets.ISO_8859_1))
            p += l
        }
        return Pair(sb.toString(), if (next >= 0) next else p)
    }

    // ---------------------------------------------------------------- TCP

    fun tcp(b: ByteArray, off: Int, len: Int, t: TlsTracker, outbound: Boolean): Info {
        try {
            val tls = tlsInfo(b, off, len, t, outbound)
            if (tls != null) return tls
            val http = http(b, off, len, outbound)
            if (http != null) return http
        } catch (e: Exception) {
            t.remaining = 0
        }
        return Info("TCP data", "TCP data", isData = true)
    }

    private fun isHeader(b: ByteArray, i: Int) =
        u8(b, i) in 0x14..0x17 && u8(b, i + 1) == 3 && u8(b, i + 2) <= 4

    private fun tlsInfo(b: ByteArray, off: Int, len: Int, t: TlsTracker, outbound: Boolean): Info? {
        val end = off + len
        if (t.remaining <= 0 && !(len >= 5 && isHeader(b, off))) return null
        var p = off
        var first = -1
        var hello = false
        var sni: String? = null
        while (p < end) {
            if (t.remaining > 0) {
                val take = minOf(t.remaining, end - p)
                if (first < 0) first = t.type
                t.remaining -= take
                p += take
            } else if (end - p >= 5 && isHeader(b, p)) {
                val type = u8(b, p)
                if (first < 0) {
                    first = type
                    if (type == 0x16 && outbound && end - p > 5 && u8(b, p + 5) == 1) {
                        hello = true
                        sni = parseSni(b, p, end - p)
                    }
                }
                t.type = type
                t.remaining = u16(b, p + 3)
                p += 5
            } else break
        }
        return when {
            first < 0 -> null
            hello -> Info("TLS ClientHello", "TLS ClientHello -> ${sni ?: "(no SNI)"}", false, sni)
            first == 0x17 -> Info("TLS encrypted data", "TLS encrypted data", true)
            first == 0x15 -> Info("TLS alert", "TLS alert", true)
            else -> Info("TLS handshake", "TLS handshake", true)
        }
    }

    /** [off] points at the TLS record header of a ClientHello. */
    private fun parseSni(b: ByteArray, off: Int, len: Int): String? {
        try {
            val end = off + len
            var p = off + 5 + 1 + 3 + 2 + 32          // record hdr, hs type+len, version, random
            p += 1 + u8(b, p)                           // session id
            p += 2 + u16(b, p)                          // cipher suites
            p += 1 + u8(b, p)                           // compression
            val extEnd = minOf(p + 2 + u16(b, p), end)
            p += 2
            while (p + 4 <= extEnd) {
                val type = u16(b, p)
                val l = u16(b, p + 2)
                p += 4
                if (type == 0 && l >= 5 && p + 5 <= end) {
                    val n = u16(b, p + 3)
                    if (p + 5 + n <= end) return String(b, p + 5, n, Charsets.ISO_8859_1)
                }
                p += l
            }
        } catch (e: Exception) {
        }
        return null
    }

    // ---------------------------------------------------------------- HTTP (port 80 etc.)

    private val methods = arrayOf("GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ")

    private fun http(b: ByteArray, off: Int, len: Int, outbound: Boolean): Info? {
        if (len < 5) return null
        val head = String(b, off, minOf(len, 2048), Charsets.ISO_8859_1)
        val ct = header(head, "Content-Type")
        val cl = header(head, "Content-Length")
        val file = header(head, "Content-Disposition")
            ?.let { Regex("filename=\"?([^\";]+)").find(it)?.groupValues?.get(1) }
        val extra = listOfNotNull(ct, cl?.let { "$it B" }, file?.let { "file: $it" }).joinToString(" | ")
        val suffix = if (extra.isEmpty()) "" else " [$extra]"
        if (outbound) {
            val m = methods.firstOrNull { head.startsWith(it) } ?: return null
            val parts = head.substringBefore("\r\n").take(300).split(' ')
            val path = parts.getOrNull(1) ?: "/"
            val host = header(head, "Host")
            val url = if (host != null && path.startsWith("/")) host + path else path
            val t = "HTTP ${m.trim()} $url$suffix"
            return Info(t, t, false, host?.substringBefore(':'))
        }
        if (!head.startsWith("HTTP/1.")) return null
        val t = "HTTP response: ${head.substringBefore("\r\n").take(80)}$suffix"
        return Info(t, t)
    }

    private fun header(head: String, name: String): String? {
        val i = head.indexOf("\r\n$name:", ignoreCase = true)
        if (i < 0) return null
        val s = i + name.length + 3
        val e = head.indexOf("\r\n", s)
        return head.substring(s, if (e < 0) head.length else e).trim().ifEmpty { null }
    }
}
