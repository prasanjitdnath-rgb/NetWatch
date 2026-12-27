package com.pj.netwatch

import java.nio.charset.StandardCharsets

class Analysis(val summary: String, val details: String, val host: String?, val tlsHello: Boolean = false)

object Analyzer {
    private val methods = arrayOf("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ")

    fun preview(b: ByteArray, max: Int = 1200): String {
        val n = minOf(b.size, max)
        val sb = StringBuilder(n)
        for (i in 0 until n) {
            val c = b[i].toInt() and 0xFF
            sb.append(if (c in 32..126 || c == 10 || c == 13 || c == 9) c.toChar() else '.')
        }
        if (b.size > max) sb.append("\n... (+").append(b.size - max).append(" bytes)")
        return sb.toString()
    }

    fun analyze(proto: String, port: Int, data: ByteArray, sent: Boolean): Analysis {
        try {
            if (proto == "UDP" && (port == 53 || port == 5353)) dns(data, sent)?.let { return it }
            if (proto == "TCP" || proto == "HTTPS") {
                http(data)?.let { return it }
                if (proto == "TCP") tls(data)?.let { return it }
            }
        } catch (e: Exception) {
        }
        val kind = if (proto == "UDP" && port == 443) "QUIC/UDP datagram" else "$proto data"
        return Analysis("$kind (${data.size} B)", preview(data), null)
    }

    private fun http(b: ByteArray): Analysis? {
        if (b.size < 8) return null
        val s = String(b, 0, minOf(b.size, 4096), StandardCharsets.ISO_8859_1)
        val isReq = methods.any { s.startsWith(it) }
        val isRes = s.startsWith("HTTP/1.")
        if (!isReq && !isRes) return null
        val endIdx = s.indexOf("\r\n\r\n")
        val head = if (endIdx >= 0) s.substring(0, endIdx) else s
        val first = head.lineSequence().first().take(160)
        fun header(n: String): String? =
            Regex("(?im)^" + n + ":\\s*(.+)$").find(head)?.groupValues?.get(1)?.trim()

        val host = header("Host")
        val ctype = header("Content-Type")
        val file = Regex("filename\\*?=\"?([^\";\\r\\n]+)").find(head)?.groupValues?.get(1)
        val multipart = ctype?.contains("multipart", true) == true
        val sb = StringBuilder()
        sb.append(if (isReq) "Type: HTTP request (cleartext)\n" else "Type: HTTP response (cleartext)\n")
        if (host != null) sb.append("Host: ").append(host).append('\n')
        if (ctype != null) sb.append("Content-Type: ").append(ctype).append('\n')
        if (file != null) sb.append("File name: ").append(file).append('\n')
        sb.append("\n").append(head)
        if (endIdx >= 0 && endIdx + 4 < b.size) {
            sb.append("\n\n--- body preview ---\n").append(preview(b.copyOfRange(endIdx + 4, b.size)))
        }
        var summary = first
        if (isReq && host != null) summary += "  ($host)"
        if (file != null) summary += "  [file: $file]"
        if (multipart) summary += "  [multipart upload]"
        return Analysis(summary, sb.toString(), host)
    }

    private fun tls(b: ByteArray): Analysis? {
        if (b.size < 6 || Pkt.u8(b, 1) != 3) return null
        return when (Pkt.u8(b, 0)) {
            0x16 -> if (Pkt.u8(b, 5) == 1) {
                val sni = parseSni(b)
                Analysis(
                    "TLS ClientHello -> ${sni ?: "unknown host"}",
                    "Encrypted HTTPS/TLS connection\nServer name (SNI): ${sni ?: "n/a"}",
                    sni, true
                )
            } else Analysis("TLS handshake (${b.size} B)", "TLS handshake message", null)
            0x17 -> Analysis(
                "TLS encrypted data (${b.size} B)",
                "Content is end-to-end encrypted (HTTPS). Destination and size are visible; payload is not.",
                null
            )
            else -> null
        }
    }

    fun parseSni(b: ByteArray): String? {
        try {
            var p = 43
            p += 1 + Pkt.u8(b, p)
            p += 2 + Pkt.u16(b, p)
            p += 1 + Pkt.u8(b, p)
            val extTotal = Pkt.u16(b, p); p += 2
            val end = minOf(b.size, p + extTotal)
            while (p + 4 <= end) {
                val type = Pkt.u16(b, p)
                val l = Pkt.u16(b, p + 2)
                p += 4
                if (type == 0 && l >= 5) {
                    val nameLen = Pkt.u16(b, p + 3)
                    return String(b, p + 5, nameLen, StandardCharsets.US_ASCII)
                }
                p += l
            }
        } catch (e: Exception) {
        }
        return null
    }

    private fun dnsName(b: ByteArray, start: Int): Pair<String, Int> {
        val sb = StringBuilder()
        var p = start
        var next = -1
        var jumps = 0
        while (true) {
            val l = Pkt.u8(b, p)
            if (l == 0) { p++; break }
            if ((l and 0xC0) == 0xC0) {
                val ptr = ((l and 0x3F) shl 8) or Pkt.u8(b, p + 1)
                if (next < 0) next = p + 2
                p = ptr
                if (++jumps > 10) break
                continue
            }
            p++
            sb.append(String(b, p, l, StandardCharsets.US_ASCII)).append('.')
            p += l
        }
        return sb.toString().trimEnd('.') to (if (next >= 0) next else p)
    }

    fun dnsQueryName(b: ByteArray): String? = try {
        if (b.size > 13) dnsName(b, 12).first.lowercase() else null
    } catch (e: Exception) { null }

    private fun dns(b: ByteArray, sent: Boolean): Analysis? {
        if (b.size < 13) return null
        val qd = Pkt.u16(b, 4)
        val an = Pkt.u16(b, 6)
        if (qd < 1) return null
        val (qname, afterName) = dnsName(b, 12)
        if (sent) return Analysis("DNS query: $qname", "DNS lookup for $qname", null)
        var p = afterName + 4
        val ips = ArrayList<String>()
        try {
            for (i in 0 until an) {
                val (_, np) = dnsName(b, p)
                p = np
                val type = Pkt.u16(b, p)
                val rdLen = Pkt.u16(b, p + 8)
                p += 10
                if (type == 1 && rdLen == 4) {
                    val ip = Pkt.ipStr(b, p)
                    ips.add(ip)
                    LogStore.dnsCache[ip] = qname
                }
                p += rdLen
            }
        } catch (e: Exception) {
        }
        return Analysis(
            "DNS answer: $qname -> ${if (ips.isEmpty()) "no IPv4" else ips.joinToString()}",
            "Domain: $qname\nResolved IPs: ${ips.joinToString()}", null
        )
    }
}
