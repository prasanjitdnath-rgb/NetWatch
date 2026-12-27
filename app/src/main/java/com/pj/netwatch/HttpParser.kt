package com.pj.netwatch

import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets

class HttpMsg(val isRequest: Boolean) {
    var method = ""
    var target = ""
    var status = 0
    var startLine = ""
    val headers = ArrayList<Pair<String, String>>()
    val body = ByteArrayOutputStream()
    var bodyLen = 0L
    var headLen = 0

    fun h(name: String): String? = headers.firstOrNull { it.first.equals(name, true) }?.second
    fun headText(): String = startLine + "\n" + headers.joinToString("\n") { it.first + ": " + it.second }
}

/** Incremental HTTP/1.x parser for one direction of a connection. */
class HttpStream(
    private val isRequest: Boolean,
    private val noBody: () -> Boolean,
    private val onHead: (HttpMsg) -> Unit,
    private val onDone: (HttpMsg) -> Unit
) {
    private enum class S { HEAD, LEN, CHUNK_SIZE, CHUNK_DATA, CHUNK_CRLF, TRAILER, UNTIL_CLOSE, RAW }

    private var state = S.HEAD
    private var buf = ByteArray(8192)
    private var len = 0
    private var remaining = 0L
    private var cur: HttpMsg? = null
    private val cap = 262_144

    private fun consume(n: Int) {
        System.arraycopy(buf, n, buf, 0, len - n)
        len -= n
    }

    private fun indexOf(p: String): Int {
        val pb = p.toByteArray()
        var i = 0
        while (i <= len - pb.size) {
            var ok = true
            for (j in pb.indices) if (buf[i + j] != pb[j]) { ok = false; break }
            if (ok) return i
            i++
        }
        return -1
    }

    private fun addBody(n: Int) {
        val m = cur ?: return
        m.bodyLen += n
        val room = cap - m.body.size()
        if (room > 0) m.body.write(buf, 0, minOf(n, room))
    }

    private fun finish() {
        val m = cur
        cur = null
        state = S.HEAD
        if (m != null) onDone(m)
    }

    fun feed(data: ByteArray) {
        if (len + data.size > buf.size) buf = buf.copyOf(maxOf(buf.size * 2, len + data.size))
        System.arraycopy(data, 0, buf, len, data.size)
        len += data.size
        while (true) {
            when (state) {
                S.HEAD -> {
                    val i = indexOf("\r\n\r\n")
                    if (i < 0) {
                        if (len > 65_536) { state = S.RAW; len = 0 }
                        return
                    }
                    if (!parseHead(i)) { state = S.RAW; len = 0; return }
                    consume(i + 4)
                }
                S.LEN -> {
                    if (len == 0) return
                    val n = minOf(len.toLong(), remaining).toInt()
                    addBody(n); consume(n); remaining -= n
                    if (remaining == 0L) finish() else return
                }
                S.CHUNK_SIZE -> {
                    val i = indexOf("\r\n")
                    if (i < 0) return
                    val line = String(buf, 0, i, StandardCharsets.ISO_8859_1).substringBefore(';').trim()
                    val size = line.toLongOrNull(16) ?: run { state = S.RAW; len = 0; return }
                    consume(i + 2)
                    if (size == 0L) state = S.TRAILER else { remaining = size; state = S.CHUNK_DATA }
                }
                S.CHUNK_DATA -> {
                    if (len == 0) return
                    val n = minOf(len.toLong(), remaining).toInt()
                    addBody(n); consume(n); remaining -= n
                    if (remaining == 0L) state = S.CHUNK_CRLF else return
                }
                S.CHUNK_CRLF -> {
                    if (len < 2) return
                    consume(2); state = S.CHUNK_SIZE
                }
                S.TRAILER -> {
                    val i = indexOf("\r\n")
                    if (i < 0) return
                    consume(i + 2)
                    if (i == 0) finish()
                }
                S.UNTIL_CLOSE -> {
                    if (len > 0) { addBody(len); len = 0 }
                    return
                }
                S.RAW -> { len = 0; return }
            }
        }
    }

    /** Connection closed: complete bodies that end at EOF or were cut short. */
    fun close() {
        if (cur != null && state != S.HEAD && state != S.RAW) finish()
    }

    private fun parseHead(end: Int): Boolean {
        val text = String(buf, 0, end, StandardCharsets.ISO_8859_1)
        val lines = text.split("\r\n")
        val first = lines[0]
        val m = HttpMsg(isRequest)
        m.startLine = first
        m.headLen = end + 4
        if (isRequest) {
            val p = first.split(" ")
            if (p.size < 3 || !p[2].startsWith("HTTP/")) return false
            m.method = p[0]; m.target = p[1]
        } else {
            val p = first.split(" ", limit = 3)
            if (p.size < 2 || !p[0].startsWith("HTTP/")) return false
            m.status = p[1].toIntOrNull() ?: return false
        }
        for (k in 1 until lines.size) {
            val l = lines[k]
            val c = l.indexOf(':')
            if (c > 0) m.headers.add(l.substring(0, c).trim() to l.substring(c + 1).trim())
        }
        cur = m
        onHead(m)
        val chunked = m.h("Transfer-Encoding")?.contains("chunked", true) == true
        val cl = m.h("Content-Length")?.toLongOrNull()
        if (isRequest) {
            state = when {
                chunked -> S.CHUNK_SIZE
                cl != null && cl > 0 -> { remaining = cl; S.LEN }
                else -> { finish(); return true }
            }
        } else {
            val st = m.status
            if (st == 101) { state = S.RAW; finish(); state = S.RAW; return true }
            if (st in 100..199 || st == 204 || st == 304 || noBody()) { finish(); return true }
            state = when {
                chunked -> S.CHUNK_SIZE
                cl != null -> if (cl > 0) { remaining = cl; S.LEN } else { finish(); return true }
                else -> S.UNTIL_CLOSE
            }
        }
        return true
    }
}
