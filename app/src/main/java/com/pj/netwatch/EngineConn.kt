package com.pj.netwatch

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult
import javax.net.ssl.SSLEngineResult.HandshakeStatus
import javax.net.ssl.SSLEngineResult.Status

/** Blocking TLS server-side pump on top of plain streams (client <-> NetWatch). */
class EngineConn(
    private val engine: SSLEngine,
    private val inp: InputStream,
    private val out: OutputStream,
    initial: ByteArray?
) {
    private val pkt = engine.session.packetBufferSize
    private val app = engine.session.applicationBufferSize
    private var netIn = ByteBuffer.allocate(pkt * 2)
    private val netOut = ByteBuffer.allocate(pkt)
    private val wrapLock = Any()
    private val rbuf = ByteArray(16384)

    init {
        if (initial != null) netIn.put(initial)
    }

    private fun runTasks() {
        var t = engine.delegatedTask
        while (t != null) { t.run(); t = engine.delegatedTask }
    }

    private fun wrapOnce(src: ByteBuffer): Int = synchronized(wrapLock) {
        netOut.clear()
        val res = engine.wrap(src, netOut)
        netOut.flip()
        if (netOut.hasRemaining()) {
            out.write(netOut.array(), 0, netOut.limit())
            out.flush()
        }
        if (res.handshakeStatus == HandshakeStatus.NEED_TASK) runTasks()
        if (res.status != Status.OK && res.status != Status.CLOSED) throw IOException("wrap " + res.status)
        res.bytesConsumed()
    }

    /** Returns decrypted bytes (possibly empty while the handshake progresses) or null on close. */
    private fun unwrapOnce(): ByteArray? {
        while (true) {
            netIn.flip()
            val dst = ByteBuffer.allocate(app)
            val res: SSLEngineResult = try { engine.unwrap(netIn, dst) } finally { netIn.compact() }
            when (res.status) {
                Status.OK -> {
                    if (res.handshakeStatus == HandshakeStatus.NEED_TASK) runTasks()
                    dst.flip()
                    val b = ByteArray(dst.remaining())
                    dst.get(b)
                    return b
                }
                Status.BUFFER_UNDERFLOW -> {
                    val n = inp.read(rbuf)
                    if (n < 0) return null
                    if (netIn.remaining() < n) {
                        val nb = ByteBuffer.allocate(netIn.capacity() + n + pkt)
                        netIn.flip(); nb.put(netIn); netIn = nb
                    }
                    netIn.put(rbuf, 0, n)
                }
                Status.CLOSED -> return null
                else -> throw IOException("unwrap " + res.status)
            }
        }
    }

    private fun pumpHandshake() {
        while (true) {
            when (engine.handshakeStatus) {
                HandshakeStatus.NEED_WRAP -> wrapOnce(ByteBuffer.allocate(0))
                HandshakeStatus.NEED_TASK -> runTasks()
                else -> return
            }
        }
    }

    fun handshake() {
        engine.beginHandshake()
        while (true) {
            when (engine.handshakeStatus) {
                HandshakeStatus.NEED_UNWRAP, HandshakeStatus.NEED_UNWRAP_AGAIN -> {
                    unwrapOnce() ?: throw IOException("closed during handshake")
                }
                HandshakeStatus.NEED_WRAP -> wrapOnce(ByteBuffer.allocate(0))
                HandshakeStatus.NEED_TASK -> runTasks()
                else -> return
            }
        }
    }

    fun read(): ByteArray? {
        while (true) {
            val b = unwrapOnce() ?: return null
            pumpHandshake()
            if (b.isNotEmpty()) return b
        }
    }

    fun write(data: ByteArray) {
        val bb = ByteBuffer.wrap(data)
        while (bb.hasRemaining()) {
            if (wrapOnce(bb) == 0 && bb.hasRemaining()) throw IOException("wrap stalled")
        }
    }

    fun close() {
        try {
            engine.closeOutbound()
            var i = 0
            while (!engine.isOutboundDone && i++ < 4) wrapOnce(ByteBuffer.allocate(0))
        } catch (e: Exception) {
        }
    }
}
