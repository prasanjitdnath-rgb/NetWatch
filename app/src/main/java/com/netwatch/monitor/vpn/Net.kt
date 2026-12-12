package com.netwatch.monitor.vpn

import java.util.concurrent.atomic.AtomicInteger

/** Byte helpers and IPv4/TCP/UDP packet builders. */
object Net {
    const val FIN = 1
    const val SYN = 2
    const val RST = 4
    const val PSH = 8
    const val ACK = 16
    const val MASK = 0xFFFFFFFFL

    private val ipId = AtomicInteger(1)

    fun u8(b: ByteArray, i: Int) = b[i].toInt() and 0xFF
    fun u16(b: ByteArray, i: Int) = (u8(b, i) shl 8) or u8(b, i + 1)
    fun u32(b: ByteArray, i: Int): Long = (u16(b, i).toLong() shl 16) or u16(b, i + 2).toLong()

    fun put16(b: ByteArray, i: Int, v: Int) {
        b[i] = (v ushr 8).toByte()
        b[i + 1] = v.toByte()
    }

    fun put32(b: ByteArray, i: Int, v: Long) {
        put16(b, i, ((v ushr 16) and 0xFFFF).toInt())
        put16(b, i + 2, (v and 0xFFFF).toInt())
    }

    fun ipString(b: ByteArray, i: Int) = "${u8(b, i)}.${u8(b, i + 1)}.${u8(b, i + 2)}.${u8(b, i + 3)}"

    /** One's complement checksum over [len] bytes, starting from [initial]. */
    fun checksum(b: ByteArray, off: Int, len: Int, initial: Long = 0): Int {
        var sum = initial
        var i = off
        val end = off + len
        while (i + 1 < end) { sum += u16(b, i); i += 2 }
        if (i < end) sum += (u8(b, i) shl 8)
        while ((sum ushr 16) != 0L) sum = (sum and 0xFFFF) + (sum ushr 16)
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun pseudoSum(p: ByteArray, proto: Int, l4Len: Int): Long =
        (u16(p, 12) + u16(p, 14) + u16(p, 16) + u16(p, 18) + proto + l4Len).toLong()

    private fun ipHeader(p: ByteArray, proto: Int, src: ByteArray, dst: ByteArray) {
        p[0] = 0x45
        put16(p, 2, p.size)
        put16(p, 4, ipId.getAndIncrement() and 0xFFFF)
        put16(p, 6, 0x4000)               // don't fragment
        p[8] = 64
        p[9] = proto.toByte()
        System.arraycopy(src, 0, p, 12, 4)
        System.arraycopy(dst, 0, p, 16, 4)
        put16(p, 10, checksum(p, 0, 20))
    }

    /** Builds a complete IPv4+TCP packet. [mss] adds the MSS option (SYN-ACK only). */
    fun tcp(
        src: ByteArray, dst: ByteArray, sp: Int, dp: Int,
        seq: Long, ack: Long, flags: Int,
        data: ByteArray? = null, dOff: Int = 0, dLen: Int = 0, mss: Int = 0,
    ): ByteArray {
        val hl = if (mss > 0) 24 else 20
        val p = ByteArray(20 + hl + dLen)
        ipHeader(p, 6, src, dst)
        val t = 20
        put16(p, t, sp)
        put16(p, t + 2, dp)
        put32(p, t + 4, seq and MASK)
        put32(p, t + 8, ack and MASK)
        p[t + 12] = ((hl / 4) shl 4).toByte()
        p[t + 13] = flags.toByte()
        put16(p, t + 14, 65535)
        if (mss > 0) {
            p[t + 20] = 2; p[t + 21] = 4
            put16(p, t + 22, mss)
        }
        if (dLen > 0 && data != null) System.arraycopy(data, dOff, p, t + hl, dLen)
        put16(p, t + 16, checksum(p, t, hl + dLen, pseudoSum(p, 6, hl + dLen)))
        return p
    }

    fun udp(src: ByteArray, dst: ByteArray, sp: Int, dp: Int, data: ByteArray, dOff: Int, dLen: Int): ByteArray {
        val p = ByteArray(28 + dLen)
        ipHeader(p, 17, src, dst)
        put16(p, 20, sp)
        put16(p, 22, dp)
        put16(p, 24, 8 + dLen)
        System.arraycopy(data, dOff, p, 28, dLen)
        var c = checksum(p, 20, 8 + dLen, pseudoSum(p, 17, 8 + dLen))
        if (c == 0) c = 0xFFFF
        put16(p, 26, c)
        return p
    }

    fun tcpKey(srcPort: Int, dstIp: ByteArray, dstPort: Int): Long =
        (srcPort.toLong() shl 48) or (((u32(dstIp, 0)) and MASK) shl 16) or dstPort.toLong()
}
