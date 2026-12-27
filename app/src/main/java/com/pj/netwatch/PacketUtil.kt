package com.pj.netwatch

object Pkt {
    const val FIN = 0x01
    const val SYN = 0x02
    const val RST = 0x04
    const val PSH = 0x08
    const val ACK = 0x10
    const val M = 0xFFFFFFFFL
    val EMPTY = ByteArray(0)

    fun u8(b: ByteArray, i: Int): Int = b[i].toInt() and 0xFF
    fun u16(b: ByteArray, i: Int): Int = (u8(b, i) shl 8) or u8(b, i + 1)
    fun u32(b: ByteArray, i: Int): Long =
        (u8(b, i).toLong() shl 24) or (u8(b, i + 1).toLong() shl 16) or
            (u8(b, i + 2).toLong() shl 8) or u8(b, i + 3).toLong()

    fun put16(b: ByteArray, i: Int, v: Int) {
        b[i] = (v shr 8).toByte(); b[i + 1] = v.toByte()
    }

    fun put32(b: ByteArray, i: Int, v: Long) {
        b[i] = (v shr 24).toByte(); b[i + 1] = (v shr 16).toByte()
        b[i + 2] = (v shr 8).toByte(); b[i + 3] = v.toByte()
    }

    fun ipStr(b: ByteArray, i: Int): String = "${u8(b, i)}.${u8(b, i + 1)}.${u8(b, i + 2)}.${u8(b, i + 3)}"

    private fun checksum(b: ByteArray, off: Int, len: Int, initial: Long): Int {
        var sum = initial
        var i = off
        val end = off + len
        while (i + 1 < end) {
            sum += u16(b, i); i += 2
        }
        if (i < end) sum += (u8(b, i) shl 8).toLong()
        while ((sum shr 16) != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return sum.inv().toInt() and 0xFFFF
    }

    private fun l4Checksum(src: ByteArray, dst: ByteArray, proto: Int, l4: ByteArray): Int {
        val pseudo = (u16(src, 0) + u16(src, 2) + u16(dst, 0) + u16(dst, 2) + proto + l4.size).toLong()
        return checksum(l4, 0, l4.size, pseudo)
    }

    private fun buildIp(src: ByteArray, dst: ByteArray, proto: Int, l4: ByteArray): ByteArray {
        val total = 20 + l4.size
        val p = ByteArray(total)
        p[0] = 0x45
        put16(p, 2, total)
        put16(p, 6, 0x4000)
        p[8] = 64
        p[9] = proto.toByte()
        System.arraycopy(src, 0, p, 12, 4)
        System.arraycopy(dst, 0, p, 16, 4)
        put16(p, 10, checksum(p, 0, 20, 0))
        System.arraycopy(l4, 0, p, 20, l4.size)
        return p
    }

    fun buildTcp(
        src: ByteArray, dst: ByteArray, sp: Int, dp: Int,
        seq: Long, ack: Long, flags: Int, payload: ByteArray, mss: Boolean = false
    ): ByteArray {
        val hdr = if (mss) 24 else 20
        val l4 = ByteArray(hdr + payload.size)
        put16(l4, 0, sp); put16(l4, 2, dp)
        put32(l4, 4, seq and M); put32(l4, 8, ack and M)
        l4[12] = ((hdr / 4) shl 4).toByte()
        l4[13] = flags.toByte()
        put16(l4, 14, 65535)
        if (mss) {
            l4[20] = 2; l4[21] = 4; put16(l4, 22, 1360)
        }
        System.arraycopy(payload, 0, l4, hdr, payload.size)
        put16(l4, 16, l4Checksum(src, dst, 6, l4))
        return buildIp(src, dst, 6, l4)
    }

    fun buildUdp(src: ByteArray, dst: ByteArray, sp: Int, dp: Int, payload: ByteArray): ByteArray {
        val l4 = ByteArray(8 + payload.size)
        put16(l4, 0, sp); put16(l4, 2, dp); put16(l4, 4, l4.size)
        System.arraycopy(payload, 0, l4, 8, payload.size)
        var c = l4Checksum(src, dst, 17, l4)
        if (c == 0) c = 0xFFFF
        put16(l4, 6, c)
        return buildIp(src, dst, 17, l4)
    }
}
