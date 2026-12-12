package com.netwatch.monitor.vpn

import com.netwatch.monitor.core.AppInfo
import java.net.DatagramSocket
import java.net.Socket
import java.util.concurrent.ExecutorService

/** What a TCP session / UDP flow needs from the VPN service (kept small so it can be tested on a JVM). */
interface TunHost {
    val pool: ExecutorService
    fun writeTun(pkt: ByteArray)
    fun protect(s: Socket): Boolean
    fun protect(s: DatagramSocket): Boolean
    fun resolveApp(proto: Int, srcIp: ByteArray, srcPort: Int, dstIp: ByteArray, dstPort: Int): AppInfo
    fun tcpClosed(key: Long, s: TcpSession)
    fun udpClosed(key: Long, f: UdpFlow)
}
