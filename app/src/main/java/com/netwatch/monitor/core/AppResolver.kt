package com.netwatch.monitor.core

import android.content.Context
import android.net.ConnectivityManager
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap

/** Maps a connection to the app (UID) that owns it. */
class AppResolver(ctx: Context, private val monitored: Set<String>) {
    private val pm = ctx.packageManager
    private val cm = ctx.getSystemService(ConnectivityManager::class.java)
    private val byUid = ConcurrentHashMap<Int, AppInfo>()
    private val byPkg = ConcurrentHashMap<String, AppInfo>()

    fun resolve(proto: Int, srcIp: ByteArray, srcPort: Int, dstIp: ByteArray, dstPort: Int): AppInfo {
        var uid = -1
        try {
            uid = cm.getConnectionOwnerUid(
                proto,
                InetSocketAddress(InetAddress.getByAddress(srcIp), srcPort),
                InetSocketAddress(InetAddress.getByAddress(dstIp), dstPort),
            )
        } catch (_: Exception) {
        }
        if (uid >= FIRST_APP_UID) return forUid(uid)
        // System/netd answers DNS on behalf of the app: with one monitored app we know who it is.
        val single = monitored.singleOrNull()
        if (single != null) return forPackage(single)
        return if (uid >= 0) forUid(uid) else AppInfo("unknown", "Unknown")
    }

    private fun forUid(uid: Int): AppInfo = byUid.getOrPut(uid) {
        val pkg = try { pm.getPackagesForUid(uid)?.firstOrNull() } catch (_: Exception) { null }
        if (pkg != null) forPackage(pkg) else AppInfo("uid.$uid", "UID $uid")
    }

    fun forPackage(pkg: String): AppInfo = byPkg.getOrPut(pkg) {
        val label = try {
            pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
        } catch (_: Exception) {
            pkg
        }
        AppInfo(pkg, label)
    }

    private companion object {
        const val FIRST_APP_UID = 10000
    }
}
