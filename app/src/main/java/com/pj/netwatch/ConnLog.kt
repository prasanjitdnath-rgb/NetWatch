package com.pj.netwatch

/** Identity + state of one proxied connection. Pure data, owner is resolved by the VPN service. */
class ConnInfo(val proto: Int, val src: ByteArray, val sp: Int, val dst: ByteArray, val dp: Int) {
    val ip: String = Pkt.ipStr(dst, 0)
    @Volatile var pkg = "unknown"
    @Volatile var app = "Unknown app"
    @Volatile var host: String? = null
    @Volatile var mitm = false
    var lastEntry: LogEntry? = null
    var lastSent = true
}

/** Writes the packet-level feed and feeds the deduped URL list. */
object Traffic {
    fun log(info: ConnInfo, protoName: String, sent: Boolean, data: ByteArray) {
        val now = System.currentTimeMillis()
        val last = info.lastEntry
        if (last != null && info.lastSent == sent && now - last.lastUpdate < 1500) {
            LogStore.merge(last, data.size, if (data.isNotEmpty()) Analyzer.preview(data, 600) else null)
            return
        }
        val r = Analyzer.analyze(protoName, info.dp, data, sent)
        r.host?.let { info.host = it }
        if (r.tlsHello && r.host != null && !info.mitm) LogStore.touchHost(info, r.host)
        val domain = info.host ?: LogStore.dnsCache[info.ip]
        val e = LogEntry(
            LogStore.nextId(), now, info.pkg, info.app, protoName, sent,
            info.ip, info.dp, domain, data.size.toLong(), r.summary, r.details, now
        )
        LogStore.add(e)
        info.lastEntry = e
        info.lastSent = sent
    }

    /** One-off informational row (blocked connection, pinned app, upstream failure...). */
    fun note(info: ConnInfo, text: String) {
        val now = System.currentTimeMillis()
        LogStore.add(
            LogEntry(
                LogStore.nextId(), now, info.pkg, info.app, "NOTE", false, info.ip, info.dp,
                info.host ?: LogStore.dnsCache[info.ip], 0, text, text, now
            )
        )
    }
}

/** Pairs HTTP requests with responses on one connection and records unique URLs. */
class HttpSession(
    private val info: ConnInfo,
    private val secure: Boolean,
    private val decrypted: Boolean,
    private val defaultHost: String?
) {
    private class Call(val rec: UrlRecord, val start: Long, val method: String)

    private val pending = java.util.ArrayDeque<Call>()
    private var curReq: Call? = null

    private val reqStream = HttpStream(true, { false },
        { m -> onReqHead(m) }, { m -> onReqDone(m) })
    private val respStream = HttpStream(false, { pending.peekFirst()?.method == "HEAD" },
        { m -> onRespHead(m) }, { m -> onRespDone(m) })

    @Synchronized fun onClientData(b: ByteArray) = reqStream.feed(b)
    @Synchronized fun onServerData(b: ByteArray) = respStream.feed(b)
    @Synchronized fun close() { reqStream.close(); respStream.close() }

    private fun onReqHead(m: HttpMsg) {
        val host = m.h("Host") ?: defaultHost ?: info.ip
        val t = m.target
        val url = if (t.startsWith("http://") || t.startsWith("https://")) t
        else (if (secure) "https" else "http") + "://" + host + t
        val rec = LogStore.beginCall(info.pkg, info.app, m.method, url, host.substringBefore(':'), secure, decrypted)
        val c = Call(rec, System.currentTimeMillis(), m.method)
        pending.addLast(c)
        curReq = c
    }

    private fun onReqDone(m: HttpMsg) {
        curReq?.let { LogStore.finishRequest(it.rec, m) }
        curReq = null
    }

    private fun onRespHead(m: HttpMsg) {
        if (m.status in 100..199) return
        pending.peekFirst()?.rec?.status = m.status
    }

    private fun onRespDone(m: HttpMsg) {
        if (m.status in 100..199) return
        val c = pending.pollFirst() ?: return
        LogStore.finishResponse(c.rec, m, System.currentTimeMillis() - c.start)
    }
}
