package com.pj.netwatch

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.GZIPInputStream
import java.util.zip.InflaterInputStream
import kotlin.concurrent.thread

/** One packet-level row of the raw feed. */
class LogEntry(
    val id: Long, val time: Long, val pkg: String, val appName: String, val proto: String,
    val sent: Boolean, val remoteIp: String, val remotePort: Int, var domain: String?,
    var bytes: Long, var summary: String, var details: String, var lastUpdate: Long
)

/** One unique URL (per app + method). Repeated calls only bump [count] and [lastSeen]. */
class UrlRecord(
    val id: Long, val key: String, val pkg: String, val appName: String, val method: String,
    val url: String, val host: String, val secure: Boolean, val decrypted: Boolean
) {
    @Volatile var firstSeen = 0L
    @Volatile var lastSeen = 0L
    @Volatile var count = 0
    @Volatile var status = 0
    @Volatile var durationMs = 0L
    @Volatile var sent = 0L
    @Volatile var recv = 0L
    @Volatile var reqHeaders: List<Pair<String, String>> = emptyList()
    @Volatile var reqBody = ByteArray(0)
    @Volatile var reqBodyLen = 0L
    @Volatile var reqType: String? = null
    @Volatile var respHeaders: List<Pair<String, String>> = emptyList()
    @Volatile var respBody = ByteArray(0)
    @Volatile var respBodyLen = 0L
    @Volatile var respType: String? = null
    @Volatile var note: String? = null
    @Volatile var flags: Set<String> = emptySet()
    val times = ArrayDeque<Long>()

    fun toCurl(): String {
        fun q(s: String) = "'" + s.replace("'", "'\\''") + "'"
        val skip = setOf("host", "content-length", "connection", "accept-encoding")
        val sb = StringBuilder("curl -X ").append(method).append(' ').append(q(url))
        for ((k, v) in reqHeaders) if (k.lowercase() !in skip) sb.append(" -H ").append(q("$k: $v"))
        if (reqBody.isNotEmpty()) sb.append(" --data-raw ").append(q(String(reqBody, Charsets.UTF_8)))
        return sb.toString()
    }
}

object LogStore {
    private val lock = Any()
    private val list = ArrayDeque<LogEntry>()
    private val calls = LinkedHashMap<String, UrlRecord>()
    private val ids = AtomicLong()
    @Volatile private var dirty = false
    private var prefs: SharedPreferences? = null

    val tick = MutableStateFlow(0L)
    val running = MutableStateFlow(false)
    val selected = MutableStateFlow<Set<String>>(emptySet())
    val blockQuic = MutableStateFlow(true)
    val decryptHttps = MutableStateFlow(false)
    val blocked = MutableStateFlow<Set<String>>(emptySet())
    val bypass = MutableStateFlow<Set<String>>(emptySet())
    val caReady = MutableStateFlow(false)
    val caInstalled = MutableStateFlow(false)
    val dnsCache = ConcurrentHashMap<String, String>()

    private val trackers = listOf(
        "google-analytics.com", "googletagmanager.com", "doubleclick.net", "googlesyndication.com",
        "googleadservices.com", "app-measurement.com", "crashlytics.com", "graph.facebook.com",
        "facebook.net", "appsflyer.com", "adjust.com", "adjust.io", "branch.io", "mixpanel.com",
        "segment.io", "segment.com", "amplitude.com", "sentry.io", "bugsnag.com", "unity3d.com",
        "applovin.com", "ironsrc.com", "mopub.com", "moatads.com", "scorecardresearch.com",
        "taboola.com", "outbrain.com", "criteo.com", "onesignal.com", "flurry.com", "chartboost.com",
        "vungle.com", "inmobi.com", "adcolony.com", "startappservice.com", "smaato.net"
    )

    fun isTracker(host: String): Boolean {
        val h = host.lowercase()
        return trackers.any { h == it || h.endsWith(".$it") }
    }

    fun init(ctx: Context) {
        if (prefs != null) return
        val p = ctx.getSharedPreferences("netwatch", Context.MODE_PRIVATE)
        prefs = p
        selected.value = p.getStringSet("sel", emptySet())?.toSet() ?: emptySet()
        blocked.value = p.getStringSet("blocked", emptySet())?.toSet() ?: emptySet()
        bypass.value = p.getStringSet("bypass", emptySet())?.toSet() ?: emptySet()
        blockQuic.value = p.getBoolean("quic", true)
        decryptHttps.value = p.getBoolean("decrypt", false)
        thread(isDaemon = true) {
            while (true) {
                Thread.sleep(500)
                if (dirty) {
                    dirty = false
                    tick.value = tick.value + 1
                }
            }
        }
    }

    fun setSelected(s: Set<String>) { selected.value = s; prefs?.edit()?.putStringSet("sel", s)?.apply() }
    fun setBlockQuic(b: Boolean) { blockQuic.value = b; prefs?.edit()?.putBoolean("quic", b)?.apply() }
    fun setDecrypt(b: Boolean) { decryptHttps.value = b; prefs?.edit()?.putBoolean("decrypt", b)?.apply() }

    fun addBlocked(h: String) {
        val s = blocked.value + h.lowercase()
        blocked.value = s; prefs?.edit()?.putStringSet("blocked", s)?.apply()
    }

    fun removeBlocked(h: String) {
        val s = blocked.value - h
        blocked.value = s; prefs?.edit()?.putStringSet("blocked", s)?.apply()
    }

    fun addBypass(h: String) {
        val s = bypass.value + h.lowercase()
        bypass.value = s; prefs?.edit()?.putStringSet("bypass", s)?.apply()
    }

    fun clearBypass() { bypass.value = emptySet(); prefs?.edit()?.putStringSet("bypass", emptySet())?.apply() }

    fun isBlocked(host: String?): Boolean {
        val h = host?.lowercase() ?: return false
        return blocked.value.any { h == it || h.endsWith(".$it") }
    }

    fun isBypassed(host: String?): Boolean = host != null && host.lowercase() in bypass.value

    fun nextId() = ids.incrementAndGet()

    // ------------------------------------------------------------- raw feed

    fun add(e: LogEntry) {
        synchronized(lock) {
            list.addLast(e)
            if (list.size > 3000) list.removeFirst()
        }
        dirty = true
    }

    fun merge(e: LogEntry, n: Int, preview: String?) {
        synchronized(lock) {
            e.bytes += n
            e.lastUpdate = System.currentTimeMillis()
            if (preview != null && e.details.length < 4000) e.details += "\n" + preview
        }
        dirty = true
    }

    fun snapshot(): List<LogEntry> = synchronized(lock) { list.toList() }

    fun clear() {
        synchronized(lock) { list.clear(); calls.clear() }
        dirty = true
    }

    // ------------------------------------------------------------- unique URL calls

    fun beginCall(
        pkg: String, app: String, method: String, url: String, host: String,
        secure: Boolean, decrypted: Boolean
    ): UrlRecord = synchronized(lock) {
        val key = "$pkg|$method|$url"
        val now = System.currentTimeMillis()
        var r = calls[key]
        if (r == null) {
            r = UrlRecord(ids.incrementAndGet(), key, pkg, app, method, url, host, secure, decrypted)
            r.firstSeen = now
            calls[key] = r
            if (calls.size > 2000) {
                val oldest = calls.values.minByOrNull { it.lastSeen }
                if (oldest != null) calls.remove(oldest.key)
            }
        }
        r.lastSeen = now
        r.count++
        r.times.addLast(now)
        if (r.times.size > 30) r.times.removeFirst()
        if (!secure) r.flags = r.flags + "CLEARTEXT"
        if (isTracker(host)) r.flags = r.flags + "TRACKER"
        dirty = true
        r
    }

    /** Host-level record for TLS we cannot read (no decryption). */
    fun touchHost(info: ConnInfo, host: String) {
        val r = beginCall(info.pkg, info.app, "TLS", "https://$host", host, true, false)
        r.note = "Encrypted. Turn on Decrypt HTTPS in Setup to see the full URL and data."
    }

    private fun decode(m: HttpMsg): ByteArray {
        val raw = m.body.toByteArray()
        val enc = m.h("Content-Encoding")?.lowercase() ?: return raw
        if (!enc.contains("gzip") && !enc.contains("deflate")) return raw
        val out = ByteArrayOutputStream()
        try {
            val src = ByteArrayInputStream(raw)
            val ins = if (enc.contains("gzip")) GZIPInputStream(src) else InflaterInputStream(src)
            val buf = ByteArray(8192)
            while (out.size() < 524_288) {
                val n = ins.read(buf)
                if (n < 0) break
                out.write(buf, 0, n)
            }
        } catch (e: Exception) {
            // truncated stream: keep what was decoded
        }
        return if (out.size() > 0) out.toByteArray() else raw
    }

    private val emailRx = Regex("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}")
    private val passRx = Regex("pass(word|wd)?=|\"pass(word|wd)?\"\\s*:", RegexOption.IGNORE_CASE)
    private val tokenRx = Regex("token|secret|api[_-]?key|access_key|bearer", RegexOption.IGNORE_CASE)
    private val devRx = Regex("android_id|imei|advertising_id|gaid|aaid|device_id|deviceid", RegexOption.IGNORE_CASE)
    private val locRx = Regex("latitude|longitude|[?&\"]lat(itude)?[=\"]|[?&\"](lng|lon)[=\"]", RegexOption.IGNORE_CASE)

    fun finishRequest(r: UrlRecord, m: HttpMsg) {
        val body = decode(m)
        val f = LinkedHashSet(r.flags)
        val bodyText = if (body.size < 200_000) String(body, Charsets.ISO_8859_1) else ""
        val hay = r.url + " " + bodyText
        if (m.h("Authorization") != null || m.h("Cookie") != null || m.h("X-Api-Key") != null) f.add("AUTH")
        if (passRx.containsMatchIn(hay)) f.add("PASSWORD")
        if (tokenRx.containsMatchIn(hay)) f.add("TOKEN")
        if (emailRx.containsMatchIn(hay)) f.add("EMAIL")
        if (devRx.containsMatchIn(hay)) f.add("DEVICE-ID")
        if (locRx.containsMatchIn(hay)) f.add("LOCATION")
        synchronized(lock) {
            r.reqHeaders = m.headers.toList()
            r.reqBody = body
            r.reqBodyLen = m.bodyLen
            r.reqType = m.h("Content-Type")
            r.sent += m.headLen + m.bodyLen
            r.flags = f
        }
        dirty = true
    }

    fun finishResponse(r: UrlRecord, m: HttpMsg, durationMs: Long) {
        val body = decode(m)
        synchronized(lock) {
            r.status = m.status
            r.respHeaders = m.headers.toList()
            r.respBody = body
            r.respBodyLen = m.bodyLen
            r.respType = m.h("Content-Type")
            r.recv += m.headLen + m.bodyLen
            r.durationMs = durationMs
            val enc = m.h("Content-Encoding")?.lowercase()
            r.note = if (enc != null && (enc.contains("br") || enc.contains("zstd"))) "Response body is $enc-compressed (shown raw)." else null
        }
        dirty = true
    }

    fun callSnapshot(): List<UrlRecord> = synchronized(lock) { calls.values.sortedByDescending { it.lastSeen } }

    // ------------------------------------------------------------- export

    fun toCsv(): String {
        fun q(s: String) = "\"" + s.replace("\"", "\"\"").replace("\n", " ") + "\""
        val f = java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", java.util.Locale.US)
        val sb = StringBuilder("method,url,app,package,status,calls,first_seen,last_called,sent_bytes,received_bytes,flags\n")
        for (r in callSnapshot()) {
            sb.append(r.method).append(',').append(q(r.url)).append(',').append(q(r.appName)).append(',')
                .append(q(r.pkg)).append(',').append(r.status).append(',').append(r.count).append(',')
                .append(f.format(java.util.Date(r.firstSeen))).append(',')
                .append(f.format(java.util.Date(r.lastSeen))).append(',')
                .append(r.sent).append(',').append(r.recv).append(',').append(q(r.flags.joinToString(" "))).append('\n')
        }
        return sb.toString()
    }

    private fun js(s: String): String {
        val sb = StringBuilder("\"")
        for (c in s) when {
            c == '"' -> sb.append("\\\"")
            c == '\\' -> sb.append("\\\\")
            c == '\n' -> sb.append("\\n")
            c == '\r' -> sb.append("\\r")
            c == '\t' -> sb.append("\\t")
            c < ' ' -> sb.append(String.format("\\u%04x", c.code))
            else -> sb.append(c)
        }
        return sb.append('"').toString()
    }

    private fun hdrs(h: List<Pair<String, String>>) =
        h.joinToString(",", "[", "]") { "{\"name\":${js(it.first)},\"value\":${js(it.second)}}" }

    /** HAR 1.2 – opens in Chrome DevTools, Charles, Fiddler, etc. */
    fun toHar(): String {
        val iso = java.text.SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", java.util.Locale.US)
        iso.timeZone = java.util.TimeZone.getTimeZone("UTC")
        val entries = callSnapshot().filter { it.decrypted || !it.secure }.joinToString(",") { r ->
            val reqText = String(r.reqBody, Charsets.UTF_8)
            val respText = String(r.respBody, Charsets.UTF_8)
            "{\"startedDateTime\":${js(iso.format(java.util.Date(r.lastSeen)))},\"time\":${r.durationMs}," +
                "\"request\":{\"method\":${js(r.method)},\"url\":${js(r.url)},\"httpVersion\":\"HTTP/1.1\"," +
                "\"headers\":${hdrs(r.reqHeaders)},\"queryString\":[],\"cookies\":[],\"headersSize\":-1,\"bodySize\":${r.reqBodyLen}" +
                (if (r.reqBody.isNotEmpty()) ",\"postData\":{\"mimeType\":${js(r.reqType ?: "")},\"text\":${js(reqText)}}" else "") + "}," +
                "\"response\":{\"status\":${r.status},\"statusText\":\"\",\"httpVersion\":\"HTTP/1.1\"," +
                "\"headers\":${hdrs(r.respHeaders)},\"cookies\":[],\"content\":{\"size\":${r.respBodyLen}," +
                "\"mimeType\":${js(r.respType ?: "")},\"text\":${js(respText)}},\"redirectURL\":\"\",\"headersSize\":-1,\"bodySize\":${r.respBodyLen}}," +
                "\"cache\":{},\"timings\":{\"send\":0,\"wait\":${r.durationMs},\"receive\":0}}"
        }
        return "{\"log\":{\"version\":\"1.2\",\"creator\":{\"name\":\"NetWatch\",\"version\":\"2.0\"},\"entries\":[$entries]}}"
    }
}
