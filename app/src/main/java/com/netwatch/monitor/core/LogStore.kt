package com.netwatch.monitor.core

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.BufferedWriter
import java.io.File
import java.io.FileOutputStream
import java.io.OutputStream
import java.io.OutputStreamWriter
import java.io.Writer
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Date
import java.util.Locale
import kotlin.concurrent.thread

/**
 * Collects traffic records. Records with the same app/protocol/direction/remote/kind inside one
 * second are merged into a single row (bytes are summed), exactly like the sample log.
 * Rows are kept in memory (last [MAX_ROWS]) and appended to a CSV file.
 */
object LogStore {
    const val MAX_ROWS = 5000
    const val CSV_HEADER = "time,app,package,protocol,direction,remote_ip,port,domain,bytes,summary"

    private class Pending(
        val timeMs: Long, val app: AppInfo, val proto: String, val dir: String,
        val ip: String, val port: Int, val info: Info,
    ) {
        var bytes = 0L
        var domain = ""
    }

    private val lock = Any()
    private val pending = LinkedHashMap<String, Pending>()
    private val buffer = ArrayList<NetEvent>()

    private val _events = MutableStateFlow<List<NetEvent>>(emptyList())
    val events: StateFlow<List<NetEvent>> = _events.asStateFlow()

    private val _totals = MutableStateFlow(Totals())
    val totals: StateFlow<Totals> = _totals.asStateFlow()

    private val _logPath = MutableStateFlow("")
    val logPath: StateFlow<String> = _logPath.asStateFlow()

    @Volatile private var generation = 0
    @Volatile private var active = false
    private var writer: Writer? = null

    private val timeFmt: DateTimeFormatter =
        DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault())

    // ------------------------------------------------------------ recording

    fun record(app: AppInfo, proto: String, dir: String, ip: String, port: Int, domain: String, bytes: Int, info: Info) {
        val key = "${app.pkg}|$proto|$dir|$ip|$port|${info.kind}"
        synchronized(lock) {
            val p = pending.getOrPut(key) { Pending(System.currentTimeMillis(), app, proto, dir, ip, port, info) }
            p.bytes += bytes
            if (p.domain.isEmpty() && domain.isNotEmpty()) p.domain = domain
        }
    }

    /** Moves pending rows into the visible log and the CSV file. */
    fun flush() {
        var rows: List<NetEvent> = emptyList()
        synchronized(lock) {
            if (pending.isEmpty()) return
            rows = pending.values.map {
                val summary = if (it.info.isData) "${it.info.text} (${it.bytes} B)" else it.info.text
                NetEvent(it.timeMs, it.app.label, it.app.pkg, it.proto, it.dir, it.ip, it.port, it.domain, it.bytes, summary)
            }.sortedBy { it.timeMs }
            pending.clear()
            buffer.addAll(rows)
            if (buffer.size > MAX_ROWS) buffer.subList(0, buffer.size - MAX_ROWS).clear()
            _events.value = ArrayList(buffer)
        }
        val t = _totals.value
        _totals.value = Totals(
            t.sent + rows.filter { it.sent }.sumOf { it.bytes },
            t.received + rows.filter { !it.sent }.sumOf { it.bytes },
        )
        try {
            writer?.let { w ->
                rows.forEach { w.append(csvLine(it)).append('\n') }
                w.flush()
            }
        } catch (_: Exception) {
        }
    }

    fun clear() {
        synchronized(lock) {
            pending.clear()
            buffer.clear()
            _events.value = emptyList()
        }
        _totals.value = Totals()
    }

    // ------------------------------------------------------------ lifecycle

    fun begin(ctx: Context, saveToFile: Boolean, folderUri: String?) {
        end()
        synchronized(lock) { pending.clear() }
        if (saveToFile) openWriter(ctx, folderUri) else _logPath.value = ""
        active = true
        val gen = ++generation
        thread(isDaemon = true, name = "netwatch-log") {
            while (active && generation == gen) {
                try { Thread.sleep(1000) } catch (_: InterruptedException) { }
                flush()
            }
        }
    }

    fun end() {
        active = false
        flush()
        closeWriter()
    }

    // ------------------------------------------------------------ CSV

    private fun openWriter(ctx: Context, folderUri: String?) {
        val name = "netwatch_log_" +
            java.text.SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date()) + ".csv"
        try {
            val stream: OutputStream?
            if (folderUri != null) {
                val tree = Uri.parse(folderUri)
                val parent = DocumentsContract.buildDocumentUriUsingTree(tree, DocumentsContract.getTreeDocumentId(tree))
                val doc = DocumentsContract.createDocument(ctx.contentResolver, parent, "text/csv", name)
                stream = doc?.let { ctx.contentResolver.openOutputStream(it, "wa") }
                _logPath.value = Uri.decode(tree.lastPathSegment ?: "") + "/" + name
            } else {
                val dir = File(ctx.getExternalFilesDir(null) ?: ctx.filesDir, "logs").apply { mkdirs() }
                val f = File(dir, name)
                stream = FileOutputStream(f)
                _logPath.value = f.absolutePath
            }
            if (stream == null) { _logPath.value = ""; return }
            val w = BufferedWriter(OutputStreamWriter(stream, Charsets.UTF_8))
            w.append(CSV_HEADER).append('\n')
            w.flush()
            writer = w
        } catch (_: Exception) {
            writer = null
            _logPath.value = ""
        }
    }

    private fun closeWriter() {
        try { writer?.close() } catch (_: Exception) { }
        writer = null
    }

    fun csvLine(e: NetEvent): String =
        listOf(
            timeFmt.format(Instant.ofEpochMilli(e.timeMs)), e.app, e.pkg, e.proto, e.dir,
            e.ip, e.port.toString(), e.domain, e.bytes.toString(), e.summary,
        ).joinToString(",") { csv(it) }

    private fun csv(s: String): String =
        if (s.any { it == ',' || it == '"' || it == '\n' || it == '\r' }) "\"" + s.replace("\"", "\"\"") + "\"" else s

    fun toCsv(rows: List<NetEvent>): String {
        val sb = StringBuilder(CSV_HEADER).append('\n')
        rows.forEach { sb.append(csvLine(it)).append('\n') }
        return sb.toString()
    }
}
