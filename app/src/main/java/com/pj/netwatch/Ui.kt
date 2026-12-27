@file:OptIn(ExperimentalMaterial3Api::class)

package com.pj.netwatch

import android.content.Intent
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Menu
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.graphics.drawable.toBitmap
import org.json.JSONArray
import org.json.JSONObject
import java.net.URLDecoder
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class Actions(
    val start: () -> Unit,
    val stop: () -> Unit,
    val exportCsv: () -> Unit,
    val exportHar: () -> Unit,
    val saveCa: () -> Unit,
    val openSecurity: () -> Unit
)

private val SentColor = Color(0xFFFFA64D)
private val RecvColor = Color(0xFF2DD4BF)
private val WarnColor = Color(0xFFF59E0B)
private val BadColor = Color(0xFFEF4444)
private val GoodColor = Color(0xFF22C55E)
private val InfoColor = Color(0xFF60A5FA)

@Composable
fun NetWatchTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = darkColorScheme(
            primary = Color(0xFF2DD4BF),
            onPrimary = Color(0xFF00201C),
            secondary = Color(0xFFFFA64D),
            background = Color(0xFF0B1220),
            onBackground = Color(0xFFE6EDF7),
            surface = Color(0xFF111A2E),
            onSurface = Color(0xFFE6EDF7),
            surfaceVariant = Color(0xFF172238),
            onSurfaceVariant = Color(0xFFA9B6CC)
        ),
        content = content
    )
}

fun fmtBytes(n: Long): String = when {
    n < 1024 -> "$n B"
    n < 1048576 -> String.format(Locale.US, "%.1f KB", n / 1024.0)
    else -> String.format(Locale.US, "%.2f MB", n / 1048576.0)
}

fun fmtClock(ms: Long): String = SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date(ms))
fun fmtFull(ms: Long): String = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault()).format(Date(ms))

fun ago(ms: Long): String {
    val s = (System.currentTimeMillis() - ms) / 1000
    return when {
        s < 5 -> "just now"
        s < 60 -> "${s}s ago"
        s < 3600 -> "${s / 60}m ago"
        s < 86400 -> "${s / 3600}h ago"
        else -> "${s / 86400}d ago"
    }
}

/** Turns a captured body into readable text: pretty JSON, decoded forms, or a hex preview. */
fun bodyView(bytes: ByteArray, type: String?, total: Long): String {
    if (bytes.isEmpty()) return if (total > 0) "[$total bytes, not captured]" else "(empty)"
    val t = (type ?: "").lowercase()
    val textual = t.isEmpty() || t.contains("json") || t.startsWith("text/") || t.contains("xml") ||
        t.contains("javascript") || t.contains("x-www-form-urlencoded") || t.contains("graphql")
    val sample = bytes.take(512)
    val printable = sample.count { val c = it.toInt() and 0xFF; c in 32..126 || c == 9 || c == 10 || c == 13 || c >= 128 }
    if (textual && printable.toFloat() / sample.size > 0.9f) {
        var s = String(bytes, Charsets.UTF_8)
        val tr = s.trim()
        try {
            if (t.contains("json") || tr.startsWith("{") || tr.startsWith("[")) {
                s = if (tr.startsWith("[")) JSONArray(tr).toString(2) else JSONObject(tr).toString(2)
            }
        } catch (e: Exception) { }
        if (t.contains("x-www-form-urlencoded")) {
            s = s.split("&").joinToString("\n") {
                try { URLDecoder.decode(it, "UTF-8").replaceFirst("=", " = ") } catch (e: Exception) { it }
            }
        }
        return if (s.length > 20000) s.take(20000) + "\n... (truncated, $total bytes total)" else s
    }
    return "[binary ${t.ifEmpty { "data" }}, $total bytes]\n" + bytes.take(96).joinToString(" ") { String.format("%02x", it) }
}

@Composable
fun Badge(text: String, color: Color) {
    Text(
        text, color = color, fontSize = 11.sp, fontWeight = FontWeight.Bold,
        modifier = Modifier.background(color.copy(alpha = 0.16f), RoundedCornerShape(6.dp))
            .padding(horizontal = 6.dp, vertical = 2.dp)
    )
}

fun methodColor(m: String): Color = when (m) {
    "GET" -> RecvColor
    "POST" -> SentColor
    "PUT", "PATCH" -> WarnColor
    "DELETE" -> BadColor
    else -> InfoColor
}

fun statusColor(s: Int): Color = when {
    s in 200..299 -> GoodColor
    s in 300..399 -> InfoColor
    s >= 400 -> BadColor
    else -> Color(0xFF94A3B8)
}

@Composable
fun NetWatchApp(a: Actions) {
    var tab by remember { mutableIntStateOf(0) }
    var menu by remember { mutableStateOf(false) }
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                title = { Text("NetWatch", fontWeight = FontWeight.Bold) },
                actions = {
                    Box {
                        IconButton(onClick = { menu = true }) { Icon(Icons.Default.Share, "Export") }
                        DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                            DropdownMenuItem(text = { Text("Export calls (CSV)") }, onClick = { menu = false; a.exportCsv() })
                            DropdownMenuItem(text = { Text("Export HAR (decrypted calls)") }, onClick = { menu = false; a.exportHar() })
                        }
                    }
                    IconButton(onClick = { LogStore.clear() }) { Icon(Icons.Default.Delete, "Clear") }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background,
                    titleContentColor = MaterialTheme.colorScheme.onBackground,
                    actionIconContentColor = MaterialTheme.colorScheme.onBackground
                )
            )
        },
        bottomBar = {
            NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                listOf(
                    "Calls" to Icons.Default.Home,
                    "Raw" to Icons.Default.Menu,
                    "Apps" to Icons.Default.Person,
                    "Stats" to Icons.Default.Info,
                    "Setup" to Icons.Default.Settings
                ).forEachIndexed { i, (label, icon) ->
                    NavigationBarItem(
                        selected = tab == i, onClick = { tab = i },
                        icon = { Icon(icon, label) }, label = { Text(label, fontSize = 11.sp) }
                    )
                }
            }
        }
    ) { pad ->
        Box(Modifier.padding(pad).fillMaxSize()) {
            when (tab) {
                0 -> CallsScreen(a)
                1 -> RawScreen()
                2 -> AppsScreen()
                3 -> StatsScreen()
                else -> SetupScreen(a)
            }
        }
    }
}

// ------------------------------------------------------------------ Calls (deduplicated URLs)

@Composable
fun StatusCard(a: Actions) {
    val running by LogStore.running.collectAsState()
    val sel by LogStore.selected.collectAsState()
    val decrypt by LogStore.decryptHttps.collectAsState()
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp), modifier = Modifier.fillMaxWidth()
    ) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(
                    if (running) "Monitoring active" else "Monitoring stopped",
                    fontWeight = FontWeight.Bold, color = if (running) RecvColor else MaterialTheme.colorScheme.onSurface
                )
                Text(
                    (if (sel.isEmpty()) "All apps" else "${sel.size} app(s)") +
                        "  \u2022  HTTPS decrypt " + (if (decrypt) "ON" else "OFF"),
                    fontSize = 13.sp, color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Button(
                onClick = { if (running) a.stop() else a.start() },
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (running) BadColor else MaterialTheme.colorScheme.primary,
                    contentColor = if (running) Color.White else MaterialTheme.colorScheme.onPrimary
                )
            ) { Text(if (running) "Stop" else "Start") }
        }
    }
}

@Composable
fun CallsScreen(a: Actions) {
    val tick by LogStore.tick.collectAsState()
    var filter by remember { mutableIntStateOf(0) }
    var query by remember { mutableStateOf("") }
    var detail by remember { mutableStateOf<UrlRecord?>(null) }

    val all = remember(tick) { LogStore.callSnapshot() }
    val alertFlags = setOf("PASSWORD", "TOKEN", "EMAIL", "DEVICE-ID", "LOCATION", "CLEARTEXT")
    val shown = remember(all, filter, query) {
        all.filter { r ->
            val f = when (filter) {
                1 -> r.decrypted
                2 -> "TRACKER" in r.flags
                3 -> r.flags.any { it in alertFlags }
                4 -> r.status >= 400
                else -> true
            }
            f && (query.isBlank() || r.url.contains(query, true) || r.appName.contains(query, true) ||
                r.method.equals(query, true))
        }
    }

    Column(Modifier.fillMaxSize().padding(horizontal = 12.dp)) {
        StatusCard(a)
        Spacer(Modifier.height(6.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("All", "Decrypted", "Trackers", "Alerts", "Errors").forEachIndexed { i, l ->
                FilterChip(selected = filter == i, onClick = { filter = i }, label = { Text(l, fontSize = 12.sp) })
            }
        }
        OutlinedTextField(
            value = query, onValueChange = { query = it },
            placeholder = { Text("Search URL, app or method") },
            singleLine = true, modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)
        )
        Text(
            "${shown.size} unique URLs  \u2022  ${shown.sumOf { it.count }} calls",
            fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(bottom = 4.dp)
        )
        if (shown.isEmpty()) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text("No calls yet. Press Start and use an app.", color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                items(shown, key = { it.id }) { r -> CallCard(r) { detail = r } }
            }
        }
    }
    detail?.let { CallDetail(it) { detail = null } }
}

@Composable
fun CallCard(r: UrlRecord, onClick: () -> Unit) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth().clickable { onClick() }
    ) {
        Column(Modifier.padding(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Badge(r.method, methodColor(r.method))
                if (r.status > 0) Badge(r.status.toString(), statusColor(r.status))
                if (r.decrypted) Badge("DECRYPTED", RecvColor)
                Text(
                    r.appName, fontSize = 12.sp, modifier = Modifier.weight(1f),
                    maxLines = 1, overflow = TextOverflow.Ellipsis, color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text("\u00D7${r.count}", fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.primary)
            }
            Spacer(Modifier.height(4.dp))
            Text(
                r.url, fontFamily = FontFamily.Monospace, fontSize = 12.sp, maxLines = 3,
                overflow = TextOverflow.Ellipsis, color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(Modifier.height(4.dp))
            Text(
                "Last call ${fmtClock(r.lastSeen)} (${ago(r.lastSeen)})  \u2022  \u25B2 ${fmtBytes(r.sent)}  \u25BC ${fmtBytes(r.recv)}",
                fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (r.flags.isNotEmpty()) {
                Text(
                    r.flags.joinToString("  "), fontSize = 11.sp, fontWeight = FontWeight.Bold,
                    color = if ("TRACKER" in r.flags || "CLEARTEXT" in r.flags) WarnColor else BadColor
                )
            }
        }
    }
}

@Composable
fun CallDetail(r: UrlRecord, onClose: () -> Unit) {
    val clip = LocalClipboardManager.current
    var section by remember { mutableIntStateOf(0) }
    Dialog(onDismissRequest = onClose, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
            Column(Modifier.padding(12.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Call details", fontWeight = FontWeight.Bold, fontSize = 18.sp, modifier = Modifier.weight(1f))
                    TextButton(onClick = onClose) { Text("Close") }
                }
                Column(Modifier.weight(1f).verticalScroll(rememberScrollState())) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                        Badge(r.method, methodColor(r.method))
                        if (r.status > 0) Badge(r.status.toString(), statusColor(r.status))
                        if (r.decrypted) Badge("DECRYPTED", RecvColor)
                        r.flags.forEach { Badge(it, if (it == "TRACKER" || it == "CLEARTEXT") WarnColor else BadColor) }
                    }
                    Spacer(Modifier.height(8.dp))
                    SelectionContainer {
                        Text(r.url, fontFamily = FontFamily.Monospace, fontSize = 13.sp, color = MaterialTheme.colorScheme.primary)
                    }
                    Spacer(Modifier.height(10.dp))
                    val rows = listOf(
                        "App" to "${r.appName} (${r.pkg})",
                        "Host" to r.host,
                        "Times called" to r.count.toString(),
                        "Last called" to "${fmtFull(r.lastSeen)} (${ago(r.lastSeen)})",
                        "First seen" to fmtFull(r.firstSeen),
                        "Duration" to (if (r.durationMs > 0) "${r.durationMs} ms" else "-"),
                        "Sent / Received" to "${fmtBytes(r.sent)} / ${fmtBytes(r.recv)}"
                    )
                    rows.forEach { (k, v) ->
                        Row(Modifier.padding(vertical = 2.dp)) {
                            Text(k, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.width(110.dp))
                            Text(v, fontSize = 12.sp)
                        }
                    }
                    r.note?.let { Text(it, fontSize = 12.sp, color = WarnColor, modifier = Modifier.padding(top = 6.dp)) }
                    val times = r.times.toList().asReversed().take(10)
                    if (times.size > 1) {
                        Text("Recent calls", fontWeight = FontWeight.Bold, fontSize = 13.sp, modifier = Modifier.padding(top = 10.dp))
                        Text(times.joinToString("   ") { fmtClock(it) }, fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        FilterChip(selected = section == 0, onClick = { section = 0 }, label = { Text("Request") })
                        FilterChip(selected = section == 1, onClick = { section = 1 }, label = { Text("Response") })
                    }
                    val headers = if (section == 0) r.reqHeaders else r.respHeaders
                    val body = if (section == 0) bodyView(r.reqBody, r.reqType, r.reqBodyLen)
                    else bodyView(r.respBody, r.respType, r.respBodyLen)
                    Text("Headers", fontWeight = FontWeight.Bold, fontSize = 13.sp, modifier = Modifier.padding(top = 8.dp))
                    SelectionContainer {
                        Text(
                            if (headers.isEmpty()) "(none captured)" else headers.joinToString("\n") { it.first + ": " + it.second },
                            fontFamily = FontFamily.Monospace, fontSize = 11.sp
                        )
                    }
                    Text("Body", fontWeight = FontWeight.Bold, fontSize = 13.sp, modifier = Modifier.padding(top = 8.dp))
                    SelectionContainer { Text(body, fontFamily = FontFamily.Monospace, fontSize = 11.sp) }
                }
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { clip.setText(AnnotatedString(r.url)) }) { Text("Copy URL", fontSize = 12.sp) }
                    OutlinedButton(onClick = { clip.setText(AnnotatedString(r.toCurl())) }) { Text("Copy cURL", fontSize = 12.sp) }
                    OutlinedButton(onClick = { LogStore.addBlocked(r.host) }) { Text("Block host", fontSize = 12.sp) }
                }
            }
        }
    }
}

// ------------------------------------------------------------------ Raw packet feed

@Composable
fun RawScreen() {
    val tick by LogStore.tick.collectAsState()
    var filter by remember { mutableIntStateOf(0) }
    var query by remember { mutableStateOf("") }
    var detail by remember { mutableStateOf<LogEntry?>(null) }
    val all = remember(tick) { LogStore.snapshot().asReversed() }
    val shown = remember(all, filter, query) {
        all.filter { e ->
            (filter == 0 || (filter == 1 && e.sent) || (filter == 2 && !e.sent)) &&
                (query.isBlank() || listOf(e.appName, e.remoteIp, e.domain ?: "", e.summary, e.pkg)
                    .any { it.contains(query, true) })
        }
    }
    Column(Modifier.fillMaxSize().padding(horizontal = 12.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf("All" to 0, "Sent" to 1, "Received" to 2).forEach { (l, v) ->
                FilterChip(selected = filter == v, onClick = { filter = v }, label = { Text(l) })
            }
        }
        OutlinedTextField(
            value = query, onValueChange = { query = it },
            placeholder = { Text("Search app, domain, IP, text") },
            singleLine = true, modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp)
        )
        if (shown.isEmpty()) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text("Packet-level feed is empty", color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                items(shown, key = { it.id }) { e -> EntryCard(e) { detail = e } }
            }
        }
    }
    detail?.let { RawDetail(it) { detail = null } }
}

@Composable
fun EntryCard(e: LogEntry, onClick: () -> Unit) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth().clickable { onClick() }
    ) {
        Column(Modifier.padding(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    if (e.proto == "NOTE") "\u24D8 NOTE" else if (e.sent) "\u25B2 SENT" else "\u25BC RECEIVED",
                    color = if (e.proto == "NOTE") WarnColor else if (e.sent) SentColor else RecvColor,
                    fontWeight = FontWeight.Bold, fontSize = 12.sp
                )
                Spacer(Modifier.width(8.dp))
                Text(e.appName, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(fmtClock(e.time), fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Text(
                (if (e.sent) "To " else "From ") + (e.domain ?: e.remoteIp) + ":" + e.remotePort,
                fontSize = 13.sp, color = MaterialTheme.colorScheme.primary, maxLines = 1, overflow = TextOverflow.Ellipsis
            )
            Text(
                "${e.proto}  \u2022  ${fmtBytes(e.bytes)}  \u2022  ${e.summary}",
                fontSize = 12.sp, maxLines = 2, overflow = TextOverflow.Ellipsis,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
fun RawDetail(e: LogEntry, onClose: () -> Unit) {
    val clip = LocalClipboardManager.current
    val text = buildString {
        append("App: ").append(e.appName).append(" (").append(e.pkg).append(")\n")
        append(if (e.sent) "Direction: SENT to\n" else "Direction: RECEIVED from\n")
        append("Destination: ").append(e.domain ?: "-").append("  ").append(e.remoteIp).append(":").append(e.remotePort).append('\n')
        append("Protocol: ").append(e.proto).append('\n')
        append("Size: ").append(fmtBytes(e.bytes)).append('\n')
        append("Time: ").append(fmtFull(e.time)).append("\n\n")
        append(e.summary).append("\n\n--- details / payload preview ---\n").append(e.details)
    }
    AlertDialog(
        onDismissRequest = onClose,
        confirmButton = { TextButton(onClick = onClose) { Text("Close") } },
        dismissButton = { TextButton(onClick = { clip.setText(AnnotatedString(text)) }) { Text("Copy") } },
        title = { Text(e.appName) },
        text = { Column(Modifier.verticalScroll(rememberScrollState())) { Text(text, fontFamily = FontFamily.Monospace, fontSize = 11.sp) } }
    )
}

// ------------------------------------------------------------------ Apps

class AppItem(val label: String, val pkg: String)

@Composable
fun AppsScreen() {
    val ctx = LocalContext.current
    val pm = ctx.packageManager
    val sel by LogStore.selected.collectAsState()
    val apps = remember {
        val i = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        pm.queryIntentActivities(i, 0)
            .map { AppItem(it.loadLabel(pm).toString(), it.activityInfo.packageName) }
            .distinctBy { it.pkg }
            .filter { it.pkg != ctx.packageName }
            .sortedBy { it.label.lowercase() }
    }
    var q by remember { mutableStateOf("") }
    val list = remember(q) { apps.filter { q.isBlank() || it.label.contains(q, true) || it.pkg.contains(q, true) } }

    Column(Modifier.fillMaxSize().padding(horizontal = 12.dp)) {
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(16.dp), modifier = Modifier.fillMaxWidth()
        ) {
            Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Monitor all apps", fontWeight = FontWeight.Bold)
                    Text(
                        "Tick apps below to monitor only those. Stop and start monitoring to apply changes.",
                        fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Switch(checked = sel.isEmpty(), onCheckedChange = { if (it) LogStore.setSelected(emptySet()) })
            }
        }
        OutlinedTextField(
            value = q, onValueChange = { q = it }, placeholder = { Text("Search apps") },
            singleLine = true, modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp)
        )
        LazyColumn {
            items(list, key = { it.pkg }) { app ->
                val icon = remember(app.pkg) {
                    try { pm.getApplicationIcon(app.pkg).toBitmap(88, 88).asImageBitmap() } catch (e: Exception) { null }
                }
                Row(
                    Modifier.fillMaxWidth().clickable {
                        LogStore.setSelected(if (app.pkg in sel) sel - app.pkg else sel + app.pkg)
                    }.padding(vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    if (icon != null) Image(bitmap = icon, contentDescription = null, modifier = Modifier.size(40.dp))
                    else Spacer(Modifier.size(40.dp))
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(app.label, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(app.pkg, fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    Checkbox(
                        checked = app.pkg in sel,
                        onCheckedChange = { c -> LogStore.setSelected(if (c) sel + app.pkg else sel - app.pkg) }
                    )
                }
            }
        }
    }
}

// ------------------------------------------------------------------ Stats

class Stat(val name: String) {
    var sent = 0L
    var recv = 0L
    var count = 0
    var trackers = false
    val apps = HashSet<String>()
}

@Composable
fun StatsScreen() {
    val tick by LogStore.tick.collectAsState()
    val rows = remember(tick) {
        val m = LinkedHashMap<String, Stat>()
        LogStore.callSnapshot().forEach { r ->
            val s = m.getOrPut(r.host) { Stat(r.host) }
            s.sent += r.sent; s.recv += r.recv; s.count += r.count
            s.apps.add(r.appName)
            if ("TRACKER" in r.flags) s.trackers = true
        }
        m.values.sortedByDescending { it.count }.take(100)
    }
    val calls = remember(tick) { LogStore.callSnapshot() }
    Column(Modifier.fillMaxSize().padding(horizontal = 12.dp)) {
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(16.dp), modifier = Modifier.fillMaxWidth()
        ) {
            Row(Modifier.padding(16.dp).fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                StatBox("Unique URLs", calls.size.toString(), MaterialTheme.colorScheme.onSurface)
                StatBox("Hosts", rows.size.toString(), RecvColor)
                StatBox("Trackers", calls.count { "TRACKER" in it.flags }.toString(), WarnColor)
                StatBox("Alerts", calls.count { c -> c.flags.any { it != "TRACKER" } }.toString(), BadColor)
            }
        }
        Spacer(Modifier.height(8.dp))
        Text("Top hosts by calls", fontWeight = FontWeight.Bold, modifier = Modifier.padding(vertical = 4.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(rows, key = { it.name }) { s ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                    shape = RoundedCornerShape(12.dp), modifier = Modifier.fillMaxWidth()
                ) {
                    Column(Modifier.padding(12.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(s.name, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.primary, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                            if (s.trackers) Badge("TRACKER", WarnColor)
                        }
                        Text(
                            "${s.count} calls  \u2022  \u25B2 ${fmtBytes(s.sent)}   \u25BC ${fmtBytes(s.recv)}",
                            fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Text(s.apps.joinToString(", "), fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }
            }
        }
    }
}

@Composable
fun StatBox(label: String, value: String, color: Color) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(value, color = color, fontWeight = FontWeight.Bold, fontSize = 18.sp)
        Text(label, fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

// ------------------------------------------------------------------ Setup

@Composable
fun SectionCard(title: String, content: @Composable () -> Unit) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp), modifier = Modifier.fillMaxWidth()
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(title, fontWeight = FontWeight.Bold)
            content()
        }
    }
}

@Composable
fun SetupScreen(a: Actions) {
    val decrypt by LogStore.decryptHttps.collectAsState()
    val caReady by LogStore.caReady.collectAsState()
    val installed by LogStore.caInstalled.collectAsState()
    val quic by LogStore.blockQuic.collectAsState()
    val blocked by LogStore.blocked.collectAsState()
    val bypass by LogStore.bypass.collectAsState()
    val dim = MaterialTheme.colorScheme.onSurfaceVariant

    Column(
        Modifier.fillMaxSize().padding(12.dp).verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        SectionCard("Decrypt HTTPS") {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Show full URLs, headers and bodies of HTTPS calls", fontSize = 13.sp, modifier = Modifier.weight(1f))
                Switch(checked = decrypt, onCheckedChange = { LogStore.setDecrypt(it) })
            }
            Text(
                "Certificate: " + (if (caReady) "ready" else "generating...") +
                    "   \u2022   Installed on this phone: " + (if (installed) "yes" else "no"),
                fontSize = 12.sp, color = if (installed) GoodColor else WarnColor
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = a.saveCa) { Text("1. Save certificate", fontSize = 12.sp) }
                OutlinedButton(onClick = a.openSecurity) { Text("2. Open settings", fontSize = 12.sp) }
            }
            Text(
                "Install it via Settings > Security > Encryption & credentials > Install a certificate > CA certificate, " +
                    "then choose netwatch-ca.crt from Downloads. Restart monitoring afterwards.",
                fontSize = 12.sp, color = dim
            )
            Text(
                "Apps built for Android 7+ only trust user certificates if they opt in (browsers, debug builds and many " +
                    "tools do). Apps that refuse it are detected automatically, added to the pass-through list below and keep " +
                    "working; you still see their host names. Use this only on your own device and apps.",
                fontSize = 12.sp, color = dim
            )
        }
        SectionCard("Capture options") {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Block QUIC / HTTP3 so apps fall back to inspectable HTTPS", fontSize = 13.sp, modifier = Modifier.weight(1f))
                Switch(checked = quic, onCheckedChange = { LogStore.setBlockQuic(it) })
            }
        }
        SectionCard("Blocked hosts (${blocked.size})") {
            if (blocked.isEmpty()) Text("Use Block host in a call's detail screen. Blocking applies to new connections and DNS lookups.", fontSize = 12.sp, color = dim)
            blocked.sorted().forEach { h ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(h, modifier = Modifier.weight(1f), fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                    TextButton(onClick = { LogStore.removeBlocked(h) }) { Text("Unblock") }
                }
            }
        }
        SectionCard("Pass-through hosts (${bypass.size})") {
            Text("Pinned or non-cooperating apps. Their traffic is relayed untouched, only host names are logged.", fontSize = 12.sp, color = dim)
            bypass.sorted().forEach { Text(it, fontFamily = FontFamily.Monospace, fontSize = 12.sp) }
            if (bypass.isNotEmpty()) TextButton(onClick = { LogStore.clearBypass() }) { Text("Retry decrypting all") }
        }
    }
}
