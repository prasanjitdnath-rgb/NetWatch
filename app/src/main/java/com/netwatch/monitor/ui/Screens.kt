package com.netwatch.monitor.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.graphics.drawable.toBitmap
import com.netwatch.monitor.core.NetEvent
import com.netwatch.monitor.core.Prefs
import com.netwatch.monitor.core.Totals
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

fun fmtBytes(b: Long): String = when {
    b < 1024 -> "$b B"
    b < 1024L * 1024 -> String.format(Locale.US, "%.1f KB", b / 1024.0)
    b < 1024L * 1024 * 1024 -> String.format(Locale.US, "%.1f MB", b / 1048576.0)
    else -> String.format(Locale.US, "%.2f GB", b / 1073741824.0)
}

private val timeFmt: DateTimeFormatter = DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault())
private val fullFmt: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault())
private fun fmtTime(ms: Long): String = timeFmt.format(Instant.ofEpochMilli(ms))

// ===================================================================== LIVE

@Composable
fun LiveScreen(
    running: Boolean,
    appCount: Int,
    events: List<NetEvent>,
    totals: Totals,
    logPath: String,
    onToggle: () -> Unit,
    modifier: Modifier = Modifier,
) {
    var filter by remember { mutableStateOf(0) }       // 0 all, 1 sent, 2 received
    var query by remember { mutableStateOf("") }
    var details by remember { mutableStateOf<NetEvent?>(null) }

    val rows = remember(events, filter, query) {
        events.asReversed().filter { e ->
            (filter == 0 || (filter == 1 && e.sent) || (filter == 2 && !e.sent)) &&
                (query.isBlank() || listOf(e.app, e.pkg, e.domain, e.ip, e.summary).any { it.contains(query, ignoreCase = true) })
        }
    }

    Column(modifier.fillMaxSize()) {
        Card(
            modifier = Modifier.fillMaxWidth().padding(12.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
        ) {
            Column(Modifier.padding(16.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        Modifier.size(10.dp).background(
                            if (running) RecvColor else MaterialTheme.colorScheme.outline, CircleShape,
                        ),
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        if (running) "Monitoring" else "Stopped",
                        style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold,
                    )
                    Spacer(Modifier.weight(1f))
                    Text(
                        if (appCount == 0) "All apps" else "$appCount selected",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Spacer(Modifier.height(12.dp))
                Row {
                    Stat("Sent", fmtBytes(totals.sent), SentColor, Modifier.weight(1f))
                    Stat("Received", fmtBytes(totals.received), RecvColor, Modifier.weight(1f))
                }
                if (logPath.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        "Saving to $logPath",
                        style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 2, overflow = TextOverflow.Ellipsis,
                    )
                }
                Spacer(Modifier.height(12.dp))
                Button(onClick = onToggle, modifier = Modifier.fillMaxWidth()) {
                    Text(if (running) "Stop monitoring" else "Start monitoring")
                }
            }
        }

        Row(Modifier.padding(horizontal = 12.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(selected = filter == 0, onClick = { filter = 0 }, label = { Text("All") })
            FilterChip(selected = filter == 1, onClick = { filter = 1 }, label = { Text("Sent") })
            FilterChip(selected = filter == 2, onClick = { filter = 2 }, label = { Text("Received") })
        }
        OutlinedTextField(
            value = query, onValueChange = { query = it },
            modifier = Modifier.fillMaxWidth().padding(12.dp),
            placeholder = { Text("Search app, domain, IP, details") },
            singleLine = true,
        )

        if (rows.isEmpty()) {
            Box(Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.TopCenter) {
                Text(
                    if (running) "Waiting for traffic from the selected apps…"
                    else "Pick apps in the Apps tab, then start monitoring.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        } else {
            LazyColumn(Modifier.fillMaxSize()) {
                items(rows) { e -> EventRow(e) { details = e } }
            }
        }
    }

    details?.let { e ->
        AlertDialog(
            onDismissRequest = { details = null },
            confirmButton = { TextButton(onClick = { details = null }) { Text("Close") } },
            title = { Text(if (e.sent) "Sent to" else "Received from") },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    Detail("Details", e.summary)
                    Detail("Destination", e.domain.ifEmpty { e.ip })
                    Detail("IP : port", "${e.ip} : ${e.port}")
                    Detail("Protocol", e.proto)
                    Detail("Bytes", "${e.bytes} (${fmtBytes(e.bytes)})")
                    Detail("App", "${e.app}\n${e.pkg}")
                    Detail("Time", fullFmt.format(Instant.ofEpochMilli(e.timeMs)))
                }
            },
        )
    }
}

@Composable
private fun Stat(label: String, value: String, color: androidx.compose.ui.graphics.Color, modifier: Modifier) {
    Column(modifier) {
        Text(label, style = MaterialTheme.typography.labelMedium, color = color)
        Text(value, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
    }
}

@Composable
private fun Detail(label: String, value: String) {
    Column(Modifier.padding(vertical = 4.dp)) {
        Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
private fun EventRow(e: NetEvent, onClick: () -> Unit) {
    Column {
    Row(
        Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Text(
            if (e.sent) "↑" else "↓",
            color = if (e.sent) SentColor else RecvColor,
            fontWeight = FontWeight.Bold, fontSize = 18.sp, modifier = Modifier.width(24.dp),
        )
        Column(Modifier.weight(1f)) {
            Text(e.summary, style = MaterialTheme.typography.bodyMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
            Text(
                "${e.app} · ${e.proto} · ${e.domain.ifEmpty { e.ip }}:${e.port}",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1, overflow = TextOverflow.Ellipsis,
            )
        }
        Spacer(Modifier.width(8.dp))
        Column(horizontalAlignment = Alignment.End) {
            Text(fmtBytes(e.bytes), style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
            Text(fmtTime(e.timeMs), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
    HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.3f))
    }
}

// ===================================================================== INSIGHTS

private data class Agg(val name: String, val sent: Long, val received: Long, val rows: Int)

private fun aggregate(events: List<NetEvent>, key: (NetEvent) -> String): List<Agg> =
    events.groupBy(key).map { (k, v) ->
        Agg(k, v.filter { it.sent }.sumOf { it.bytes }, v.filter { !it.sent }.sumOf { it.bytes }, v.size)
    }.sortedByDescending { it.sent + it.received }.take(60)

@Composable
fun InsightsScreen(events: List<NetEvent>, modifier: Modifier = Modifier) {
    val byApp = remember(events) { aggregate(events) { it.app } }
    val byDest = remember(events) { aggregate(events) { it.domain.ifEmpty { it.ip } } }
    if (events.isEmpty()) {
        Box(modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.TopCenter) {
            Text("No traffic recorded yet.", color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        return
    }
    LazyColumn(modifier.fillMaxSize()) {
        item { SectionTitle("By app") }
        items(byApp) { AggRow(it) }
        item { SectionTitle("Top destinations (sent to / received from)") }
        items(byDest) { AggRow(it) }
    }
}

@Composable
private fun SectionTitle(text: String) {
    Text(
        text, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary,
        modifier = Modifier.padding(start = 16.dp, top = 16.dp, bottom = 4.dp, end = 16.dp),
    )
}

@Composable
private fun AggRow(a: Agg) {
    Column {
    Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(a.name, style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text("${a.rows} rows", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Column(horizontalAlignment = Alignment.End) {
            Text("↑ ${fmtBytes(a.sent)}", color = SentColor, style = MaterialTheme.typography.labelMedium)
            Text("↓ ${fmtBytes(a.received)}", color = RecvColor, style = MaterialTheme.typography.labelMedium)
        }
    }
    HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.3f))
    }
}

// ===================================================================== APPS

private data class AppItem(val pkg: String, val label: String)

private fun loadApps(ctx: Context): List<AppItem> {
    val pm = ctx.packageManager
    val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
    return pm.queryIntentActivities(intent, 0)
        .map { AppItem(it.activityInfo.packageName, it.loadLabel(pm).toString()) }
        .distinctBy { it.pkg }
        .filter { it.pkg != ctx.packageName }
        .sortedBy { it.label.lowercase() }
}

@Composable
fun AppsScreen(
    selected: Set<String>,
    onToggle: (String) -> Unit,
    onClearAll: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val ctx = LocalContext.current
    val apps by produceState<List<AppItem>?>(initialValue = null) {
        value = withContext(Dispatchers.IO) { loadApps(ctx) }
    }
    var query by remember { mutableStateOf("") }

    Column(modifier.fillMaxSize()) {
        Row(Modifier.fillMaxWidth().padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(
                    if (selected.isEmpty()) "Monitoring all apps" else "${selected.size} app(s) selected",
                    style = MaterialTheme.typography.titleSmall,
                )
                Text(
                    "Tick one or more apps. Nothing ticked = every app.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (selected.isNotEmpty()) TextButton(onClick = onClearAll) { Text("Clear") }
        }
        OutlinedTextField(
            value = query, onValueChange = { query = it },
            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp),
            placeholder = { Text("Search apps") }, singleLine = true,
        )
        val list = apps
        if (list == null) {
            Box(Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.TopCenter) { Text("Loading apps…") }
        } else {
            val shown = remember(list, query) {
                list.filter { query.isBlank() || it.label.contains(query, true) || it.pkg.contains(query, true) }
            }
            LazyColumn(Modifier.fillMaxSize()) {
                items(shown) { app ->
                    val icon = remember(app.pkg) {
                        runCatching { ctx.packageManager.getApplicationIcon(app.pkg).toBitmap(96, 96).asImageBitmap() }.getOrNull()
                    }
                    Row(
                        Modifier.fillMaxWidth().clickable { onToggle(app.pkg) }.padding(horizontal = 16.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        if (icon != null) Image(bitmap = icon, contentDescription = null, modifier = Modifier.size(40.dp))
                        else Spacer(Modifier.size(40.dp))
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f)) {
                            Text(app.label, style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(
                                app.pkg, style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis,
                            )
                        }
                        Checkbox(checked = app.pkg in selected, onCheckedChange = { onToggle(app.pkg) })
                    }
                }
            }
        }
    }
}

// ===================================================================== SETTINGS

@Composable
fun SettingsScreen(
    prefs: Prefs,
    logFolder: String?,
    onChanged: () -> Unit,
    onPickFolder: () -> Unit,
    onUseDefaultFolder: () -> Unit,
    modifier: Modifier = Modifier,
) {
    var dns by remember { mutableStateOf(prefs.dnsServer) }
    var blockV6 by remember { mutableStateOf(prefs.blockIpv6) }
    var blockQuic by remember { mutableStateOf(prefs.blockQuic) }
    var saveFile by remember { mutableStateOf(prefs.saveToFile) }

    Column(modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
        Text("Network", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
        Spacer(Modifier.height(8.dp))
        OutlinedTextField(
            value = dns,
            onValueChange = {
                dns = it
                if (Prefs.isValidIpv4(it)) { prefs.dnsServer = it.trim(); onChanged() }
            },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("DNS server (IPv4)") },
            isError = !Prefs.isValidIpv4(dns),
            singleLine = true,
            supportingText = { Text("Apps' DNS lookups go through this server. Change it if the default is blocked on your network.") },
        )
        SwitchRow("Block IPv6", "Forces apps onto IPv4 so all their traffic is visible.", blockV6) {
            blockV6 = it; prefs.blockIpv6 = it; onChanged()
        }
        SwitchRow("Block QUIC (UDP 443)", "Apps fall back to TCP/TLS, where the server name can be shown.", blockQuic) {
            blockQuic = it; prefs.blockQuic = it; onChanged()
        }

        Spacer(Modifier.height(16.dp))
        Text("Log file", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
        SwitchRow("Save CSV log", "A new file is created each time monitoring starts.", saveFile) {
            saveFile = it; prefs.saveToFile = it; onChanged()
        }
        Text(
            "Folder: " + (logFolder?.let { Uri.decode(Uri.parse(it).lastPathSegment ?: it) }
                ?: "App storage (Android/data/com.netwatch.monitor/files/logs)"),
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Row(Modifier.padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = onPickFolder) { Text("Choose folder") }
            if (logFolder != null) TextButton(onClick = onUseDefaultFolder) { Text("Use default") }
        }

        Spacer(Modifier.height(20.dp))
        Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
            Column(Modifier.padding(16.dp)) {
                Text("Good to know", style = MaterialTheme.typography.titleSmall)
                Spacer(Modifier.height(4.dp))
                Text(
                    "• Changes apply the next time monitoring starts (use Restart on the banner).\n" +
                        "• HTTPS content is encrypted: you see the server name, size and timing, not the data. " +
                        "Plain HTTP shows URL, type and size.\n" +
                        "• Only monitors apps on this phone, using Android's local VPN. No data leaves the device.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun SwitchRow(title: String, subtitle: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Spacer(Modifier.width(8.dp))
        Switch(checked = checked, onCheckedChange = onChange)
    }
}
