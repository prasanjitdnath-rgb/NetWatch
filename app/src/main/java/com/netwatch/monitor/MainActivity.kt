package com.netwatch.monitor

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.netwatch.monitor.core.LogStore
import com.netwatch.monitor.core.Monitor
import com.netwatch.monitor.core.Prefs
import com.netwatch.monitor.ui.AppsScreen
import com.netwatch.monitor.ui.InsightsScreen
import com.netwatch.monitor.ui.LiveScreen
import com.netwatch.monitor.ui.NetWatchTheme
import com.netwatch.monitor.ui.SettingsScreen
import com.netwatch.monitor.vpn.MonitorVpnService

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent { NetWatchTheme { NetWatchApp() } }
    }
}

private data class Tab(val label: String, val icon: ImageVector)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NetWatchApp() {
    val ctx = LocalContext.current
    val prefs = remember { Prefs(ctx) }
    val running by Monitor.running.collectAsState()
    val events by LogStore.events.collectAsState()
    val totals by LogStore.totals.collectAsState()
    val logPath by LogStore.logPath.collectAsState()

    var tab by remember { mutableIntStateOf(0) }
    var selected by remember { mutableStateOf(prefs.monitoredPackages) }
    var folder by remember { mutableStateOf(prefs.logFolderUri) }
    var needsRestart by remember { mutableStateOf(false) }

    val tabs = remember {
        listOf(
            Tab("Live", Icons.Default.Home),
            Tab("Insights", Icons.Default.Info),
            Tab("Apps", Icons.AutoMirrored.Filled.List),
            Tab("Settings", Icons.Default.Settings),
        )
    }

    val vpnLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == Activity.RESULT_OK) MonitorVpnService.send(ctx, MonitorVpnService.ACTION_START)
    }
    val exportLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/csv")) { uri: Uri? ->
        if (uri != null) {
            val ok = runCatching {
                ctx.contentResolver.openOutputStream(uri)?.use { it.write(LogStore.toCsv(LogStore.events.value).toByteArray()) }
            }.isSuccess
            Toast.makeText(ctx, if (ok) "Log exported" else "Export failed", Toast.LENGTH_SHORT).show()
        }
    }
    val folderLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri: Uri? ->
        if (uri != null) {
            runCatching {
                ctx.contentResolver.takePersistableUriPermission(
                    uri, Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
                )
            }
            prefs.logFolderUri = uri.toString()
            folder = uri.toString()
            if (running) needsRestart = true
        }
    }

    fun settingsChanged() { if (running) needsRestart = true }

    fun toggle() {
        if (running) {
            MonitorVpnService.send(ctx, MonitorVpnService.ACTION_STOP)
            needsRestart = false
        } else {
            val consent = VpnService.prepare(ctx)
            if (consent != null) vpnLauncher.launch(consent)
            else MonitorVpnService.send(ctx, MonitorVpnService.ACTION_START)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("NetWatch", fontWeight = FontWeight.Bold) },
                actions = {
                    IconButton(onClick = { exportLauncher.launch("netwatch_log.csv") }) {
                        Icon(Icons.Default.Share, contentDescription = "Export CSV")
                    }
                    IconButton(onClick = { LogStore.clear() }) {
                        Icon(Icons.Default.Delete, contentDescription = "Clear log")
                    }
                },
            )
        },
        bottomBar = {
            NavigationBar {
                tabs.forEachIndexed { i, t ->
                    NavigationBarItem(
                        selected = tab == i, onClick = { tab = i },
                        icon = { Icon(t.icon, contentDescription = t.label) },
                        label = { Text(t.label) },
                    )
                }
            }
        },
    ) { inner ->
        Column(Modifier.padding(inner)) {
            if (needsRestart && running) {
                Card(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                ) {
                    Row(Modifier.padding(start = 16.dp, end = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("Settings changed.", Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                        TextButton(onClick = {
                            MonitorVpnService.send(ctx, MonitorVpnService.ACTION_RESTART)
                            needsRestart = false
                        }) { Text("Restart now") }
                    }
                }
            }
            when (tab) {
                0 -> LiveScreen(running, selected.size, events, totals, logPath, onToggle = { toggle() })
                1 -> InsightsScreen(events)
                2 -> AppsScreen(
                    selected = selected,
                    onToggle = { pkg ->
                        selected = if (pkg in selected) selected - pkg else selected + pkg
                        prefs.monitoredPackages = selected
                        settingsChanged()
                    },
                    onClearAll = { selected = emptySet(); prefs.monitoredPackages = emptySet(); settingsChanged() },
                )
                else -> SettingsScreen(
                    prefs = prefs,
                    logFolder = folder,
                    onChanged = { settingsChanged() },
                    onPickFolder = { folderLauncher.launch(null) },
                    onUseDefaultFolder = { prefs.logFolderUri = null; folder = null; settingsChanged() },
                )
            }
        }
    }
}
