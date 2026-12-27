package com.pj.netwatch

import android.content.ContentValues
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.Environment
import android.provider.MediaStore
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.FileProvider
import java.io.File
import kotlin.concurrent.thread

class MainActivity : ComponentActivity() {

    private val vpnLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == RESULT_OK) startVpnService()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        LogStore.init(applicationContext)
        thread {
            try {
                CertAuthority.init(filesDir)
                LogStore.caReady.value = true
                LogStore.caInstalled.value = CertAuthority.isInstalled()
            } catch (e: Exception) {
            }
        }
        val actions = Actions(
            start = ::requestVpn,
            stop = ::stopVpn,
            exportCsv = { exportFile("netwatch_calls.csv", "text/csv", LogStore.toCsv()) },
            exportHar = { exportFile("netwatch.har", "application/json", LogStore.toHar()) },
            saveCa = ::saveCa,
            openSecurity = { startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS)) }
        )
        setContent { NetWatchTheme { NetWatchApp(actions) } }
    }

    override fun onResume() {
        super.onResume()
        thread { LogStore.caInstalled.value = CertAuthority.isInstalled() }
    }

    private fun requestVpn() {
        val i = VpnService.prepare(this)
        if (i != null) vpnLauncher.launch(i) else startVpnService()
    }

    private fun startVpnService() {
        startService(Intent(this, MonitorVpnService::class.java))
    }

    private fun stopVpn() {
        startService(Intent(this, MonitorVpnService::class.java).setAction(MonitorVpnService.ACTION_STOP))
    }

    private fun exportFile(name: String, mime: String, text: String) {
        val dir = File(cacheDir, "exports").apply { mkdirs() }
        val f = File(dir, name)
        f.writeText(text)
        val uri = FileProvider.getUriForFile(this, "$packageName.files", f)
        val send = Intent(Intent.ACTION_SEND).apply {
            type = mime
            putExtra(Intent.EXTRA_STREAM, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        startActivity(Intent.createChooser(send, "Export $name"))
    }

    private fun saveCa() {
        if (!CertAuthority.ready) {
            Toast.makeText(this, "Certificate is still being generated, try again in a few seconds", Toast.LENGTH_LONG).show()
            return
        }
        try {
            val cv = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, "netwatch-ca.crt")
                put(MediaStore.Downloads.MIME_TYPE, "application/x-x509-ca-cert")
                put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
            }
            val uri = contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv)
            if (uri != null) {
                contentResolver.openOutputStream(uri)?.use { it.write(CertAuthority.caPem().toByteArray()) }
                Toast.makeText(this, "Saved Downloads/netwatch-ca.crt", Toast.LENGTH_LONG).show()
            }
        } catch (e: Exception) {
            Toast.makeText(this, "Could not save certificate: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }
}
