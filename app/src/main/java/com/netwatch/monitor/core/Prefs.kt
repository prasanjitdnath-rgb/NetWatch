package com.netwatch.monitor.core

import android.content.Context

/** User-changeable settings. Everything network related can be changed from the Settings tab. */
class Prefs(ctx: Context) {
    private val sp = ctx.applicationContext.getSharedPreferences("netwatch", Context.MODE_PRIVATE)

    /** Packages to monitor. Empty = every app (except NetWatch itself). */
    var monitoredPackages: Set<String>
        get() = HashSet(sp.getStringSet("pkgs", emptySet()) ?: emptySet())
        set(v) { sp.edit().putStringSet("pkgs", HashSet(v)).apply() }

    /** DNS server given to the VPN interface; app DNS queries go through it. */
    var dnsServer: String
        get() = sp.getString("dns", DEFAULT_DNS) ?: DEFAULT_DNS
        set(v) { sp.edit().putString("dns", v).apply() }

    /** Drop IPv6 so apps fall back to IPv4 and everything stays visible. */
    var blockIpv6: Boolean
        get() = sp.getBoolean("block_v6", true)
        set(v) { sp.edit().putBoolean("block_v6", v).apply() }

    /** Drop QUIC (UDP 443) so apps fall back to TCP/TLS where the server name is visible. */
    var blockQuic: Boolean
        get() = sp.getBoolean("block_quic", true)
        set(v) { sp.edit().putBoolean("block_quic", v).apply() }

    var saveToFile: Boolean
        get() = sp.getBoolean("save_file", true)
        set(v) { sp.edit().putBoolean("save_file", v).apply() }

    /** Tree URI of the folder the CSV log is written to; null = app storage. */
    var logFolderUri: String?
        get() = sp.getString("log_folder", null)
        set(v) { sp.edit().putString("log_folder", v).apply() }

    companion object {
        const val DEFAULT_DNS = "1.1.1.1"
        private val IPV4 = Regex("^((25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1?\\d?\\d)$")
        fun isValidIpv4(s: String) = IPV4.matches(s.trim())
    }
}
