package com.netwatch.monitor.core

/** An app that owns a connection. */
data class AppInfo(val pkg: String, val label: String)

/** One row of the log. Field order matches the CSV columns. */
data class NetEvent(
    val timeMs: Long,
    val app: String,
    val pkg: String,
    val proto: String,
    val dir: String,
    val ip: String,
    val port: Int,
    val domain: String,
    val bytes: Long,
    val summary: String,
) {
    val sent: Boolean get() = dir == DIR_SENT
}

const val DIR_SENT = "SENT"
const val DIR_RECEIVED = "RECEIVED"

data class Totals(val sent: Long = 0, val received: Long = 0)

/**
 * What the analyzer learned about a chunk of traffic.
 * [kind] groups chunks that may be merged into one row; [isData] rows get "(N B)" appended.
 */
data class Info(
    val kind: String,
    val text: String,
    val isData: Boolean = false,
    val domain: String? = null,
)
