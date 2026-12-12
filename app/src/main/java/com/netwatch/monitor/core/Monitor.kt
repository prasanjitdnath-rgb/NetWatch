package com.netwatch.monitor.core

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Shared, process-wide monitoring state (the VPN service lives in the same process as the UI). */
object Monitor {
    private val _running = MutableStateFlow(false)
    val running: StateFlow<Boolean> = _running.asStateFlow()
    fun setRunning(v: Boolean) { _running.value = v }
}
