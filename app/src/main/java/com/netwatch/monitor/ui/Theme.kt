package com.netwatch.monitor.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

val SentColor = Color(0xFFF59E0B)
val RecvColor = Color(0xFF34D399)

private val Dark = darkColorScheme(
    primary = Color(0xFF22D3EE),
    onPrimary = Color(0xFF00363D),
    secondary = Color(0xFF7DD3FC),
    background = Color(0xFF0B1220),
    onBackground = Color(0xFFE6EDF7),
    surface = Color(0xFF0B1220),
    onSurface = Color(0xFFE6EDF7),
    surfaceVariant = Color(0xFF16213A),
    onSurfaceVariant = Color(0xFF9FB0C8),
    outline = Color(0xFF334766),
)

private val Light = lightColorScheme(
    primary = Color(0xFF0E7490),
    onPrimary = Color.White,
    secondary = Color(0xFF0369A1),
    background = Color(0xFFF5F8FC),
    onBackground = Color(0xFF0B1220),
    surface = Color(0xFFF5F8FC),
    onSurface = Color(0xFF0B1220),
    surfaceVariant = Color(0xFFE3EAF5),
    onSurfaceVariant = Color(0xFF475569),
    outline = Color(0xFFB6C2D6),
)

@Composable
fun NetWatchTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = if (isSystemInDarkTheme()) Dark else Light, content = content)
}
