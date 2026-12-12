# NetWatch – per-app network monitor for Android

NetWatch shows what the apps on **your own phone** talk to: which server (IP / domain), how many bytes were
**sent** and **received**, and what the traffic is (DNS lookups, TLS server names, plain-HTTP URLs and file types).
It uses Android's local VPN API, so it needs **no root**, and nothing leaves the device.

- Monitor **one app, several apps, or all apps**
- Live log with search, Sent / Received filter, tap a row for full details
- **Insights** tab: totals by app and by destination
- CSV log in the same layout as `netwatch_log.csv`:
  `time,app,package,protocol,direction,remote_ip,port,domain,bytes,summary`
- Everything network-related can be changed in **Settings** (no code edit needed):
  DNS server, IPv6 / QUIC blocking, and the folder the CSV log is written to
- Only one permission: `INTERNET` (plus the VPN consent dialog)

Requires Android 10 (API 29) or newer.

## Get the APK (GitHub)

1. Create an empty GitHub repository and push this folder to it.
2. Open **Actions → Build APK** (it runs on every push; you can also press *Run workflow*).
3. Download the `NetWatch-apk` artifact: `NetWatch-debug.apk` (and `NetWatch-release.apk`).
4. To publish it as a download: `git tag v1.0.0 && git push --tags` – the APKs are attached to a GitHub Release.

The workflow installs Gradle itself, so no `gradle-wrapper.jar` has to be committed.
(Run `gradle wrapper` once locally if you want a wrapper.)

## Build locally

Open the folder in Android Studio (Ladybug or newer, JDK 17) and press Run, or:

```
gradle :app:assembleDebug        # app/build/outputs/apk/debug/app-debug.apk
```

## How to use

1. **Apps** tab – tick the apps to watch (nothing ticked = all apps).
2. **Live** tab – *Start monitoring*, accept Android's VPN dialog.
3. Use the app; rows appear about once a second. Share icon = export CSV, bin icon = clear.
4. **Settings** – change DNS server, block IPv6 / QUIC, choose the log folder.
   Changes apply after *Restart now* on the banner.

## How it works

```
app ──► TUN interface ──► MonitorVpnService ──► TcpSession / UdpFlow ──► protected socket ──► internet
                               │
                               └─► Analyzer (DNS, TLS SNI, HTTP)  ─►  LogStore ─► screen + CSV
```

| File | Role |
|---|---|
| `vpn/MonitorVpnService.kt` | sets up the VPN (allowed apps, DNS, IPv6 block) and reads packets |
| `vpn/TcpSession.kt` | relays one TCP connection (handshake, window, FIN/RST) |
| `vpn/UdpFlow.kt` | relays UDP (DNS etc.) |
| `vpn/Net.kt` | IPv4 / TCP / UDP packet building and checksums |
| `core/Analyzer.kt` | DNS, TLS ClientHello (server name), HTTP request/response details |
| `core/AppResolver.kt` | which app owns a connection (`getConnectionOwnerUid`) |
| `core/LogStore.kt` | merges rows per second, keeps the last 5000, writes the CSV |
| `ui/`, `MainActivity.kt` | Jetpack Compose interface |

## Limits (by design)

- **HTTPS is encrypted.** You see the server name, size and timing, not the content. Plain HTTP also shows URL and file type.
- IPv4 only: IPv6 is dropped so apps fall back to IPv4 (switch off in Settings, but then IPv6 is not monitored).
- QUIC / HTTP3 (UDP 443) is blocked by default so apps use TCP/TLS, where the server name is visible.
- Android allows one VPN at a time: NetWatch replaces any other active VPN while it runs.
- Pinned or VPN-aware apps may refuse to work while monitored.
- The release APK is signed with the debug key so it installs directly; use your own keystore before distributing it.

Use it only on devices and apps you own or are allowed to inspect.
