# NetWatch 2.0

Android network monitor. Uses a local VPN (no remote server, nothing leaves your phone) to log traffic of one, several or all apps:

- Destination (IP / domain / port) of everything an app **sends**
- Source (IP / domain / port) of everything an app **receives**
- Text/file details: HTTP request lines, headers, file names, upload/body preview, DNS lookups, TLS server names
- Per-app selection, search, filters, top-destination stats, CSV export

## Build the APK with GitHub
1. Create a new GitHub repository and push this folder to `main`.
2. Open **Actions → Build APK** (runs automatically on push). 
3. Download `NetWatch-APK` from the run's Artifacts (debug + release APK).
4. Tag `v1.0.0` to also publish APKs under **Releases**.

## Notes
- HTTPS/TLS payloads are encrypted; you see domain, size and timing, not content.
- IPv4 only. Only monitor devices/apps you own or are authorised to inspect.

## v2 highlights
- **Calls tab**: every unique URL once (method, full URL, status, app); repeats only bump the counter and *last called* time
- **Decrypt HTTPS**: local CA + TLS interception shows URLs, headers and JSON/form bodies (gzip/deflate decoded)
- Request/response viewer, copy URL / cURL, HAR + CSV export
- Privacy alerts: cleartext HTTP, auth headers, passwords, tokens, e-mail, device IDs, location, known trackers
- Block host (connections + DNS), auto pass-through for certificate-pinned apps
