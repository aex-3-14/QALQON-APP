# Security Policy

## Security Architecture & Guarantees

QALQON is designed around local-first phishing protection, strict input bounds, and minimal privilege:

1. **Offline-First AI Phishing Scoring (`AiPhishingStore`, `PhishingDomainClassifier`):**
   - Domain normalization, PSL boundary parsing (`PslParser`), feature extraction, and ONNX Runtime inference (`fusion5_3_compact_int8.ort`) run strictly on-device without transmitting URLs or domains to any external AI server.
   - `fusion5_3_compact_int8.ort` byte length and constant-time SHA-256 are verified against `metadata.json` before use.
   - Only normalized hostnames are inspected; URL paths, query parameters, fragments, and credentials are discarded immediately.
2. **Scoped Accessibility Browser Guard (`BrowserGuardService`, `AccessibilityScopePolicy`, `BrowserUrlPolicy`):**
   - `isAccessibilityTool="false"`, gated behind a prominent in-app disclosure.
   - Dynamically scopes `AccessibilityServiceInfo.packageNames` strictly to installed, non-excluded supported browsers while Website Protection is active (and disables events with a non-empty self-package fallback whenever inactive, paused, or VPN is off).
   - Prunes web-content containers (`WebView`, `GeckoView`), editable fields, and password nodes; never inspects messaging apps.
3. **Network & Transport Hardening (`Quad9Tls`, `Quad9Doh`, `AllowlistUpdater`, `AppAllowlistUpdater`):**
   - `android:usesCleartextTraffic="false"` and `android:allowBackup="false"` enforced in `AndroidManifest.xml`.
   - All remote allowlist fetches strictly require `https://`, disable redirects (`instanceFollowRedirects = false`), cap response body sizes, validate domain/package syntax (`AllowlistCodec`, `AppAllowlistCodec`), and replace local snapshots atomically (`AtomicFile`) only after validation passes.
   - DNS VPN traffic is restricted strictly to UDP/53 queries for explicitly supported browsers and messengers (`ProtectedPackages`), routed over hostname-verified TLS (`SNIHostName("dns.quad9.net")`, `endpointIdentificationAlgorithm = "HTTPS"`) or HTTP/2 DoH with `UnderlyingNetwork.protectedSocket` to prevent VPN routing loops and disallow plaintext DNS fallback.
   - Local policy blocks and Quad9-blocked replies return RFC 2308 negative-cacheable `NXDOMAIN` responses (`60 s` SOA TTL) without disclosing locally blocked queries upstream. `Quad9VpnService` declares `SUPPORTS_ALWAYS_ON = true`, uses bounded offline retry backoff (`VpnRetryPolicy`), and keeps uncached AI scoring off the TUN reader thread (`inferOnMiss = false`). Optional Android 10+ Advanced mode routes selected app TCP/UDP flows through the local gVisor relay (`vpn-engine/`) over protected sockets and enforces `BrowserFlowPolicy` allowlisting on recognized browser flows.
4. **Anti-Tapjacking & Release Privacy (`ProtectionWindow`, `DebugLog`):**
   - `window.setHideOverlayWindows(true)` (API 31+), `filterTouchesWhenObscured = true`, and `ObscuredTouchFilter`.
   - Release builds disable `logcat` output, never record denied domain names on disk, and expose no log export UI.

## Known Scope & Non-Goals

- QALQON focuses strictly on phishing protection; it does not scan APKs or installed apps and does not guard installation screens.
- QALQON's DNS-only VPN cannot intercept apps that hardcode raw IP addresses or embed custom encrypted DNS (DoH/DoQ) over non-standard CDN IPs.
- `BrowserGuardService` is best-effort and depends on browser Accessibility address-bar exposure.

## Reporting a Vulnerability

If you discover a security issue in QALQON:
- Please open a private security advisory on GitHub (<https://github.com/aex-3-14/QALQON-app/security/advisories>) or contact the maintainer via the repository.
- Please do **not** publish exploitable details publicly before a fix is released.
- Include affected version, reproduction steps, and expected vs. actual behavior.
