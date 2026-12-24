# QALQON (`uz.qalqon.security`, v1.0.8be Beta-Experimental)

> **Public Beta — Source-Code-Only Transparency Release (Not Buildable Out of the Box)**
>
> This repository is a **clean, source-code-only public beta release** published for security review and transparency. Private model weights and internal tooling are omitted from public distribution:
> - **Excluded offline AI model (`FUSION-5.3`):** The entire `app/src/main/assets/ai_model/` directory (`fusion5_3_compact_int8.ort`, `markov_tables.bin`, `psl_rules.json.gz`, `brands.json`, `token_priors.json.gz`, `suffix_priors.json.gz`, `infra_taxonomy.json`, `infra_taxonomy_v5_3.json`, `onelink_allowlist_v5_3.json`, `uzbekistan_brands_v5_3.yaml`, `metadata.json`, `thresholds.json`, `local_blocklist.json.gz`) is private and omitted from the public repository.
> - **Build toolchain notes:** If assembling a private local build, place the FUSION-5.3 bundle under `app/src/main/assets/ai_model/`. The Gradle configuration targets **Java 17 bytecode** (`compileSdk = 36`, `targetSdk = 36`, `minSdk = 26`, ABIs `arm64-v8a` and `armeabi-v7a`), while **Gradle 8.13** requires **JDK 21** to run.

**QALQON** is a single-module, Kotlin-based, privacy-first Android **phishing protection** utility. It protects supported browsers and messengers using an optional local per-app VPN (Quad9 encrypted DNS + opt-in gVisor relay), an offline on-device **FUSION-5.3** AI phishing domain classifier, and an optional Accessibility browser address-bar warning overlay. QALQON runs with **zero user accounts, zero ads, and zero analytics/telemetry**, performs all AI phishing scoring **strictly on-device**, and supports **four languages**: Uzbek (Latin), Uzbek (Cyrillic), Russian, and English.

---

## How QALQON Works

### Architecture & Build-Type Separation

- **Single-Activity Native UI (`MainActivity.kt`):** Built programmatically with native Android Views—no custom `Application` subclass, no dependency-injection framework, no Jetpack Compose, and no WebViews.
- **Minimal Dependencies (`app/build.gradle.kts`):** `androidx.activity:activity:1.9.3`, `androidx.core:core:1.13.1`, `androidx.work:work-runtime-ktx:2.10.4`, `com.squareup.okhttp3:okhttp:4.12.0`, `com.microsoft.onnxruntime:onnxruntime-android:1.23.2` (with `onnxruntime:1.23.2` substituted for JVM unit tests and `junit:junit:4.13.2` in test scope).
- **Six-Package Layout (`app/src/main/java/uz/qalqon/app/`):**
  - `ui/` — `MainActivity`, `HomeUi`, `HistoryUi`, `SettingsUi`, `OnboardingUi`, `MainActions`, `MainUiComponents`, `ProtectionWindow`, `AppIcons`, `UiKit`, `ExternalDestination`, `SensitivityLabel`.
  - `core/` — `Prefs` (`qalqon_preferences`, `legal_version >= 5`), `History` (100-event ring buffer, never records domain names), `DebugLog` (2 × 256 KiB rotating logs), `LocalText`, `LegalContent`.
  - `updates/` — `ThreatUpdater` (allowlist scheduler), `AllowlistUpdater`, `AppAllowlistUpdater`, `AllowlistCodec`, `AppAllowlistCodec`.
  - `security/` — `BrowserGuardService`, `AccessibilityScopePolicy`, `BrowserUrlPolicy`, `BrowserWarningNotice`, `PackageMonitor`, `PauseControl`, `ProtectionStatus`, `ShieldPolicy`, `GuardTileService`, `Notifier`.
  - `vpn/` — `Quad9VpnService`, `AdvancedTunnel`, `BrowserFlowPolicy`, `VpnRetryPolicy`, `PacketCodec`, `TcpResetPacket`, `ResolverBypassRoutes`, `BrowserDnsPolicy`, `DomainSessionPolicy`, `BrowserPackages`, `MessengerPackages`, `ProtectedPackages`, `TrustedMessengerDns`, `Quad9Tls` (`Quad9TlsPool`), `Quad9Doh`, `Quad9Endpoints`, `SystemDnsResolver`, `DnsResponseCache`, `UnderlyingNetwork`, `PrivateDnsStatus`.
  - `ai/` — `AiPhishingStore`, `PhishingDomainClassifier`, `Fusion53Policy`, `DomainFeatureExtractor`, `InfraFeatureExtractor`, `BrandAndLureAnalyzer`, `Fusion2Encoders`, `MarkovBinaryIndex`, `PslParser`, `ModelJsonReader`, `PhishingModelTypes`.
- **Debug vs. Release Compile-Time Separation:** Debug-only tooling (`DebugMenuUi`, `DebugDiagnosticsRunner`, `AiReloadProfiler`) resides exclusively in `app/src/debug/` and `app/src/testDebug/`, while `app/src/release/` supplies compile-time no-op hooks (`DebugMenuBridge`, `AiReloadProfilerHooks`, `DebugLogVariant`, `VpnDenialLogger`) verified by `app/src/testRelease/java/uz/qalqon/app/ReleaseDebugExclusionTest.kt`. Release builds disable `logcat`, omit domain-name logging, and expose no log viewer/export UI.
- **Bounded Network Surface:** `android:usesCleartextTraffic="false"`, `android:allowBackup="false"`, and `data_extraction_rules.xml` disable cleartext HTTP and backups. QALQON uses Quad9 or physical-network system DNS and downloads optional allowlists from `raw.githubusercontent.com/aex-3-14/QALQON-Allowlist`. Advanced mode also opens protected sockets directly to the destinations requested by selected apps.

---

### 1. Optional Local Per-App VPN (`Quad9VpnService.kt`)

Select **Regular** or **Advanced** under **Web protection** on the Home screen on Android 10 or later. Regular is the default. Confirm the performance warning to opt in, and select **Regular** to switch back. VPN permission, pause controls, app selection, exclusions, and strict Private DNS conflict checks apply to both modes.

**Advanced** adds IPv4 and IPv6 default routes for the existing app selection. Android shares these routes across all selected apps. A local gVisor relay forwards TCP and UDP over protected sockets. Recognized browser flows to public addresses require a recent matching A or AAAA answer from QALQON. A bounded RAM cache holds 4,096 addresses for 1–300 seconds, subject to CNAME expiry. Browser connections to external ports 53 and 853 and selected additional resolver addresses are rejected. LAN destinations are exempt from the address check. Messengers and flows Android cannot attribute retain the existing DNS rules without the additional browser restrictions.

Browser caches may outlive the address cache. Pages may fail after a restart or network change. Shared IPs and unrecognized flows can still permit connections. The relay does not decrypt HTTPS. Advanced requires a selected supported browser. A relay initialization or I/O failure triggers a return to Regular if possible.

- **Building the relay** — The repository includes `app/libs/relay.aar` for `arm64-v8a` and `armeabi-v7a`. To regenerate it, run `sh vpn-engine/build-android.sh` with Go 1.26.4+, JDK 21, `ANDROID_HOME` set to SDK 36 and `ANDROID_NDK_HOME` set to NDK r27d.
- **Always-On VPN & Bounded Retry (`AndroidManifest.xml`, `VpnRetryPolicy.kt`):** `Quad9VpnService` declares `SUPPORTS_ALWAYS_ON = true` so Android can bring up protection automatically after boot when Always-on VPN is enabled. Temporary offline/unreachable preflight failures use bounded retry backoff and wake up cleanly on connectivity changes.
- **Regular mode host routes:** Binds `10.88.0.2/32` (DNS `10.88.0.1/32`) and `fd88::2/128` (DNS `fd88::1/128`) without installing a default route (`0.0.0.0/0` or `::/0`). Applies `addAllowedApplication` only to installed supported browsers (`BrowserPackages`, 21), messengers (`MessengerPackages`, 27), and optional `AppAllowlistUpdater` entries (minus self and user exclusions).
- **Resolver Bypass Sinks & No TCP 53 Proxy:** Captures `/32` and `/128` sink routes for 16 public resolver IPs (Quad9, AdGuard, OpenDNS, NextDNS), returning stateless TCP RST / ICMP Port Unreachable. Google (`8.8.8.8`/`8.8.4.4`) and Cloudflare (`1.1.1.1`/`1.0.0.1`) are intentionally omitted so Telegram fallback DNS/DoH continues working. Canary domains receive `NXDOMAIN`.
- **Upstream Transport & Messenger Routing:**
  - Browsers and opted-in messengers query **Quad9** (`dns.quad9.net`) via pooled TLS 1.2/1.3 DoT (`Quad9TlsPool`, port 853, system CA hostname verification) with HTTP/2 DoH fallback (`Quad9Doh`, port 443, `OkHttp`). Runtime Quad9 failure fails closed (`SERVFAIL`), never falling back to plaintext ISP DNS, and local policy or Quad9 blocks return RFC 2308 cacheable `NXDOMAIN` responses with a `60 s` SOA TTL (`PacketCodec.nxdomain`).
  - Identified messenger UIDs on API 29+ default to Offline AI and physical-network System DNS (`SystemDnsResolver`, UDP 53 with TCP 53 retry on `TC=1`). Only the built-in `TrustedMessengerDns` table can grant service host exemptions.
  - Upstream sockets bind via `physicalNetwork.bindSocket` and `vpn.protect` (`UnderlyingNetwork.kt`), failing closed if both fail.
  - Android Strict Private DNS (`PrivateDnsStatus.kt`) triggers fail-open VPN shutdown and alerts the user.
- **Remote Allowlists (`AllowlistUpdater.kt`, `AppAllowlistUpdater.kt`):** Sync every 12 hours over HTTPS (`HttpsURLConnection`, `Proxy.NO_PROXY`, no redirects, ETag `If-None-Match`, `AtomicFile`, strict syntax validation) from `raw.githubusercontent.com/aex-3-14/QALQON-Allowlist`. `browser-allowlist.txt` and `messenger-allowlist.txt` have independent snapshots, ETags, validation, and retry clocks. Integrity relies on system TLS and strict codec parsing.

### 2. Offline FUSION-5.3 AI Phishing Shield (`ai/`)

- **5-Tensor ONNX Pipeline (`PhishingDomainClassifier.kt`, `Fusion53Policy.kt`):** Evaluates normalized FQDNs (defang, IDN/Punycode, NFKD skeleton, transliteration, leetspeak + ICANN/Private PSL split via `PslParser`) through `fusion5_3_compact_int8.ort` on ONNX Runtime (`1.23.2`): `structure` (`Float32[1, 141]`), `text` (`Float32[1, 65536]`), `body_text` (`Float32[1, 32768]`), `char_ids` (`Int64[1, 80]`), and `infra_features` (`Float32[1, 22]`), using memory-mapped `QMK1` `markov_tables.bin` and policy/brand profiles. `fusion5_3_compact_int8.ort` is packaged uncompressed (`noCompress` includes `"gz"`, `"bin"`, and `"ort"`).
- **Integrity, Lifecycle & Sensitivity Profiles (`AiPhishingStore.kt`, `SensitivityLabel.kt`):** Verifies `fusion5_3_compact_int8.ort` byte length and constant-time SHA-256 against `metadata.json` and runs warmup inference on demand (`lazyLoad = true`), reusing a cached read-only `MappedByteBuffer` per asset. On the TUN reader thread, `BrowserDnsPolicy.decide()` calls `quickCheckDns(..., inferOnMiss = false)` so uncached eligible DNS misses hand off to `packetWorkers` for blocking ONNX scoring before forwarding upstream. Automatically offloads heavy weights after `360 s` idle, `30 s` after screen-off, `MainActivity.onStop` (when VPN is off), VPN stop, or memory trim while keeping the `4,096`-entry LRU cache intact.
- **Thresholds & Fail-Open Safety:** Exposes three UI profiles (`Minimal` = `0.8774`, `Balanced` = `0.8200`, `Strict` = `0.7729`; VPN DNS queries are floored at `VPN_EXTREME_THRESHOLD = 0.76`). Missing or corrupt AI assets transition `AiPhishingStore` to sticky `Status.UNAVAILABLE` (fail-open for non-blocklisted VPN DNS, and surfaces an `ORANGE` shield state when VPN is running with AI enabled).

### 3. Optional Browser URL Bar Shield (`BrowserGuardService.kt`)

- Configured with `isAccessibilityTool="false"` (`res/xml/guard_accessibility.xml`, `typeWindowStateChanged|typeWindowContentChanged`) and gated behind a prominent in-app disclosure (`MainActivity.confirmAccessibilityDisclosure`).
- **Dynamic Scoping & Burst Coalescing (`AccessibilityScopePolicy.kt`):** Dynamically updates `serviceInfo` (`eventTypes` and `packageNames`) instead of listening globally: disables events (`eventTypes = 0`, non-empty self-package fallback) whenever inactive, paused, or web protection VPN is off; restricts monitoring during normal active operation strictly to installed, non-excluded supported browsers; and widens scope (including `TYPE_WINDOWS_CHANGED`) only while a QALQON phishing warning overlay is visible. Uses a zero-delay leading-edge + `150 ms` trailing-edge `BrowserContentThrottle` for rapid browser scroll bursts.
- **Address-Bar Extraction & Overlay (`BrowserUrlPolicy.kt`, `BrowserWarningNotice.kt`):** Reads only recognized address-bar controls (including Firefox’s Compose display tags), pruning web content and edit fields. Checks the extracted hostname locally and rechecks the active address bar if a Quad9 block arrives later. New online browser packages must also handle general `http`/`https` links.

### 4. Shield State, Anti-Tapjacking & Pause Controls

- `ShieldPolicy.kt` evaluates three phishing-protection shield states: `GRAY` (paused or web protection off), `ORANGE` (strict Private DNS conflict, VPN waiting for network, or AI enabled while unavailable), and `BLUE` (web protection active).
- `ProtectionWindow.kt` enables `window.setHideOverlayWindows(true)` (API 31+), `filterTouchesWhenObscured = true`, and `ObscuredTouchFilter`.
- `PauseControl.kt` pauses `Quad9VpnService`, `BrowserGuardService`, and allowlist updates for `5`, `10`, or `15` minutes and restores protection via `AlarmManager` (`ResumeReceiver`) or reboot (`BootReceiver`).

---

## Permissions Overview

| Permission | Scope | Verified Usage in Source |
|---|---|---|
| `HIDE_OVERLAY_WINDOWS` | Manifest (API 31+) | `Window.setHideOverlayWindows(true)` in `ProtectionWindow.kt` to mitigate tapjacking |
| `INTERNET` / `ACCESS_NETWORK_STATE` | Manifest | Quad9 DoT/DoH, physical System DNS, GitHub allowlist fetches, network/Private DNS detection |
| `QUERY_ALL_PACKAGES` | Manifest | Browser/messenger discovery, browsable-intent checks, and UID-to-package attribution |
| `FOREGROUND_SERVICE` (`+ SPECIAL_USE`) | Manifest | FGS promotion for `Quad9VpnService` (`specialUse`) |
| `POST_NOTIFICATIONS` | Manifest + Runtime (API 33+) | Status, AI phishing block notices, pause state, and Private DNS/network alerts |
| `RECEIVE_BOOT_COMPLETED` | Manifest | `BootReceiver` restores schedules/pause state and auto-starts VPN after reboot |
| `BIND_VPN_SERVICE` / `BIND_ACCESSIBILITY_SERVICE` | Services + User Opt-In | Optional local DNS VPN (`Quad9VpnService`) and Browser Guard (`BrowserGuardService`) |
| `BIND_QUICK_SETTINGS_TILE` | Service | Quick Settings tile (`GuardTileService`) |

---

## Beta Release Status & Known Limitations

- **Source-Code-Only Repository:** Because `app/src/main/assets/ai_model/` (`FUSION-5.3`) is excluded from public source releases, compiled builds without AI assets transition `AiPhishingStore` to `Status.UNAVAILABLE` (fail-open for non-blocklisted VPN DNS).
- **Best-Effort Accessibility Overlay:** `BrowserGuardService` relies on Android Accessibility events and browser view IDs; browser versions that hide the address bar from Accessibility still receive VPN/DNS filtering without a full-screen overlay.
- **DNS-Only VPN Scope & Edge Cases:**
  - Apps connecting via raw IPs, unlisted packages, or embedded DoH/DoQ over dynamic CDN IPs bypass DNS-only filtering.
  - Upstream DNS replies remaining `> 1400 B` after `stripAdditional` return `TC=1` (prompting TCP 53 retry), which `Quad9VpnService` resets with TCP RST because no TCP 53 proxy is implemented.
  - On API `< 29` (lacking `getConnectionOwnerUid`), messengers cannot use Offline-AI-only System DNS and are excluded unless Quad9 for messengers is enabled (without `TrustedMessengerDns` exemptions).
  - When a valid `dns-allowlist.txt` snapshot exists, allowlisted domains bypass AI checks in `BrowserDnsPolicy` and `BrowserGuardService` even when strict `browserAllowlist` mode is off; remote allowlists rely on system TLS and strict codec validation without remote cryptographic signatures or certificate pinning.
  - Only one Android VPN can run at a time, and Android Strict Private DNS conflicts with local DNS VPN routing.

---

## Repository Structure

```text
.
├── app/
│   ├── build.gradle.kts                 # uz.qalqon.security, SDK 26..36, Java 17 target, noCompress gz/bin/ort, R8 minify/shrink
│   ├── libs/relay.aar                   # Prebuilt gVisor relay for arm64-v8a & armeabi-v7a (see vpn-engine/)
│   ├── proguard-rules.pro               # Keep rules for AllowlistUpdateWorker, AI enums & ONNX Runtime JNI
│   └── src/
│       ├── debug/java/uz/qalqon/app/    # Debug-only diagnostics, profiler & menu UI
│       ├── main/
│       │   ├── AndroidManifest.xml
│       │   ├── assets/
│       │   │   └── vpn-licenses.txt     # Third-party licenses for the gVisor relay
│       │   ├── java/uz/qalqon/app/
│       │   │   ├── ai/                  # FUSION-5.3 ONNX Runtime classifier, encoders & offload store
│       │   │   ├── core/                # Prefs, History, DebugLog, LocalText, LegalContent
│       │   │   ├── security/            # BrowserGuardService, BrowserUrlPolicy, ShieldPolicy, PauseControl, etc.
│       │   │   ├── ui/                  # MainActivity, HomeUi, HistoryUi, SettingsUi, OnboardingUi, UiKit, etc.
│       │   │   ├── updates/             # ThreatUpdater, Allowlist*, AppAllowlist*
│       │   │   └── vpn/                 # Quad9VpnService, AdvancedTunnel, VpnRetryPolicy, PacketCodec, etc.
│       │   └── res/                     # Adaptive icons, strings, styles, accessibility & backup XML
│       ├── release/java/uz/qalqon/app/  # Compile-time no-op stubs excluding debug features
│       ├── test/java/uz/qalqon/app/     # JUnit 4 unit tests across ai, core, security, ui, updates, vpn
│       ├── testDebug/java/uz/qalqon/app/# Debug-variant unit tests
│       └── testRelease/java/uz/qalqon/app/ # ReleaseDebugExclusionTest
├── vpn-engine/                          # Go/gVisor relay source, tests & build-android.sh
├── gradle/wrapper/gradle-wrapper.properties # Gradle 8.13 config (requires JDK 21)
├── build.gradle.kts
├── settings.gradle.kts
├── gradle.properties
├── .gitignore
├── LICENSE                              # GNU General Public License v3.0 (verbatim)
├── THIRD_PARTY_NOTICES.md               # Dataset & dependency licenses/attributions
├── PRIVACY_POLICY.md
├── TERMS_OF_USE.md
├── SECURITY.md
├── CHANGELOG.md
└── README.md
```

---

## Documentation, License & Attributions

- [License (GNU GPL-3.0)](LICENSE)
- [Third-Party Notices & Data Attributions](THIRD_PARTY_NOTICES.md)
- [Privacy Policy](PRIVACY_POLICY.md)
- [Terms of Use](TERMS_OF_USE.md)
- [Security Policy](SECURITY.md)
- [Changelog](CHANGELOG.md)

**Copyright (C) 2026 Shoxjahon (`aex-3-14`)**

QALQON's application source code is licensed under the **GNU General Public License v3.0 (GPL-3.0)** (see [LICENSE](LICENSE)). Excluded compiled-release `ai_model/` FUSION-5.3 artifacts and third-party libraries remain governed by their own respective terms and licenses documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
