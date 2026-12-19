# QALQON (`uz.qalqon.security`, v1.0.8be Beta-Experimental)

> **Public Beta — Source-Code-Only Transparency Release (Not Buildable Out of the Box)**
>
> This repository is a **clean, source-code-only public beta release** published for security review and transparency. **It is NOT buildable or runnable with full runtime protection out of the box** because private datasets, model weights, internal build/verification scripts, and the Gradle wrapper binary are intentionally excluded:
> - **Excluded MalwareBazaar dataset:** `app/src/main/assets/apk_hashes.jsonl.gz` is omitted per abuse.ch MalwareBazaar distribution terms (distributed exclusively inside compiled QALQON releases).
> - **Excluded offline AI model (`FUSION-5.3`):** The entire `app/src/main/assets/ai_model/` directory (`fusion5_3_compact_int8.ort`, `markov_tables.bin`, `psl_rules.json.gz`, `brands.json`, `token_priors.json.gz`, `suffix_priors.json.gz`, `infra_taxonomy.json`, `infra_taxonomy_v5_3.json`, `onelink_allowlist_v5_3.json`, `uzbekistan_brands_v5_3.yaml`, `metadata.json`, `thresholds.json`, `local_blocklist.json.gz`) is private and omitted from the public repository.
> - **Excluded tooling & Gradle wrapper binary:** Internal verification scripts, ML/index tooling, and `gradle/wrapper/gradle-wrapper.jar` (along with wrapper scripts) are excluded.
> - **Included dataset:** `app/src/main/assets/builtin_hashes.txt` (**124,685** deduplicated SHA-256 hashes from Droidware V2, **CC BY 4.0**) is included.
> - **Local asset placement & build toolchain notes:** If assembling a private local build, `apk_hashes.jsonl.gz` would be placed at `app/src/main/assets/apk_hashes.jsonl.gz` and the FUSION-5.3 bundle under `app/src/main/assets/ai_model/`. The Gradle configuration targets **Java 17 bytecode** (`compileSdk = 36`, `targetSdk = 36`, `minSdk = 26`, ABIs `arm64-v8a` and `armeabi-v7a`), while **Gradle 8.13** (specified in `gradle/wrapper/gradle-wrapper.properties`, with `gradle-wrapper.jar` omitted) **requires JDK 21** to run.

**QALQON** is a single-module, Kotlin-based, privacy-first Android security utility designed to help everyday users—especially elderly users—avoid malicious APKs, risky unknown-source app installations, and phishing websites. QALQON runs with **zero user accounts, zero ads, and zero analytics/telemetry**, performs all APK inspection and AI phishing scoring **strictly on-device**, and supports **four languages**: Uzbek (Latin), Uzbek (Cyrillic), Russian, and English.

---

## How QALQON Works

### Architecture & Build-Type Separation

- **Single-Activity Native UI (`MainActivity.kt`):** Built programmatically with native Android Views—no custom `Application` subclass, no dependency-injection framework, no Jetpack Compose, and no WebViews.
- **Minimal Dependencies (`app/build.gradle.kts`):** `androidx.activity:activity:1.9.3`, `androidx.core:core:1.13.1`, `androidx.work:work-runtime-ktx:2.10.4`, `com.squareup.okhttp3:okhttp:4.12.0`, `com.microsoft.onnxruntime:onnxruntime-android:1.23.2` (with `onnxruntime:1.23.2` substituted for JVM unit tests and `junit:junit:4.13.2` in test scope).
- **Six-Package Layout (`app/src/main/java/uz/qalqon/app/`):**
  - `ui/` — `MainActivity`, `HomeUi`, `ScanUi`, `AppsUi`, `HistoryUi`, `SettingsUi`, `OnboardingUi`, `MainActions`, `ProtectionWindow`, `AppIcons`, `UiKit`, `ExternalDestination`, `SensitivityLabel`.
  - `core/` — `Prefs` (`qalqon_preferences`, `legal_version >= 5`), `History` / `HistoryEventPolicy` (100-event ring buffer, never records domain names), `DebugLog` (2 × 256 KiB rotating logs), `LocalText`, `LegalContent`, `Words`.
  - `updates/` — `ThreatStore`, `CompactHashIndex`, `HashFileCodec`, `ThreatUpdater`, `AllowlistUpdater`, `AppAllowlistUpdater`, `AllowlistCodec`, `AppAllowlistCodec`.
  - `security/` — `ScanEngine`, `DeviceScanner`, `SplitArchiveScanner`, `BinaryManifestParser`, `DexLite`, `HeuristicPolicy`, `OfficialAppStores`, `InstallGuardService`, `AccessibilityScopePolicy`, `SystemInstallerPolicy`, `InstallerScreenPolicy`, `BrowserUrlPolicy`, `BlockNotice`, `BrowserWarningNotice`, `ManualScanWorker`, `BackgroundScanJob` (`AppScanWorker`), `PostInstallQueue`, `PackageMonitor`, `PackageAddedReceiver`, `PackageRemovedReceiver`, `BootReceiver`, `PackageScanJob`, `PauseControl`, `ProtectionStatus`, `ShieldPolicy`, `ScanCache`, `AppVerdictStore`, `StoredApkStore`, `StorageApkCursor`, `ScanMemoryGuard`, `ScanProgressTracker`, `GuardTileService`, `Notifier`.
  - `vpn/` — `Quad9VpnService`, `AdvancedTunnel`, `BrowserFlowPolicy`, `VpnRetryPolicy`, `PacketCodec`, `TcpResetPacket`, `ResolverBypassRoutes`, `BrowserDnsPolicy`, `DomainSessionPolicy`, `BrowserPackages`, `MessengerPackages`, `ProtectedPackages`, `TrustedMessengerDns`, `Quad9Tls` (`Quad9TlsPool`), `Quad9Doh`, `Quad9Endpoints`, `SystemDnsResolver`, `DnsResponseCache`, `UnderlyingNetwork`, `PrivateDnsStatus`.
  - `ai/` — `AiPhishingStore`, `PhishingDomainClassifier`, `Fusion53Policy`, `DomainFeatureExtractor`, `InfraFeatureExtractor`, `BrandAndLureAnalyzer`, `Fusion2Encoders`, `MarkovBinaryIndex`, `PslParser`, `ModelJsonReader`, `PhishingModelTypes`.
- **Debug vs. Release Compile-Time Separation:** Debug-only tooling (`DebugMenuUi`, `DebugDiagnosticsRunner`, `AiReloadProfiler`) resides exclusively in `app/src/debug/` and `app/src/testDebug/`, while `app/src/release/` supplies compile-time no-op hooks (`DebugMenuBridge`, `DebugDiagnosticsHooks`, `AiReloadProfilerHooks`, `DebugLogVariant`, `VpnDenialLogger`) verified by `app/src/testRelease/java/uz/qalqon/app/ReleaseDebugExclusionTest.kt`. Release builds disable `logcat`, omit domain-name logging, and expose no log viewer/export UI.
- **Bounded Network Surface:** `android:usesCleartextTraffic="false"`, `android:allowBackup="false"`, and `data_extraction_rules.xml` disable cleartext HTTP and backups. QALQON uses Quad9 or physical-network system DNS and downloads two optional allowlists from `raw.githubusercontent.com/aex-3-14/QALQON-Allowlist`. Advanced mode also opens protected sockets directly to the destinations requested by selected apps.

---

### 1. Offline Threat Hash Index (`updates/`)

- **Dual Offline Datasets (`ThreatStore.kt`, `CompactHashIndex.kt`):**
  - `builtin_hashes.txt` (Droidware V2: `8,104,525` bytes, `124,685` SHA-256 lines, included).
  - `apk_hashes.jsonl.gz` (MalwareBazaar: `10,133` JSONL entries in compiled releases; excluded here). `ThreatStore.loadAssetIndex` gracefully falls back to `CompactHashIndex.EMPTY` when `apk_hashes.jsonl.gz` is absent.
- **Packed 32-Byte Binary-Search Arrays:** Hashes are streamed into flat, sorted, deduplicated `ByteArray` tables (32 bytes per raw SHA-256 digest, iterative 3-way introsort, `O(log N)` binary search, bounded at `64 MiB` / `2,000,000` hashes; ~`4.11 MiB` RAM combined in compiled releases). `ThreatStore.match` distinguishes `DROIDWARE`, `MALWAREBAZAAR`, or `BOTH`. Hashes update strictly via app releases (`BUNDLED_DB_REVISION = 101_20261127L`).

### 2. Multi-Stage Static APK & App Scanner (`security/`)

1. **Prechecks & Streaming SHA-256 (`ScanEngine.kt`, `SplitArchiveScanner.kt`):**
   - Reads EOCD and Central Directory before inflating archives to reject encrypted entries, overlapping local headers (Fifield-style zip bombs), entry floods (`2,000` outer / `10,000` inner entries, `64` embedded APKs), and compression ratios `> 100x` above `1 MB`. Caps default downloaded archive inspection at `150 MB` (`2 GB` if `scanLargeFiles` is enabled; `512 MB` / `2 GB` inflated).
   - Streams base and split APK bytes in `64 KiB` buffers (`ScanCache` caches SHA-256 for `7 days` and analysis for `24 hours`). Any `ThreatStore` match produces `Verdict.MALICIOUS` (`score = 100`) and overrides system/store trust.
2. **Official-Store Provenance Hardening (`OfficialAppStores.kt`):**
   - Recognizes 13 official store IDs (Play Store, Galaxy Store, AppGallery, Xiaomi/Mi, OPPO/HeyTap, Vivo/BBK, Honor, Palm Store, Meizu, Lenovo). A store is trusted only if currently installed with `FLAG_SYSTEM` or `FLAG_UPDATED_SYSTEM_APP`.
   - On API 30+, `getInstallSourceInfo` validates `initiatingPackageName` and `installingPackageName`, blocking `adb install -i` spoofing. Verified store/system installs undergo fast hash-only verification (`Verdict.UNKNOWN`). Unverified apps claiming official store IDs (`isUnverifiedStoreApp`) undergo full inspection and are flagged at least `SUSPICIOUS` (`score >= 75`, or `95` with SMS/Accessibility).
3. **Manifest & Bounded DEX Analysis (`BinaryManifestParser.kt`, `DexLite.kt`, `HeuristicPolicy.kt`):**
   - Parses AXML in memory (`2 MB` cap, `100k` strings, `20k` chunks) and walks `classes*.dex` `invoke-*` bytecode across 15 API categories (plus cross-DEX/cross-split BFS inherited calls and reflection against 11 sensitive targets) under strict caps (`30 MB` / `14 MB` low-RAM per DEX, `84 MB` / `30 MB` low-RAM total, `750 ms` per DEX, `3.5 s` / `1.8 s` low-RAM total, `12k` code items, `1M` instructions). Static heuristics emit `SUSPICIOUS` or `UNKNOWN`, never `MALICIOUS`.
4. **Storage, SAF, Post-Install & Shield State:**
   - `StorageApkCursor` scans shared storage (`MANAGE_EXTERNAL_STORAGE` API 30+ / `READ_EXTERNAL_STORAGE` API 26–29) with `NOFOLLOW_LINKS` (never follows symlinks), skipping `Android/`, `.thumbnails`, `.trash*`, depth `>= 12`, and hidden trees `> depth 4`, checkpointing via `AtomicFile` (`apk-storage-checkpoint.json`).
   - Single-file SAF scans (`content://`) stream through `SplitArchiveScanner` by default with no storage permission, using a bounded temporary cache copy (deleted immediately after inspection) only for encrypted-APK fallback or own-APK signature verification (`sha256` re-verified before `PackageManager.getPackageArchiveInfo`). Downloaded and SAF single APKs claiming `uz.qalqon.security` are verified against the pinned release signing certificate SHA-256 (`60700213be07130d5e2f11ec24ec5b6412d042724fbfef1266b85888fe4fba30`) strictly after `ThreatStore` malicious hash checks.
   - `ManualScanWorker` (`dataSync` FGS), `AppScanWorker` (12 h periodic), and `PostInstallScanWorker` (`PostInstallQueue` + `PackageMonitor` + `PackageAddedReceiver`/`PackageRemovedReceiver`) maintain verdicts and drive `ShieldPolicy` precedence: `RED` (malicious/high-risk) `>` `GRAY` (guard off/paused/no Accessibility) `>` `ORANGE` (pending/incomplete/stale DB) `>` `BLUE` (all clear with active guard).

### 3. Real-Time Accessibility Guard (`InstallGuardService.kt`)

- Configured with `isAccessibilityTool="false"` (`res/xml/guard_accessibility.xml`, defaulting to `typeWindowStateChanged|typeWindowContentChanged`) and gated behind a prominent in-app disclosure (`MainActivity.confirmAccessibilityDisclosure`).
- **Dynamic Scoping & Burst Coalescing (`AccessibilityScopePolicy.kt`):** Dynamically updates `serviceInfo` (`eventTypes` and `packageNames`) instead of listening globally across all apps: disables events (`eventTypes = 0`, non-empty self-package fallback) when inactive or paused; restricts monitoring during normal operation strictly to verified system installers plus installed, non-excluded supported browsers only while `Quad9VpnService` web protection is running; and temporarily widens scope (including `TYPE_WINDOWS_CHANGED`) only while a QALQON warning overlay is visible or an installer dismissal is in flight. Uses cached preferences and a zero-delay leading-edge + `150 ms` trailing-edge `BrowserContentThrottle` for rapid browser scroll bursts without throttling installer checks or window transitions.
- **Play Protect Non-Interference (Highest Priority):** Immediately suppresses QALQON overlays and exits on Play Protect packages/views/phrases (`com.android.vending`, `com.google.android.gms`, `playprotect`, `verifyapps`, `harmfulapp`, `"install anyway"`).
- **Installer Screen Dismissal:** `SystemInstallerPolicy` caches `MATCH_SYSTEM_ONLY` installers and their SHA-256 signing certificates for 5 minutes. `InstallerScreenPolicy` ignores uninstall/permission dialogs, excludes app-name nodes from `systemText` to prevent label spoofing, and dismisses risky sideloads via `GLOBAL_ACTION_BACK` (with `DismissTracker` and `BlockNotice` overlay / notification fallback).
- **Browser URL Bar Shield (`BrowserUrlPolicy.kt`, `BrowserWarningNotice.kt`):** Reads only recognized address-bar controls, including Firefox’s Compose display tags. A bounded search skips web content and edit fields. The guard checks the hostname locally and rechecks the active address bar if a Quad9 block arrives later. New browser packages must also handle general HTTPS links. Browser versions that hide the address bar from Android accessibility may receive VPN filtering without an overlay.

### 4. Optional local per-app VPN (`Quad9VpnService.kt`)

Select **Regular** or **Advanced** under **Web protection** on the Home screen on Android 10 or later. Regular is the default. Confirm the performance warning to opt in, and select **Regular** to switch back. The existing VPN permission, pause controls, app selection, exclusions and strict Private DNS conflict checks apply to both modes.

**Advanced** adds IPv4 and IPv6 default routes for the existing app selection. Android shares these routes across all selected apps. A local gVisor relay forwards TCP and UDP over protected sockets. Recognized browser flows to public addresses require a recent matching A or AAAA answer from QALQON. A bounded RAM cache holds 4,096 addresses for 1–300 seconds, subject to CNAME expiry. Browser connections to external ports 53 and 853 and selected additional resolver addresses are rejected. LAN destinations are exempt from the address check. Messengers and flows Android cannot attribute retain the existing DNS rules without the additional browser restrictions.

Browser caches may outlive the address cache. Pages may fail after a restart or network change. Shared IPs and unrecognized flows can still permit connections. The relay does not decrypt HTTPS. Advanced requires a selected supported browser. A relay initialization or I/O failure triggers a return to Regular if possible.

- **Building the relay** — The repository includes `app/libs/relay.aar` for `arm64-v8a` and `armeabi-v7a`. Gradle uses this file directly. To regenerate it (including the `1.0.7be` buffer-pooling and memory-limit updates and `1.0.8be` `CloseDestination` flow-teardown support in `vpn-engine/engine.go`), run `sh vpn-engine/build-android.sh` with Go 1.26.4+, JDK 21, `ANDROID_HOME` set to SDK 36 and `ANDROID_NDK_HOME` set to NDK r27d. The script runs `go test ./...` first. Use Gradle 8.13 with Android SDK 36 and Build Tools 35.0.0 to run `gradle :app:assembleDebug` or `gradle :app:testDebugUnitTest --tests 'uz.qalqon.app.vpn.*'`.
- **Always-On VPN & Bounded Retry (`AndroidManifest.xml`, `VpnRetryPolicy.kt`):** `Quad9VpnService` declares `SUPPORTS_ALWAYS_ON = true` so Android can bring up protection automatically after boot when Always-on VPN is enabled in system settings. Temporary offline/unreachable preflight failures use bounded retry backoff and wake up cleanly on connectivity changes rather than looping indefinitely.

- **Regular mode host routes:** Binds `10.88.0.2/32` (DNS `10.88.0.1/32`) and `fd88::2/128` (DNS `fd88::1/128`) without installing a default route (`0.0.0.0/0` or `::/0`). Applies `addAllowedApplication` only to installed supported browsers (`BrowserPackages`, 21), messengers (`MessengerPackages`, 27), and optional `AppAllowlistUpdater` entries (minus self and user exclusions).
- **Resolver Bypass Sinks & No TCP 53 Proxy:** Captures `/32` and `/128` sink routes for 16 public resolver IPs (Quad9, AdGuard, OpenDNS, NextDNS), returning stateless TCP RST / ICMP Port Unreachable. Google (`8.8.8.8`/`8.8.4.4`) and Cloudflare (`1.1.1.1`/`1.0.0.1`) are intentionally omitted so Telegram fallback DNS/DoH continues working. Canary domains (`use-application-dns.net`, `_dns.resolver.arpa`, `mask.icloud.com`, `mask-h2.icloud.com`) and TCP packets to virtual DNS `10.88.0.1`/`fd88::1` receive `NXDOMAIN` or TCP RST.
- **Upstream Transport & Messenger Routing:**
  - Browsers and opted-in messengers query **Quad9** (`dns.quad9.net`) via pooled TLS 1.2/1.3 DoT (`Quad9TlsPool`, port 853, system CA hostname verification, cold-start and stale-socket handshake coalescing) with HTTP/2 DoH fallback (`Quad9Doh`, port 443, `OkHttp`). Runtime Quad9 failure fails closed (`SERVFAIL`), never falling back to plaintext ISP DNS, and local policy or Quad9 blocks return RFC 2308 cacheable `NXDOMAIN` responses with a `60 s` SOA TTL (`PacketCodec.nxdomain`).
  - Identified messenger UIDs on API 29+ default to Offline AI and physical-network System DNS (`SystemDnsResolver`, UDP 53 with TCP 53 retry on `TC=1`). Only the built-in `TrustedMessengerDns` table can grant service host exemptions.
  - Upstream sockets bind via `physicalNetwork.bindSocket` and `vpn.protect` (`UnderlyingNetwork.kt`), failing closed if both fail.
  - Android Strict Private DNS (`PrivateDnsStatus.kt`) triggers fail-open VPN shutdown and alerts the user.
- **VPN app categories** — `browser-allowlist.txt` and `messenger-allowlist.txt` have independent snapshots, ETags, validation, and retry clocks. Built-in roles take precedence. A new name in both feeds receives browser protection. Keys are trimmed and case-insensitive. Android calls retain the installed package spelling. **App exclusions** shows both categories and **Quad9 for messengers** shows messengers only. Sync preserves exclusions and individual choices, including when an app temporarily disappears.
- **Remote Allowlists (`AllowlistUpdater.kt`, `AppAllowlistUpdater.kt`):** Sync every 12 hours over HTTPS (`HttpsURLConnection`, `Proxy.NO_PROXY`, no redirects, ETag `If-None-Match`, `AtomicFile`, strict syntax validation) from `raw.githubusercontent.com/aex-3-14/QALQON-Allowlist`. Integrity relies on system TLS and strict codec parsing (no remote cryptographic signatures or certificate pinning).

### 5. Offline FUSION-5.3 AI Phishing Shield (`ai/`)

- **5-Tensor ONNX Pipeline (`PhishingDomainClassifier.kt`, `Fusion53Policy.kt`):** Evaluates normalized FQDNs (defang, IDN/Punycode, NFKD skeleton, transliteration, leetspeak + ICANN/Private PSL split via `PslParser`) through `fusion5_3_compact_int8.ort` on ONNX Runtime (`1.23.2`): `structure` (`Float32[1, 141]`), `text` (`Float32[1, 65536]`), `body_text` (`Float32[1, 32768]`), `char_ids` (`Int64[1, 80]`), and `infra_features` (`Float32[1, 22]` via `InfraFeatureExtractor` with `infra_features[1]` synced from `infra_taxonomy_v5_3.json`), using memory-mapped `QMK1` `markov_tables.bin` and policy/brand profiles (`brands.json`, `uzbekistan_brands_v5_3.yaml`, `onelink_allowlist_v5_3.json`). `fusion5_3_compact_int8.ort` is packaged uncompressed (`androidResources.noCompress` includes `"gz"`, `"bin"`, and `"ort"` in `app/build.gradle.kts`) so `AiPhishingStore.openMappedBundledAsset` can map it read-only via `FileChannel.map` directly into `OrtSession` alongside 3-lane parallel feature-table initialization.
- **Integrity, Lifecycle & Sensitivity Profiles (`AiPhishingStore.kt`, `SensitivityLabel.kt`):** Verifies `fusion5_3_compact_int8.ort` byte length and constant-time SHA-256 against `metadata.json` and runs warmup inference on demand (`lazyLoad = true`), reusing a cached read-only `MappedByteBuffer` per asset and skipping duplicate SHA-256 and warmup checks on subsequent mapped reloads once verified. On the TUN reader thread, `BrowserDnsPolicy.decide()` calls `quickCheckDns(..., inferOnMiss = false)` so uncached eligible DNS misses hand off cleanly to `packetWorkers` for blocking ONNX scoring before forwarding upstream (bounded 2-workspace zero-copy direct `OnnxTensor` pool). Automatically offloads heavy weights after `360 s` idle, `30 s` after screen-off (`SCREEN_OFF_OFFLOAD_MS`, cancelled immediately if the screen wakes up), `MainActivity.onStop` (when VPN is off), VPN stop, or memory trim while keeping the `4,096`-entry LRU cache intact.
- **Thresholds & Fail-Open Safety:** Exposes three UI profiles (`Minimal` = `0.8774`, `Balanced` = `0.8200`, `Strict` = `0.7729`; VPN DNS queries are floored at `VPN_EXTREME_THRESHOLD = 0.76`). Missing or corrupt AI assets transition `AiPhishingStore` to sticky `Status.UNAVAILABLE` (fail-open for non-blocklisted VPN DNS).

### 6. Anti-Tapjacking, Pause & Controls (`ui/`, `core/`)

- `ProtectionWindow.kt` enables `window.setHideOverlayWindows(true)` (API 31+), `filterTouchesWhenObscured = true`, and `ObscuredTouchFilter` to cancel obscured gestures even if an overlay disappears before `ACTION_UP`.
- `PauseControl.kt` pauses scanning, `Quad9VpnService`, and `InstallGuardService` for `5`, `10`, or `15` minutes and restores protection via `AlarmManager` (`ResumeReceiver`) or reboot (`BootReceiver`).

---

## Permissions Overview

| Permission | Scope | Verified Usage in Source |
|---|---|---|
| `HIDE_OVERLAY_WINDOWS` | Manifest (API 31+) | `Window.setHideOverlayWindows(true)` in `ProtectionWindow.kt` to mitigate tapjacking |
| `INTERNET` / `ACCESS_NETWORK_STATE` | Manifest | Quad9 DoT/DoH, physical System DNS, GitHub allowlist fetches, network/Private DNS detection |
| `QUERY_ALL_PACKAGES` | Manifest | App inventory, install source provenance, system installer verification, UID-to-messenger attribution, browser/messenger discovery |
| `REQUEST_DELETE_PACKAGES` | Manifest | Launches system uninstall confirmation (`ACTION_UNINSTALL_PACKAGE`) in `AppsUi.kt` |
| `FOREGROUND_SERVICE` (`+ SPECIAL_USE`, `DATA_SYNC`) | Manifest | FGS promotion for `Quad9VpnService` (`specialUse`) and `ManualScanWorker` (`dataSync`) |
| `POST_NOTIFICATIONS` | Manifest + Runtime (API 33+) | Status, threat alerts, AI block notices, unofficial-update warnings, pause state, scan progress |
| `MANAGE_EXTERNAL_STORAGE` / `READ_EXTERNAL_STORAGE` (≤ 32) | Manifest + Optional Grant | Optional shared-storage APK scanning (`StorageApkCursor`); installed-app & SAF scans work without it |
| `RECEIVE_BOOT_COMPLETED` | Manifest | `BootReceiver` restores schedules/pause state and reconciles changed packages after reboot |
| `BIND_VPN_SERVICE` / `BIND_ACCESSIBILITY_SERVICE` | Services + User Opt-In | Optional local DNS VPN (`Quad9VpnService`) and Install/Browser Guard (`InstallGuardService`) |
| `BIND_QUICK_SETTINGS_TILE` / `BIND_JOB_SERVICE` | Services | Quick Settings tile (`GuardTileService`) and legacy `PackageScanJob` compatibility shim |

---

## Beta Release Status & Known Limitations

- **Source-Code-Only Repository:** Because `apk_hashes.jsonl.gz` (MalwareBazaar) and `app/src/main/assets/ai_model/` (`FUSION-5.3`) are excluded, this public repository cannot be compiled/run as a complete release out of the box. In compiled builds where AI assets are absent, `AiPhishingStore` fails open (`Status.UNAVAILABLE`).
- **Static Screening Only:** Offline hash lookup and bounded manifest/DEX inspection cannot detect purely server-side payloads fetched at runtime; absence of a hash match is not proof of safety.
- **Best-Effort Accessibility Guard:** `InstallGuardService` relies on Android Accessibility events and OEM installer/browser view IDs; rapid user taps or OEM-customized installers can bypass dismissal, and Android retains final install authority.
- **DNS-Only VPN Scope & Edge Cases:**
  - Apps connecting via raw IPs, unlisted packages, or embedded DoH/DoQ over dynamic CDN IPs bypass DNS-only filtering.
  - Upstream DNS replies remaining `> 1400 B` after `stripAdditional` return `TC=1` (prompting TCP 53 retry), which `Quad9VpnService` resets with TCP RST because no TCP 53 proxy is implemented.
  - On API `< 29` (lacking `getConnectionOwnerUid`), messengers cannot use Offline-AI-only System DNS and are excluded unless Quad9 for messengers is enabled (without `TrustedMessengerDns` exemptions).
  - When a valid `dns-allowlist.txt` snapshot exists, allowlisted domains bypass AI checks in `BrowserDnsPolicy` and `InstallGuardService` even when strict `browserAllowlist` mode is off; remote allowlists rely on system TLS and strict codec validation without remote cryptographic signatures or certificate pinning.
  - Only one Android VPN can run at a time, and Android Strict Private DNS conflicts with local DNS VPN routing.
- **Unverified Items in Static Source Review:** Internal neural architecture/training provenance of `fusion5_3_compact_int8.ort` (beyond file metadata/schemas), physical multi-OEM runtime latency/Accessibility view-ID compatibility (MIUI, OneUI, ColorOS, etc.), and live availability/governance of external Quad9 and GitHub allowlist endpoints cannot be verified from source alone.

---

## Repository Structure

```text
.
├── app/
│   ├── build.gradle.kts                 # uz.qalqon.security, SDK 26..36, Java 17 target, noCompress gz/bin/ort, R8 minify/shrink
│   ├── libs/relay.aar                   # Prebuilt gVisor relay for arm64-v8a & armeabi-v7a (see vpn-engine/)
│   ├── proguard-rules.pro               # Keep rules for WorkManager workers, enums & ONNX Runtime JNI
│   └── src/
│       ├── debug/java/uz/qalqon/app/    # Debug-only diagnostics, profiler & menu UI
│       ├── main/
│       │   ├── AndroidManifest.xml
│       │   ├── assets/
│       │   │   ├── builtin_hashes.txt   # Droidware V2 malicious SHA-256 list (124,685 hashes, sorted, CC BY 4.0)
│       │   │   └── vpn-licenses.txt     # Third-party licenses for the gVisor relay
│       │   ├── java/uz/qalqon/app/
│       │   │   ├── ai/                  # FUSION-5.3 ONNX Runtime classifier, encoders & offload store
│       │   │   ├── core/                # Prefs, History, DebugLog, Words, LocalText, LegalContent
│       │   │   ├── security/            # ScanEngine, DeviceScanner, DexLite, InstallGuardService, etc.
│       │   │   ├── ui/                  # MainActivity, UiKit, AppIcons, SettingsUi, etc.
│       │   │   ├── updates/             # CompactHashIndex, ThreatStore, ThreatUpdater, Allowlist*
│       │   │   └── vpn/                 # Quad9VpnService, AdvancedTunnel, VpnRetryPolicy, PacketCodec, etc.
│       │   └── res/                     # Adaptive icons, strings, styles, accessibility & backup XML
│       ├── release/java/uz/qalqon/app/  # Compile-time no-op stubs excluding debug features
│       ├── test/java/uz/qalqon/app/     # JUnit 4 unit tests across ai, core, security, ui, updates, vpn
│       ├── testDebug/java/uz/qalqon/app/# Debug-variant unit tests
│       └── testRelease/java/uz/qalqon/app/ # ReleaseDebugExclusionTest
├── vpn-engine/                          # Go/gVisor relay source, tests & build-android.sh
├── gradle/wrapper/gradle-wrapper.properties # Gradle 8.13 config (requires JDK 21; wrapper JAR omitted)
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

QALQON's application source code is licensed under the **GNU General Public License v3.0 (GPL-3.0)** (see [LICENSE](LICENSE)). Included `app/src/main/assets/builtin_hashes.txt` (Droidware V2) is licensed under **CC BY 4.0**; excluded compiled-release datasets (`apk_hashes.jsonl.gz` from abuse.ch MalwareBazaar and `ai_model/` FUSION-5.3 artifacts) and third-party libraries remain governed by their own respective terms and licenses documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
