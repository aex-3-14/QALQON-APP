# Changelog

## 1.0.6be (2026-12-14) — Beta-Experimental

- **Pinned Own-APK Signature Verification (`ScanEngine`, `OwnApkScanTest`):** Verified downloaded and SAF-selected single APKs claiming `uz.qalqon.security` against QALQON's pinned release signing certificate SHA-256 (`60700213be07130d5e2f11ec24ec5b6412d042724fbfef1266b85888fe4fba30`) via `PackageManager.getPackageArchiveInfo` (`GET_SIGNING_CERTIFICATES` / `GET_SIGNATURES`) rather than comparing against the currently installed app's signature. Malicious `ThreatStore` hash matches and encrypted-archive flags always take precedence, and SAF `content://` scans re-verify the bounded temporary file's SHA-256 before signature verification to prevent provider TOCTOU swaps.
- **RFC 2308 Cacheable DNS Blocks & Granular VPN Counters (`PacketCodec`, `Quad9VpnService`, `PacketCodecSecurityTest`):** Appended a 60-second RFC 2308 authority `SOA` record to `PacketCodec.nxdomain` responses (within the 1,400-byte UDP cap), converted Quad9-blocked replies to cacheable `NXDOMAIN` answers, and split VPN DNS diagnostic counters into per-reason local-policy (`aiBlocked`, `cnameBlocked`, `allowlistDenied`, `sessionBlocked`) and upstream (`quad9Blocked`, `upstreamError`, `upstreamBackoff`, `busy`) metrics.
- **DoT Pool Cold/Stale Handshake Coalescing (`Quad9Tls`, `Quad9TlsTest`):** Updated `Quad9TlsPool` to coalesce concurrent DNS queries during cold-start and stale-socket TLS handshakes before expanding the pool, required at least one completed exchange for `hasLiveConnection()`, and released slot reservations cleanly on failed client creation.
- **AI Model Idle Offload Timeout (`AiPhishingStore`):** Increased `DEFAULT_IDLE_OFFLOAD_MS` from `180 s` to `360 s` to reduce reload churn during active browsing while preserving the `30 s` screen-off offload.

## 1.0.5be (2026-12-13) — Beta-Experimental

- Added Firefox Compose address-bar detection, alternative browser toolbar IDs and a recheck for delayed Quad9 blocks.
- Split browser and messenger updates into independent feeds. Both VPN settings screens and the running VPN use the same deduplicated installed packages and categories.
- Preserved per-app Quad9 choices when switching the global setting and removed the 100-app limit on saved choices and exclusions.

## 1.0.4be (2026-12-13) — Beta-Experimental

- **Opt-In Advanced Per-App VPN Relay (`AdvancedTunnel`, `BrowserFlowPolicy`, `Quad9VpnService`, `vpn-engine/`):** Added experimental Android 10+ Advanced Web Protection mode using a local gVisor TCP/UDP relay (`app/libs/relay.aar`, built from `vpn-engine/`) over protected sockets. Enforces a bounded RAM DNS-answer flow allowlist (`BrowserFlowPolicy`, up to 4,096 addresses for 1–300 s, rejecting external port 53/853 and fallback resolver IPs for recognized browser UIDs while exempting LAN destinations and preserving messenger routing), with automatic fallback to Regular mode on relay failure, a Home screen `Regular`/`Advanced` chip selector under Web protection (`HomeUi`, `MainUiComponents`, `SettingsUi`, `MainActions`, `MainActivity`, `Prefs`), updated shield-lock icon (`UiKit`), and `BrowserFlowPolicyTest`.
- **Documentation & Legal Updates:** Updated `README.md`, `PRIVACY_POLICY.md`, `TERMS_OF_USE.md`, `THIRD_PARTY_NOTICES.md`, `LegalContent.kt`, `AndroidManifest.xml`, and bundled `app/src/main/assets/vpn-licenses.txt` to cover Advanced mode behavior, limitations, and relay third-party licenses.

## 1.0.3b (2026-12-13)

- **Fake-Encrypted APK Scanning (`RawApkZipReader`, `ApkManifestFallback`):** Added read-only manual ZIP parser `RawApkZipReader` (EOCD, Central Directory, and Local File Header parsing via positional `FileChannel` reads) to detect general-purpose bit 0 (`0x0001`) encryption flags across Central Directory entries and critical Local File Headers and decode Stored or raw Deflate (`Inflater(nowrap = true)`) `classes*.dex` payloads with `Inflater.end()` cleanup and ZIP-bomb size caps. Added `ApkManifestFallback` using `PackageManager.getPackageArchiveInfo` (`GET_PERMISSIONS` on API < 33 and `PackageInfoFlags` on API 33+) when standard ZIP manifest parsing hits encryption errors or `0x0001` flags.
- **Anti-Analysis Heuristics & Verdict Enforcement (`HeuristicPolicy`, `ScanEngine`, `SplitArchiveScanner`, `AppsUi`):** Added `HeuristicPolicy.assessAntiAnalysis`, `isEncryptionZipException`, and `hasDeceptiveDoubleExtension` (stripping Unicode bidi/invisible characters and matching deceptive `.<ext>.apk` filenames) to score fake-encrypted APKs (`+75` base penalty, `+20` deceptive double extension, `+25` combo penalty) and ensure encrypted `.apk` files always receive a scored threat verdict instead of `NOT_ANALYZED` / `Not scanned`, while keeping existing behavior for regular encrypted non-APK archives. Bumped `ScanCache` policy prefix to `v7` and added `EncryptedApkScanTest`.

## 1.0.2b (2026-12-12)

- **Alert Dialog Button Layout Fix (`MainUiComponents`):** Reserved measured vertical button-bar height on `AlertDialog` `buttonPanel` / `ScrollView` containers in `styleDialog` and applied explicit `91%` display-width dialog sizing to prevent action buttons from clipping or collapsing.

## 1.0.1b (2026-12-11)

- **Faster AI Model Loading & 30 s Screen-Off Offload:** Added `"ort"` to `androidResources.noCompress` in `app/build.gradle.kts` for uncompressed APK mapping via `AiPhishingStore.openMappedBundledAsset` and direct `ByteBuffer` `OrtSession` creation (`PhishingDomainClassifier`), 3-lane parallel session/feature-table initialization, faster buffered JSON/PSL/brand-prefix initialization (`ModelJsonReader`, `BrandAndLureAnalyzer`, `PslParser`, `DomainFeatureExtractor`), repeat-reload SHA-256/warmup skip once verified on mapped assets, and `30 s` delayed screen-off offload (`ScreenOffOffloadController`, `SCREEN_OFF_OFFLOAD_MS`) triggered via `Quad9VpnService` `ACTION_SCREEN_OFF` and cancelled on `ACTION_SCREEN_ON`. Added `ScreenOffOffloadControllerTest`.
- **Dynamic Scoped Accessibility Service (`InstallGuardService`, `AccessibilityScopePolicy`):** Removed default `typeWindowsChanged` from `res/xml/guard_accessibility.xml`; dynamically updated `serviceInfo` (`eventTypes` and `packageNames`) via `AccessibilityScopePolicy` so monitoring is disabled when off/paused (non-empty self-package scope), limited to verified system installers plus installed non-excluded supported browsers only while VPN web protection is active, and temporarily widened only while a warning overlay is shown or an installer dismissal is in flight. Added cached preferences, URL bar memoization, and zero-latency leading + `150 ms` trailing `BrowserContentThrottle`. Added `AccessibilityScopePolicyTest`.
- **UI & Store Performance Optimizations:** Added cached store reads and background allowlist preloads (`AppVerdictStore`, `ManualScanWorker`, `History`, `AllowlistUpdater`, `AppAllowlistUpdater`), deduplicated `Notifier.updateStatus()` rebuilds, cached theme/language/grant state and converted filters, detail toggles, and pagination to in-place/incremental updates (`MainActivity`, `AppsUi`, `ScanUi`, `HomeUi`, `HistoryUi`, `SettingsUi`, `OnboardingUi`, `MainUiComponents`), upgraded app icon caching (`AppIcons`), and removed per-draw allocations in `UiKit` (`DARK_PALETTE`/`LIGHT_PALETTE`, cached `ProgressRing` rect/label, precomputed `IconGeometry`).

## Unreleased / FUSION-2 Integration (2026-12-02)

- **Upgraded Offline AI Phishing Model to FUSION-2 (`.ort`):** Replaced the v3.0.0 (`hybrid_lgbm_hex_fusion_v3`) offline AI bundle with **FUSION-2** (`fusion2_charcnn_dualhead_oof`, `model_int8.ort` running on **ONNX Runtime Android 1.20.0**), complete with exact JVM ports of `v4_text` (65,536-bin), 141-feature structural/lexical/brand/multilingual pipeline (4-gram Markov + mainstream ICANN Markov + token priors), `body_text` (32,768-bin), and PSL-segmented `char_ids` (`[N, 80]`), calibrated thresholds (`strict_0.1pct_fpr`, `balanced_0.4pct_fpr`, `high_recall_1pct_fpr`), and thread-safe on-demand RAM offload/reload.
- **Standard Status Bar Mini Icon (`24dp`):** Resized `res/drawable/ic_shield.xml` from `48dp` to Android's standard `24dp × 24dp` monochrome notification/Quick Settings status-bar icon with `evenOdd` cutout checkmark.
- **Updated Licenses, Attributions & Descriptions:** Documented FUSION-2, ONNX Runtime 1.20.0 (MIT), and FUSION-2 dataset attributions (PhiUSIIL CC BY 4.0, Phishing.Database MIT, Majestic Million CC BY 3.0, Chrome UX Report CC BY 4.0, CERT Polska, Mozilla PSL MPL-2.0) across `THIRD_PARTY_NOTICES.md`, `LegalContent.kt` (all 4 languages), `README.md`, `PRIVACY_POLICY.md`, `TERMS_OF_USE.md`, and `GOOGLE_PLAY_SUBMISSION_GUIDE.md`.

## 1.0 (2026-11-27)

- **Dual Offline Threat Databases & Low-RAM Engine:** Replaced the weekly online MalwareBazaar SQLite/Ed25519 updater with a bundled compressed `apk_hashes.jsonl.gz` MalwareBazaar dataset (releases only) alongside `builtin_hashes.txt` (Droidware V2, CC BY 4.0). Added `CompactHashIndex` to stream `.gz` assets in 8 KiB chunks via `GZIPInputStream` into sorted 32-byte-per-hash `ByteArray` indexes (~1.53 MiB RAM per 50,000 hashes, `O(log N)` binary search), preloaded in the background before the first scan.
- **Faster Zero-Cooldown Installation Guard:** Optimized `InstallGuardService` and `InstallerScreenPolicy` to reject non-installer packages in nanoseconds before preference/IPC reads, abort traversal immediately on uninstall labels, remove slow regex overhead, use `event.source` root fallback when `rootInActiveWindow` is momentarily null, verify active window package before dismissal, offload history/diagnostic writes to a background executor, and always fire `GLOBAL_ACTION_BACK` with zero cooldown even while `BlockNotice` is visible (preventing rapid-tap bypasses).
- **Android 14–16 VPN Reconfigure & UI Stability Fixes:** Preserved foreground service state across `Quad9VpnService` `ACTION_RECONFIGURE` transitions from background allowlist updates to prevent `ForegroundServiceStartNotAllowedException`; fixed missing `"warning"` icon in Private DNS warning card; aligned paused status copy with actual Installation Guard pause behavior; preserved UI filter/search/consent state across configuration changes.
- **Dependency Cleanup:** Removed unused `androidx.room`, `kotlin-kapt`, and `tink-android` dependencies and `BuildConfig` threat-DB fields; enabled `isShrinkResources = true` and `noCompress += "gz"` for release builds.
- **Security & Privacy Hardening:** Fixed canonical path-prefix validation in `StoredApkStore.isSharedApk`, capped allowlist reads and required HTTPS in `AllowlistUpdater`/`AppAllowlistUpdater`, fixed AtomicLong CAS checks and worker `ThreadLocal` TLS cleanup in `Quad9VpnService`, stopped logging denied domain names to disk in release builds, added `ScanCache` pruning, guarded `AccessibilityNodeInfo.recycle()` for API 34+, removed stray pre-release archive, and set `PackageScanJob` `exported="false"`.
- **Google Play Readiness & Legal Polish:** Added a prominent in-app `AccessibilityService` disclosure dialog prior to opening Accessibility settings, polished `PRIVACY_POLICY.md`, `TERMS_OF_USE.md`, `THIRD_PARTY_NOTICES.md`, `LegalContent.kt` (full Droidware V2 CC BY 4.0 + MalwareBazaar attributions), and prepared complete Play Console declarations and store deliverables.
- **Elderly-Friendly Copy:** Replaced technical `SHA-256` / `hash` jargon across user-facing buttons, dialogs, and instructions with simple plain-language wording ("unique digital file code") in Uzbek Latin, Uzbek Cyrillic, Russian, and English.
- **Licensing & Attribution:** Application source code licensed under **GNU GPL-3.0**, preserving MalwareBazaar's required attribution and abuse.ch Terms of Use carve-out (excluded from public GitHub repo and not CC0/GPL-3.0) and Droidware V2's CC BY 4.0 attribution.

## 0.2.3-rc1 (source-only, unverified on Android)

- Replaced MalwareBazaar Auth-Key updater with keyless TweetFeed SHA-256 OSINT importer in indexed Room database; WorkManager 6-hour constrained update target and ETag handling.
- WorkManager 12-hour incremental installed-app scanner; optional shared APK inspection; improved scan progress and caution warnings.
- Centered Accessibility/scan alerts, native themed ripple buttons, vector chevrons, opaque transitions, notification state and direct VPN stop action.

## 0.2.2-rc1

- Swipe-like animated native menu transitions, elastic bottom navigation indicator, subtle press feedback, animated status shield; no Aa button.
- Faster repeated installed app scans via 24-hour cache keyed to APK metadata, scan depth, and indicator database version; in-place scan progress updates.
- Battery-aware periodic background installed-app scanning with initial deferred scan and switch in Advanced; scanned app count shown on Home.
- Hardened VPN stop from notification/in-app, explicit TUN closure and foreground cleanup, UI state broadcast.

## v0.2.1-rc1 (2026-11-17) — requested UI/guard/scanner/VPN fix pass

- Native screenshot-inspired UI, accurate permission/switch health, optional DNS state.
- Compact installer warning overlay and dismissal button, no full-screen BlockActivity.
- Genuine installed-app and optional shared-storage APK scan using local SHA-256 checks.
- VPN notification Stop action via receiver, as well as in-app Stop.

## 0.2.0-rc1 — source review candidate (2026-11-17)

- Added optional DNS-only Android VPN with system UDP/IPv4 DNS proxying to Quad9 via hostname-verified TLS.
- Added source-attributed offline malicious APK SHA-256 starter indicators.
- Moved `PACKAGE_ADDED` static scanning into `JobScheduler`.

## 0.1.0-beta

- First-run consent and four primary language choices; accessible native interface.
- Installation Accessibility guard, bypass and timed pause; Quick Settings tile, manual APK static scan, local event history.
