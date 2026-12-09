# Changelog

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
