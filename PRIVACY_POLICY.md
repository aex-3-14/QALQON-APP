# QALQON Privacy Policy — Version 2.1

**Effective date:** 2 December 2026  
**Publisher:** Shoxjahon (`aex-3-14`)  
**Repository:** <https://github.com/aex-3-14/QALQON-app>

---

## 1. Scope and Core Approach

This Privacy Policy applies to the **QALQON** Android security application (`uz.qalqon.security`). QALQON checks installed applications and APK files, can monitor recognised Android installation screens when you explicitly grant permission, and offers optional Quad9-backed DNS protection plus a 100% on-device offline **FUSION-5.3** AI phishing shield.

All scanning, AI domain scoring, and protection decisions are performed locally on your device. QALQON:
- Does **not** require a user account or registration;
- Does **not** include any advertising, tracking, or analytics SDKs;
- Does **not** upload APK files, installed-app lists, chat messages, scan reports, unique file codes (SHA-256), or local security history to any QALQON-operated server or external AI service.

Certain optional features initiate limited network requests strictly as described in Sections 5 and 6 below.

---

## 2. Information Processed on Your Device

Depending on the permissions you grant and the features you choose to use, QALQON may read on-device:
- Installed app package names, labels, version metadata, and recorded installation source (`PackageManager` installer metadata);
- APK archives (including base and split APKs), file paths, file sizes, and modification timestamps;
- Unique digital file codes (SHA-256 fingerprints) computed locally by streaming the APK bytes;
- Android manifest permissions/services and bounded static DEX code indicators (`DexLite` bytecode invoke categories, without executing any app code);
- APK files saved in shared storage (only if you grant file access) or a single file explicitly selected by you via Android's file picker (`ACTION_OPEN_DOCUMENT`).

Apps installed from recognised official app stores (Google Play Store, Samsung Galaxy Store, Huawei AppGallery, Xiaomi GetApps, OPPO/HeyTap App Market, Vivo/iQOO V-Appstore, HONOR App Market, Palm Store, Meizu App Store, and Lenovo App Store) are checked using their unique digital file code (SHA-256) only. Apps from other sources may also undergo static permission and DEX code inspection.

You can also view and copy an app or APK file's unique digital code (SHA-256) locally so you can paste and check it manually on a trusted website of your choice. QALQON never transmits device file codes or APK files to external lookup services automatically.

QALQON stores the following app-private data locally on your device:
- Security event history (up to the most recent 100 events);
- Installed-app verdict metadata (up to 2,000 entries);
- Saved-APK scan metadata (up to 1,500 entries; APK bytes themselves are never copied into the store);
- Recent manual-scan summaries, cached installed-APK file codes and analysis results, preferences, protection status, and downloaded allowlists.

---

## 3. Built-In Offline Threat Databases & FUSION-5.3 AI Model

QALQON bundles two offline threat databases and a local **FUSION-5.3** AI phishing model inside official compiled app releases so checks work without an internet connection:
1. **`builtin_hashes.txt`** — 124,685 unique malicious APK SHA-256 hashes extracted and deduplicated from the **Droidware Android Malware Dataset (Version 2, 5 May 2026, DOI: `10.17632/x7sb4g2kkv.2`)** by Arvind Prasad and Sumit Kumar (Cybersecurity Lab, GLA University, <https://data.mendeley.com/datasets/x7sb4g2kkv/2>), licensed under **CC BY 4.0** (<https://creativecommons.org/licenses/by/4.0/>).
2. **`apk_hashes.jsonl.gz`** — compressed APK SHA-256 dataset courtesy of **abuse.ch MalwareBazaar** (<https://bazaar.abuse.ch>), provided in collaboration with Spamhaus Technology and used with permission in official QALQON app releases (subject to the abuse.ch Terms of Use; not CC0; not GPL-3.0; excluded from public source repositories).
3. **`ai_model/` (`FUSION-5.3`)** — an offline domain phishing classifier (`fusion5_3_compact_int8.ort` via ONNX Runtime 1.23.2) and companion feature/policy artifacts (`psl_rules.json.gz`, `brands.json`, `uzbekistan_brands_v5_3.yaml`, `markov_tables.bin`, `infra_taxonomy.json`, `infra_taxonomy_v5_3.json`, `onelink_allowlist_v5_3.json`, and prior tables). Used by **Website Protection** (when unrestricted or awaiting allowlist download), it evaluates only the normalized domain name in memory on-device (with an in-memory 4,096-entry LRU cache). URL paths and query parameters are never stored on disk or transmitted to any AI service.

The compressed `.gz` file is never extracted to disk; QALQON reads it in small chunks in memory (`GZIPInputStream`) into a compact sorted index. All hash comparisons and AI scoring run strictly on your device, and threat databases and the AI model are updated solely through QALQON app releases (not through an online hash feed or public hash repository).

---

## 4. Accessibility Installation & Browser Guard (`InstallGuardService`)

Only after reading a prominent in-app warning disclosure and optionally enabling **QALQON Installation Guard** in Android Accessibility Settings:
- QALQON listens for window events from recognised Android package-installer apps to read visible installer confirmation text, detect unverified-source installation prompts or system danger warnings, and attempt a best-effort Android Back action to dismiss them;
- For a limited set of supported web browsers only, QALQON reads the address bar to extract **only** the normalized main domain name (immediately discarding URL paths, query parameters, fragments, and credentials) and checks it locally in memory against the allowlist, local/Quad9/session blocklists, and the offline **FUSION-5.3** model to display a phishing warning overlay.

QALQON **never** inspects webpage content, messaging apps, reads conversations, logs keystrokes or passwords, or captures screenshots. Both installer screen text and browser hostnames are evaluated transiently in memory on-device and are never stored to disk or transmitted externally. You can disable Accessibility at any time in Android Settings.

---

## 5. Optional Quad9 DNS VPN (`Quad9VpnService`)

If you explicitly activate **Website Protection** and grant Android's VPN permission:
- Regular mode uses a local DNS filter for the selected browsers and messengers.
- If you confirm Advanced mode, QALQON also relays TCP and UDP traffic for these apps on your device. It checks connection ownership, protocols, ports and IP addresses. It forwards permitted traffic directly to the original destinations, without decrypting HTTPS or storing packet contents. Up to 4,096 IP addresses from filtered DNS replies are held in RAM for up to five minutes.
- When **Only approved websites** is enabled, unapproved domain queries are answered locally with `NXDOMAIN` without leaving your device;
- When unrestricted (or before the allowlist downloads) and **Offline AI phishing shield** is enabled, suspected phishing domains are evaluated and blocked locally by the **FUSION-5.3** model without leaving your device;
- For verified messengers, the default upstream is the physical network’s DNS resolver. For browsers and messengers opted into Quad9, permitted uncached DNS queries are forwarded over encrypted DNS-over-TLS (port 853) or encrypted DNS-over-HTTPS (port 443) to the independent **Quad9** resolver (`dns.quad9.net`) and cached temporarily in memory (up to 300 seconds, max 512 entries);
- If Android Strict Private DNS (custom hostname mode) is active, QALQON disables its DNS VPN and alerts you so websites continue loading.

Quad9 receives only the permitted DNS domain queries sent to it and standard connection metadata (such as your connecting IP address) governed by Quad9's own privacy policy: <https://quad9.net/privacy/policy/>. QALQON never sends APK files, full web payloads, or chat contents to Quad9.

---

## 6. GitHub Allowlist Downloads

QALQON downloads three plain-text lists over HTTPS from GitHub (`aex-3-14/QALQON-Allowlist`) when automatic updates are enabled or you tap **Update now**. Website Protection can also fetch missing lists on startup when automatic updates are enabled.

- `allowlist.txt` contains approved website domains for optional browser filtering.
- `browser-allowlist.txt` identifies additional browsers for the per-app VPN. The accessibility guard also requires Android to recognize new browsers as general web link handlers.
- `messenger-allowlist.txt` identifies additional messengers for the per-app VPN and individual Quad9 settings.

GitHub receives standard HTTPS request metadata (your IP address, requested URL, and `User-Agent: QALQON/<version>`). QALQON never sends installed app lists, APK bytes, scan findings, or file codes to GitHub. See GitHub's privacy statement: <https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement>.

---

## 7. Diagnostics, Data Retention & Your Controls

- **Diagnostics:** Release builds write rotating internal diagnostic files (up to 256 KiB + 1 rotated backup) in app-private storage containing timestamps, error stack traces, and aggregate policy counters. Release builds do **not** write denied website domains to disk, disable `logcat` debug output, and provide no in-app log viewer or export feature. Diagnostics are never transmitted off your device.
- **Your Controls:** You can disable any protection feature, pause protection, clear security history in-app, revoke Android permissions at any time, or clear app data / uninstall QALQON to permanently delete all app-private data.
- **Non-Affiliation:** QALQON is an independent open-source project and is not affiliated with, sponsored by, or endorsed by abuse.ch, Spamhaus Technology, Microsoft / ONNX Runtime, Quad9, or GitHub.

---

## 8. Contact

For privacy questions or reports, please open an issue on the official repository (<https://github.com/aex-3-14/QALQON-app>) without posting sensitive personal data.
