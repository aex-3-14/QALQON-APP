# QALQON Privacy Policy — Version 3.0

**Effective date:** 24 December 2026  
**Publisher:** Shoxjahon (`aex-3-14`)  
**Repository:** <https://github.com/aex-3-14/QALQON-app>

---

## 1. Scope and Core Approach

This Privacy Policy applies to the **QALQON** Android phishing-protection application (`uz.qalqon.security`). QALQON offers optional Quad9-backed per-app DNS protection, a 100% on-device offline **FUSION-5.3** AI phishing shield, and an optional Accessibility warning overlay for supported browser address bars.

All AI domain scoring and protection decisions are performed locally on your device. QALQON:
- Does **not** require a user account or registration;
- Does **not** include any advertising, tracking, or analytics SDKs;
- Does **not** upload chat messages, passwords, browsing history, or local event history to any QALQON-operated server or external AI service.

Certain optional features initiate limited network requests strictly as described in Sections 5 and 6 below.

---

## 2. Information Processed on Your Device

Depending on the permissions you grant and the features you choose to use, QALQON may read on-device:
- Installed package names, labels, browsable-intent flags, and Android UID mappings strictly to discover supported browsers and messengers and route their traffic correctly;
- Normalized domain hostnames queried through the local DNS VPN or displayed in supported browser address bars (URL paths, query parameters, fragments, and credentials are immediately discarded).

QALQON stores the following app-private data locally on your device:
- Protection event history (up to the most recent 100 events; never records denied domain names);
- Preferences, app exclusions, per-messenger Quad9 selections, and downloaded allowlists.

---

## 3. Built-In Offline FUSION-5.3 AI Model

Compiled QALQON app releases bundle the offline **FUSION-5.3** AI phishing model inside `app/src/main/assets/ai_model/` (`fusion5_3_compact_int8.ort` via ONNX Runtime 1.23.2, `psl_rules.json.gz`, `brands.json`, `uzbekistan_brands_v5_3.yaml`, `markov_tables.bin`, `infra_taxonomy.json`, `infra_taxonomy_v5_3.json`, `onelink_allowlist_v5_3.json`, and prior tables). Used by **Website Protection** (when unrestricted or awaiting allowlist download), it evaluates only the normalized domain name in memory on-device (with an in-memory 4,096-entry LRU cache). URL paths and query parameters are never stored on disk or transmitted to any AI service.

All AI scoring runs strictly on your device, and the AI model is updated solely through QALQON app releases.

---

## 4. Accessibility Browser Guard (`BrowserGuardService`)

Only after reading a prominent in-app warning disclosure and optionally enabling **QALQON Browser Guard** in Android Accessibility Settings:
- Strictly while **Website Protection** is active, QALQON reads the address bar of installed, non-excluded supported web browsers to extract **only** the normalized main domain name (immediately discarding URL paths, query parameters, fragments, and credentials) and checks it locally in memory against the allowlist, local/Quad9/session blocklists, and the offline **FUSION-5.3** model to display a phishing warning overlay.

QALQON **never** inspects webpage content, messaging apps, conversations, keystrokes, or passwords, and never captures screenshots. Extracted hostnames are evaluated transiently in memory on-device and are never stored to disk or transmitted externally. You can disable Accessibility at any time in Android Settings.

---

## 5. Optional Quad9 DNS VPN (`Quad9VpnService`)

If you explicitly activate **Website Protection** and grant Android's VPN permission:
- Regular mode uses a local DNS filter for the selected browsers and messengers.
- If you confirm Advanced mode, QALQON also relays TCP and UDP traffic for these apps on your device. It checks connection ownership, protocols, ports, and IP addresses. It forwards permitted traffic directly to the original destinations, without decrypting HTTPS or storing packet contents. Up to 4,096 IP addresses from filtered DNS replies are held in RAM for up to five minutes.
- When **Only approved websites** is enabled, unapproved domain queries are answered locally with `NXDOMAIN` without leaving your device;
- When unrestricted (or before the allowlist downloads) and **Offline AI phishing shield** is enabled, suspected phishing domains are evaluated and blocked locally by the **FUSION-5.3** model without leaving your device;
- For verified messengers, the default upstream is the physical network’s DNS resolver. For browsers and messengers opted into Quad9, permitted uncached DNS queries are forwarded over encrypted DNS-over-TLS (port 853) or encrypted DNS-over-HTTPS (port 443) to the independent **Quad9** resolver (`dns.quad9.net`) and cached temporarily in memory (up to 300 seconds, max 512 entries);
- If Android Strict Private DNS (custom hostname mode) is active, QALQON disables its DNS VPN and alerts you so websites continue loading.

Quad9 receives only the permitted DNS domain queries sent to it and standard connection metadata (such as your connecting IP address) governed by Quad9's own privacy policy: <https://quad9.net/privacy/policy/>. QALQON never sends full web payloads or chat contents to Quad9.

---

## 6. GitHub Allowlist Downloads

QALQON downloads three plain-text lists over HTTPS from GitHub (`aex-3-14/QALQON-Allowlist`) when automatic updates are enabled or you tap **Update now**. Website Protection can also fetch missing lists on startup when automatic updates are enabled.

- `allowlist.txt` contains approved website domains for optional browser filtering.
- `browser-allowlist.txt` identifies additional browsers for the per-app VPN. The Accessibility browser guard also requires Android to recognize new browsers as general web link handlers.
- `messenger-allowlist.txt` identifies additional messengers for the per-app VPN and individual Quad9 settings.

GitHub receives standard HTTPS request metadata (your IP address, requested URL, and `User-Agent: QALQON/<version>`). QALQON never sends installed app lists or browsing history to GitHub. See GitHub's privacy statement: <https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement>.

---

## 7. Diagnostics, Data Retention & Your Controls

- **Diagnostics:** Release builds write rotating internal diagnostic files (up to 256 KiB + 1 rotated backup) in app-private storage containing timestamps, error stack traces, and aggregate policy counters. Release builds do **not** write denied website domains to disk, disable `logcat` debug output, and provide no in-app log viewer or export feature. Diagnostics are never transmitted off your device.
- **Your Controls:** You can disable any protection feature, pause protection, clear history in-app, revoke Android permissions at any time, or clear app data / uninstall QALQON to permanently delete all app-private data.
- **Non-Affiliation:** QALQON is an independent open-source project and is not affiliated with, sponsored by, or endorsed by Microsoft / ONNX Runtime, Quad9, or GitHub.

---

## 8. Contact

For privacy questions or reports, please open an issue on the official repository (<https://github.com/aex-3-14/QALQON-app>) without posting sensitive personal data.
