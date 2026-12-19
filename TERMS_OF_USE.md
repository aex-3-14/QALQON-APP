# QALQON Terms of Use (User Agreement) — Version 2.1

**Effective date:** 2 December 2026  
**Publisher:** Shoxjahon (`aex-3-14`)  
**Repository:** <https://github.com/aex-3-14/QALQON-app>

---

## 1. Acceptance and Purpose

By tapping **Agree and continue** in QALQON (or by using the application), you agree to these Terms of Use and acknowledge the [Privacy Policy](PRIVACY_POLICY.md), [Third-Party Notices](THIRD_PARTY_NOTICES.md), and the applicable open-source software license ([LICENSE](LICENSE), GNU General Public License v3.0). If you do not agree, do not use the application.

QALQON is an assistive Android security utility providing local static APK inspection, installed-app monitoring, a best-effort Accessibility installation guard, an offline **FUSION-5.3** AI phishing shield, and optional Quad9-backed DNS filtering. It is **not** a complete antivirus suite, a general-purpose VPN, or an absolute guarantee of device security.

---

## 2. How Protection Works and Its Limitations

- **Offline Threat Databases:** QALQON compares APK unique digital file codes (SHA-256) against two built-in offline datasets: `builtin_hashes.txt` (derived from Droidware) and compressed `apk_hashes.jsonl.gz` (incorporating APK SHA-256 indicators courtesy of abuse.ch MalwareBazaar). Threat databases are updated exclusively through QALQON app releases.
- **Offline AI Phishing Shield (`FUSION-5.3`):** The bundled ONNX Runtime **FUSION-5.3** model evaluates normalized domain names locally for Website Protection. Its predictions are probabilistic assistive assessments—false positives on legitimate domains or missed novel phishing sites can occur.
- **Static Checks & Official Stores:** Installs from recognised official app stores are assessed by file code only; apps from other sources may undergo additional manifest permission and bounded DEX bytecode pattern checks. Official store provenance does not prove an app is safe, and no hash match does not prove an APK is harmless.
- **False Positives / Negatives:** Static heuristics may warn about legitimate software or miss novel threats. Some split APKs, oversized files (>180 MB for DEX inspection, >2 GB for hashing), or protected packages cannot be fully analysed.
- **Installation & Browser Guard:** The optional Accessibility installation and browser address-bar guard is best-effort and operates only when you explicitly grant Android Accessibility access after reviewing the prominent warning disclosure. Android controls final installation authority, and QALQON can only prompt Android's standard system confirmation dialog for app removal.

---

## 3. Optional Permissions

You voluntarily control whether to grant Accessibility access, VPN permission, notifications, optional shared-storage file access (to scan downloaded `.apk` files), and battery settings. You may revoke any permission at any time in Android Settings.

---

## 4. DNS VPN and Third-Party Services

Regular mode filters DNS for selected apps. Browsers and opted-in messengers use **Quad9** (`dns.quad9.net`) over encrypted DoT/DoH, optionally filtering against the locally stored approved-domain allowlist downloaded from GitHub (`aex-3-14/QALQON-Allowlist`).

- Custom DNS and direct IP connections can bypass Regular mode.
- Advanced mode is optional. It relays TCP and UDP for selected apps on your device and checks recognized browser connections against recent DNS answers. It may slow down your phone, use more battery or interrupt legitimate connections. Shared IP addresses and unidentified connections limit coverage.
- If Android Strict Private DNS (`hostname` mode) is enabled, QALQON disables its VPN so websites continue to load.
- Only one Android VPN can run at a time.
- QALQON can calculate and display a file's unique digital code (SHA-256) locally so you can manually check it on an external website of your choice; you are solely responsible for any manual external lookup you perform.

QALQON is not affiliated with, sponsored by, or endorsed by abuse.ch, Spamhaus Technology, Quad9, or GitHub.

---

## 5. User Responsibilities

Use QALQON only on devices and files you are authorised to inspect and in compliance with applicable law. Always review warnings carefully before uninstalling applications or deleting APK archives.

---

## 6. Software License (GPL-3.0) and Threat Data Terms

- **Application Code:** QALQON's source code is free software licensed under the **GNU General Public License v3.0 (GPL-3.0)** (<https://www.gnu.org/licenses/gpl-3.0.html>), Copyright (C) 2026 Shoxjahon (`aex-3-14`). See [LICENSE](LICENSE).
- **Droidware Dataset Terms (CC BY 4.0):** `app/src/main/assets/builtin_hashes.txt` contains 124,685 unique malicious SHA-256 hashes extracted and deduplicated from the **Droidware Android Malware Dataset (Version 2, 5 May 2026, DOI: `10.17632/x7sb4g2kkv.2`)** by Arvind Prasad and Sumit Kumar (Cybersecurity Lab, GLA University, <https://data.mendeley.com/datasets/x7sb4g2kkv/2>). That dataset file remains governed by **Creative Commons Attribution 4.0 International (CC BY 4.0)** (<https://creativecommons.org/licenses/by/4.0/>) and is not covered by GPL-3.0.
- **MalwareBazaar Threat Data Carve-Out:**  
  > Malware hash data courtesy of abuse.ch MalwareBazaar (https://bazaar.abuse.ch), provided in collaboration with Spamhaus Technology. Used with permission.  
  
  The MalwareBazaar dataset remains subject to the **abuse.ch Terms of Use**. It is **not** licensed as CC0, is **not** covered by GPL-3.0, and is distributed strictly inside official QALQON app releases rather than in any standalone public repository.
- **Offline AI Phishing Model (`FUSION-5.3`) & Libraries:** The bundled **FUSION-5.3** training/runtime datasets (PhiUSIIL CC BY 4.0, Phishing.Database ACTIVE MIT, Majestic Million CC BY 3.0, Chrome UX Report CC BY 4.0, CERT Polska, Mozilla Public Suffix List MPL-2.0) and ONNX Runtime Android (MIT License) remain subject to their respective licenses and terms listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- **Acknowledgments:** Special thanks to **APK Qo‘riqchi** for the installation cancellation idea.

---

## 7. Disclaimer of Warranty and Limitation of Liability

TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW, QALQON IS PROVIDED **"AS IS"** AND **"AS AVAILABLE"**, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED. NOTHING IN THESE TERMS EXCLUDES OR LIMITS RIGHTS THAT CANNOT LAWFULLY BE EXCLUDED UNDER MANDATORY CONSUMER PROTECTION LAWS.
