# QALQON Terms of Use (User Agreement) — Version 3.0

**Effective date:** 24 December 2026  
**Publisher:** Shoxjahon (`aex-3-14`)  
**Repository:** <https://github.com/aex-3-14/QALQON-app>

---

## 1. Acceptance and Purpose

By tapping **Agree and continue** in QALQON (or by using the application), you agree to these Terms of Use and acknowledge the [Privacy Policy](PRIVACY_POLICY.md), [Third-Party Notices](THIRD_PARTY_NOTICES.md), and the applicable open-source software license ([LICENSE](LICENSE), GNU General Public License v3.0). If you do not agree, do not use the application.

QALQON is an assistive Android phishing-protection utility providing an offline **FUSION-5.3** AI phishing shield, optional Quad9-backed per-app DNS filtering (with an opt-in local TCP/UDP relay), and an optional Accessibility warning overlay for supported browser address bars. It is **not** a complete security suite, a general-purpose VPN, or an absolute guarantee of device safety.

---

## 2. How Protection Works and Its Limitations

- **Offline AI Phishing Shield (`FUSION-5.3`):** The bundled ONNX Runtime **FUSION-5.3** model evaluates normalized domain names locally for Website Protection. Its predictions are probabilistic assistive assessments—false positives on legitimate domains or missed novel phishing sites can occur.
- **Browser Address-Bar Guard:** The optional Accessibility browser guard (`BrowserGuardService`) is best-effort and operates only when both Android Accessibility access (granted after reviewing the prominent warning disclosure) and Website Protection are active. Browser versions that hide the address bar from Accessibility still receive VPN/DNS filtering without an overlay.

---

## 3. Optional Permissions

You voluntarily control whether to grant Accessibility access, VPN permission, notifications, and battery settings. You may revoke any permission at any time in Android Settings.

---

## 4. DNS VPN and Third-Party Services

Regular mode filters DNS for selected apps. Browsers and opted-in messengers use **Quad9** (`dns.quad9.net`) over encrypted DoT/DoH, optionally filtering against the locally stored approved-domain allowlist downloaded from GitHub (`aex-3-14/QALQON-Allowlist`).

- Custom DNS and direct IP connections can bypass Regular mode.
- Advanced mode is optional. It relays TCP and UDP for selected apps on your device and checks recognized browser connections against recent DNS answers. It may slow down your phone, use more battery, or interrupt legitimate connections. Shared IP addresses and unidentified connections limit coverage.
- If Android Strict Private DNS (`hostname` mode) is enabled, QALQON disables its VPN so websites continue to load.
- Only one Android VPN can run at a time.

QALQON is not affiliated with, sponsored by, or endorsed by Microsoft / ONNX Runtime, Quad9, or GitHub.

---

## 5. User Responsibilities

Use QALQON only on devices you are authorized to configure and in compliance with applicable law. Review warnings carefully before interacting with unfamiliar websites.

---

## 6. Software License (GPL-3.0) and Third-Party Terms

- **Application Code:** QALQON's source code is free software licensed under the **GNU General Public License v3.0 (GPL-3.0)** (<https://www.gnu.org/licenses/gpl-3.0.html>), Copyright (C) 2026 Shoxjahon (`aex-3-14`). See [LICENSE](LICENSE).
- **Offline AI Phishing Model (`FUSION-5.3`) & Libraries:** The bundled **FUSION-5.3** training/runtime datasets (PhiUSIIL CC BY 4.0, Phishing.Database ACTIVE MIT, Majestic Million CC BY 3.0, Chrome UX Report CC BY 4.0, CERT Polska, Mozilla Public Suffix List MPL-2.0), the gVisor VPN relay (`app/libs/relay.aar`), and ONNX Runtime Android (MIT License) remain subject to their respective licenses and terms listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

## 7. Disclaimer of Warranty and Limitation of Liability

TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW, QALQON IS PROVIDED **"AS IS"** AND **"AS AVAILABLE"**, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED. NOTHING IN THESE TERMS EXCLUDES OR LIMITS RIGHTS THAT CANNOT LAWFULLY BE EXCLUDED UNDER MANDATORY CONSUMER PROTECTION LAWS.
