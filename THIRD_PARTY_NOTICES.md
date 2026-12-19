# Third-Party Notices and Data Attributions

QALQON's application source code is licensed under the **GNU General Public License v3.0 (GPL-3.0)** (see [LICENSE](LICENSE)). Third-party datasets, services, and libraries incorporated into or used by QALQON remain subject to their respective terms and licenses listed below.

---

## 1. Threat Intelligence Data

### MalwareBazaar (abuse.ch) — Bundled in Compiled App Releases Only

> Malware hash data courtesy of abuse.ch MalwareBazaar (https://bazaar.abuse.ch), provided in collaboration with Spamhaus Technology. Used with permission.

- **Terms:** The MalwareBazaar dataset remains subject to the **abuse.ch Terms of Use**. It is **not** licensed as CC0 and is **not** covered by QALQON's GPL-3.0 license.
- **Distribution restriction:** Per abuse.ch MalwareBazaar's distribution policy, `apk_hashes.jsonl.gz` is included strictly inside official compiled QALQON app releases and is **excluded** from this public GitHub source repository (and is not distributed as a standalone public hash list).

### Droidware Android Malware Dataset (Version 2)

- **Title:** Droidware Android Malware Dataset (Version 2)
- **Published:** 5 May 2026
- **DOI:** `10.17632/x7sb4g2kkv.2`
- **Source:** <https://data.mendeley.com/datasets/x7sb4g2kkv/2>
- **Contributors:** Arvind Prasad, Sumit Kumar (Cybersecurity Lab, GLA University)
- **License:** Creative Commons Attribution 4.0 International (**CC BY 4.0**) — <https://creativecommons.org/licenses/by/4.0/>
- **Description:** Droidware contains 265,423 Android app instances (140,722 benign and 124,701 malicious) collected up to 2026, each uniquely identified by its SHA-256 hash and represented by 68 features extracted from function call graphs, permission metadata, and Java source code with binary labels (`0` = benign, `1` = malicious).
- **Usage & Changes Made:** `app/src/main/assets/builtin_hashes.txt` contains 124,685 unique SHA-256 hashes extracted and deduplicated from the 124,701 malicious-labeled app instances in Droidware Version 2. This dataset file remains governed by CC BY 4.0 (not GPL-3.0).

---

## 2. Offline AI Phishing Model (`FUSION-5.3`) — Compiled App Releases Only

Compiled QALQON app releases bundle the offline **FUSION-5.3** (`fusion5_3_compact_int8`) domain phishing detection model (`app/src/main/assets/ai_model/fusion5_3_compact_int8.ort`, `markov_tables.bin`, `psl_rules.json.gz`, `infra_taxonomy.json`, `infra_taxonomy_v5_3.json`, `onelink_allowlist_v5_3.json`, `uzbekistan_brands_v5_3.yaml`, and companion feature artifacts). All `app/src/main/assets/ai_model/` artifacts are **bundled in compiled releases only and intentionally excluded from this public source-only GitHub beta repository**, and are not covered by GPL-3.0. In compiled releases, all inference runs 100% locally on-device using only normalized domain strings. The following datasets and open-source specifications were used to train or package its runtime tables:

- **PhiUSIIL Phishing URL Dataset** — Arvind Prasad & Shalini Chandra, UCI Machine Learning Repository. Licensed under Creative Commons Attribution 4.0 International (**CC BY 4.0**) — <https://creativecommons.org/licenses/by/4.0/>. Only normalized domain hostnames were used during training.
- **Phishing.Database ACTIVE** — Mitchell Krog, Nissar Chababy, and Phishing.Database Contributors (<https://github.com/Phishing-Database/Phishing.Database>), **MIT License**:
  > MIT License
  >
  > Copyright (c) 2018-2025 Mitchell Krog - github.com/mitchellkrogza
  >
  > Copyright (c) 2018-2025 Nissar Chababy - github.com/funilrys
  >
  > Copyright (c) 2018-2025 Phishing.Database Contributors - github.com/Phishing-Database
  >
  > Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
  >
  > The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
  >
  > THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
- **Majestic Million** — Majestic-12 Ltd (<https://downloads.majestic.com/majestic_million.csv>). Licensed under Creative Commons Attribution 3.0 Unported (**CC BY 3.0**) — <https://creativecommons.org/licenses/by/3.0/>.
- **Chrome UX Report (CrUX) Top Origins** — Google LLC, CSV snapshot via `zakird/crux-top-lists` (<https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/current.csv.gz>). Licensed under Creative Commons Attribution 4.0 International (**CC BY 4.0**) — <https://creativecommons.org/licenses/by/4.0/>.
- **CERT Polska Warning List** — NASK / CSIRT NASK (<https://hole.cert.pl/domains/v2/domains.json>). Used under the CERT Polska Data Usage Policy.
- **anudeepND/whitelist** — anudeepND (<https://github.com/anudeepND/whitelist>), **MIT License**.
- **v2fly/domain-list-community** — v2fly Contributors (<https://github.com/v2fly/domain-list-community>), **MIT License**.
- **Mozilla Public Suffix List** (`psl_rules.json.gz` in compiled releases) — Mozilla Foundation & Public Suffix List Contributors (<https://publicsuffix.org/list/public_suffix_list.dat>). Licensed under **Mozilla Public License 2.0 (MPL-2.0)** — <https://www.mozilla.org/en-US/MPL/2.0/>. Both ICANN and PRIVATE sections are packaged offline for suffix boundary parsing.

---

## 3. Acknowledgments & External Services

- **APK Qo‘riqchi:** Special thanks to APK Qo‘riqchi for inspiring the Accessibility-based installation cancellation concept.
- **Quad9 DNS (<https://quad9.net>):** Independent encrypted DNS resolver (`dns.quad9.net`) used only when the user enables optional Website Protection. Subject to Quad9's Privacy Policy (<https://quad9.net/privacy/policy/>).
- **GitHub Raw Content (<https://github.com/aex-3-14/QALQON-Allowlist>):** Hosts the optional approved-website and supported-app allowlists fetched over HTTPS.
- **Non-Affiliation:** QALQON is an independent open-source project and is not affiliated with, sponsored by, or endorsed by abuse.ch, Spamhaus Technology, GLA University, Microsoft / ONNX Runtime, Mozilla, Google, Majestic, NASK / CERT Polska, Phishing.Database contributors, Quad9, or GitHub.

---

## 4. Open-Source Libraries & Build Tooling

The following libraries are declared in `app/build.gradle.kts` and compiled into the Android application:
- **Advanced VPN relay** (`app/libs/relay.aar`) uses the SagerNet fork of gVisor, Google B-tree and Go mobile bindings. [Bundled licenses](app/src/main/assets/vpn-licenses.txt) accompany the library. Exact versions are pinned in `vpn-engine/go.mod`.
- **AndroidX Activity** (`androidx.activity:activity:1.9.3`) — Apache License 2.0
- **AndroidX Core** (`androidx.core:core:1.13.1`) — Apache License 2.0
- **AndroidX WorkManager** (`androidx.work:work-runtime-ktx:2.10.4`) — Apache License 2.0
- **OkHttp** (`com.squareup.okhttp3:okhttp:4.12.0`, Square, Inc., including Okio) — Apache License 2.0
- **Kotlin Standard Library** (`2.0.21`) — Apache License 2.0
- **ONNX Runtime Android** (`com.microsoft.onnxruntime:onnxruntime-android:1.23.2`; JVM unit tests substitute `com.microsoft.onnxruntime:onnxruntime:1.23.2`), Copyright (c) Microsoft Corporation — **MIT License**:
  > MIT License
  >
  > Copyright (c) Microsoft Corporation
  >
  > Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
  >
  > The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
  >
  > THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

### Test & Build-Time Dependencies (Not Distributed in Compiled App Releases)
- **JUnit 4** (`junit:junit:4.13.2`, `testImplementation` scope only) — Eclipse Public License 1.0 (EPL-1.0)
- **Android Gradle Plugin** (`com.android.application:8.13.2`, build-time plugin) — Apache License 2.0
- **Kotlin Android Gradle Plugin** (`org.jetbrains.kotlin.android:2.0.21`, build-time plugin) — Apache License 2.0
