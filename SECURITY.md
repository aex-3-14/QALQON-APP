# Security Policy

## Security Architecture & Guarantees

QALQON is designed around local-first processing, strict input bounds, and minimal privilege:

1. **Offline-First Malware Screening (`ScanEngine`, `CompactHashIndex`, `ThreatStore`):**
   - Installed apps and user-selected APKs are hashed locally via streaming SHA-256 without uploading file bytes or hashes to any server.
   - Bundled threat datasets (`builtin_hashes.txt` and `apk_hashes.jsonl.gz`) are verified for strict 64-character hexadecimal format and loaded into bounded, read-only sorted 32-byte `ByteArray` indexes (`MAX_STREAM_BYTES = 64 MiB`, `MAX_HASH_COUNT = 2,000,000`).
   - Static DEX inspection (`DexLite`) parses bytecode structures with strict bounds checking, section limits, instruction budgets, and wall-clock deadlines; no APK code is ever loaded or executed.
2. **Storage & Path Safety (`StoredApkStore`, `StorageApkCursor`):**
   - Shared-storage scanning skips symlinks (`Files.isSymbolicLink`), hidden directories, and `Android/` private data directories, and enforces canonical path prefix verification (`StoredApkStore.isSharedApk`) before displaying or deleting any APK file.
   - `PackageAddedReceiver` / `PackageScanJob` validate package name format before inspecting packages. `PackageScanJob` is `android:exported="false"`.
3. **Network & Transport Hardening (`Quad9Tls`, `Quad9Doh`, `AllowlistUpdater`, `AppAllowlistUpdater`):**
   - `android:usesCleartextTraffic="false"` and `android:allowBackup="false"` enforced in `AndroidManifest.xml`.
   - All remote allowlist fetches strictly require `https://`, disable redirects (`instanceFollowRedirects = false`), cap response body sizes, validate domain/package syntax (`AllowlistCodec`, `AppAllowlistCodec`), and replace local snapshots atomically (`AtomicFile`) only after validation passes.
   - DNS VPN traffic is restricted strictly to UDP/53 queries for explicitly supported browsers and messengers (`ProtectedPackages`), routed over hostname-verified TLS (`SNIHostName("dns.quad9.net")`, `endpointIdentificationAlgorithm = "HTTPS"`) or HTTP/2 DoH with `UnderlyingNetwork.protectedSocket` to prevent VPN routing loops and disallow plaintext DNS fallback.
4. **Release Privacy (`DebugLog`):**
   - Release builds disable `logcat` output, never record denied domain names on disk, and expose no log export UI.

## Known Scope & Non-Goals

- QALQON's Accessibility guard (`InstallGuardService`) is best-effort and cannot override OS-level `PackageInstaller` commits.
- QALQON's DNS-only VPN cannot intercept apps that hardcode raw IP addresses or embed custom encrypted DNS (DoH/DoQ) over non-standard CDN IPs.
- Static APK analysis (`DexLite` + `HeuristicPolicy`) cannot detect purely server-side malicious payloads fetched dynamically after install.

## Reporting a Vulnerability

If you discover a security issue in QALQON:
- Please open a private security advisory on GitHub (<https://github.com/aex-3-14/QALQON-app/security/advisories>) or contact the maintainer via the repository.
- Please do **not** publish exploitable details publicly before a fix is released.
- Include affected version, reproduction steps, and expected vs. actual behavior.
