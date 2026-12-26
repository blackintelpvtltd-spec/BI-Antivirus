# Google Play Protect Investigation & Appeal Evidence — BI Antivirus Android

**Date:** 2026-12-26  
**Package:** `com.biantivirus.security`  
**Version:** `2.8.0` (`versionCode = 25`)  
**APK SHA-256:** `214d487f02244f3868d60744dc84db14b31a9148fe31dd83bb1f185df587e433`  
**Signer Certificate SHA-256:** `246a5726817e1afb96b3f107ca00e88a76636f62c3d50109ad9f0e1109641917`  
**Signer DN:** `CN=BI Antivirus Enterprise, OU=Black Intel Cyber Defense Platform, O=Black Intel Security, L=Austin, ST=Texas, C=US`

---

## 1. Confirmed Findings vs. Hypotheses

### Confirmed Findings (Observed in APK, Manifest & Source Code)
1. **Sideloaded / Non-Play Distribution + Enterprise Self-Signing:**
   - The APK is distributed via GitHub Releases and signed with an enterprise self-issued certificate (`246a5726817e1afb96b3f107ca00e88a76636f62c3d50109ad9f0e1109641917`) not enrolled in Google Play App Signing.
2. **High-Scrutiny Antivirus Permissions (`AndroidManifest.xml`):**
   - `android.permission.QUERY_ALL_PACKAGES` (required for on-demand installed app malware scanning)
   - `android.permission.REQUEST_DELETE_PACKAGES` (triggers system uninstall confirmation dialog only on user tap)
   - `android.permission.PACKAGE_USAGE_STATS` (optional, user-enabled Settings access for App Activity)
   - `android.permission.BIND_VPN_SERVICE` on `LocalWebVpnService` (strictly opt-in local DNS-only Web Shield, `exported="false"`)
   - Note: Zero `READ_SMS`, `RECEIVE_SMS`, `READ_CALL_LOG`, `READ_CONTACTS`, `MANAGE_EXTERNAL_STORAGE`, or Accessibility Service declarations exist.
3. **Static Bytecode Inspection (`dexlib2`) vs. Dynamic Code Loading:**
   - `DexBytecodeAnalyzer` uses `org.jf.dexlib2` **strictly as a read-only static disassembler** over APK/DEX byte streams.
   - **Zero** `DexClassLoader`, `PathClassLoader`, `InMemoryDexClassLoader`, or runtime code download/execution exists anywhere in the app.
4. **Network & Backup Hardening:**
   - `ThreatIntelSyncManager` uses HTTPS-only (`raw.githubusercontent.com`) and verifies `SHA256withECDSA` over canonical JSON before applying any signature or certificate allowlist update, with monotonic version rollback protection.
   - `android:allowBackup="false"`, `android:fullBackupContent="false"`, and `usesCleartextTraffic` is NOT enabled.

### Hypotheses (Require Physical Device Play Protect Telemetry / Google Review)
- Whether Google Play Protect's warning on a specific device is triggered primarily by unrecognized sideloaded developer signing key + `QUERY_ALL_PACKAGES`, or by the combination of `REQUEST_DELETE_PACKAGES` + `BIND_VPN_SERVICE` + bundled `dexlib2` / BouncyCastle libraries.

---

## 2. Google Play Protect False-Positive Review / Appeal Template

- **App Name:** BI Antivirus
- **Package Name:** `com.biantivirus.security`
- **Version Name / Code:** `2.8.0` / `25`
- **APK SHA-256:** `214d487f02244f3868d60744dc84db14b31a9148fe31dd83bb1f185df587e433`
- **Signing Certificate SHA-256:** `246a5726817e1afb96b3f107ca00e88a76636f62c3d50109ad9f0e1109641917`
- **Technical Justification:**
  - BI Antivirus is a transparent, zero-telemetry Android security scanner.
  - `QUERY_ALL_PACKAGES` and `REQUEST_DELETE_PACKAGES` are used solely for user-initiated installed application inspection and user-confirmed threat removal.
  - All threat intelligence updates are HTTPS-only and `SHA256withECDSA`-signed; no dynamic code loading (`DexClassLoader`) or background surveillance is present.
  - Source repository: `https://github.com/jitendersainik2006-ops/BI-Antivirus`
- **Disclosure:** Google Play Protect status is **NOT** claimed cleared until Google's review response or physical-device Play Protect verification confirms it.
