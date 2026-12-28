# BI Antivirus Android — Physical-Device QA Execution Checklist (`UPD-01`, `UPD-02`, `UPD-11`, `UPD-13`, `UPD-14`, `UPD-21`, `UPD-22`)

**Target Build:** `android/app/build/outputs/apk/release/app-release.apk` (signed by `CN=BI Antivirus Enterprise`, SHA-256 signer `246a5726817e1afb96b3f107ca00e88a76636f62c3d50109ad9f0e1109641917`)  
**Rule:** Do not mark any item `PASS` based on emulator or unit tests alone. Every item below requires real physical-device evidence.

---

## UPD-01 — Google / Play & System App Classification
- **Steps:**
  1. Install release APK on a physical Android phone with Google Play Services and Play-installed apps (e.g., Google Pay, Kotak811, Amazon Shopping, Spotify).
  2. Open **App Security** and tap **Quick Smart Scan** (or **Scan Apps**).
  3. Inspect the classification, provenance badge, and signing certificate details for at least 5 Play-installed apps and 2 sideloaded APKs (if present).
- **Expected Result:**
  - Genuine Play-installed apps with valid non-debug release certificates classify `VERIFIED` (or `UNKNOWN` only if signing/installer evidence is absent — never `MALICIOUS`/`SUSPICIOUS` from SDK heuristics alone).
  - Any sideloaded/unverified APK without pinned/Play evidence stays `UNKNOWN` or `SUSPICIOUS` (never `VERIFIED`).
- **Evidence to Capture:** Screenshots of expanded threat/app cards showing `Provenance`, `Signing Certificate`, and `Classification`.
- **Criteria:** `PASS` if zero false `MALICIOUS`/`SUSPICIOUS` on genuine Play apps and zero false `VERIFIED` on unverified sideloads; `PARTIAL` if only subset tested; `FAIL` if genuine banking/Play app is flagged `MALICIOUS` or unverified sideload is `VERIFIED`.

## UPD-02 — Repeat Full Scan Under 15 Seconds
- **Steps:**
  1. On a physical phone with 60–100+ installed apps, run a **Cold Scan** (first scan after fresh install or `Clear Cache`) and time start-to-finish.
  2. Immediately run a **Warm Repeat Scan** without modifying any apps and time start-to-finish.
  3. Update or install 1 app, then run a third scan and verify that app is re-evaluated (cache miss for that package).
- **Expected Result:**
  - Cold scan completes cleanly with accurate progress and ETA.
  - Warm repeat scan finishes **< 15 seconds** on physical flash storage using metadata-validated digest reuse for `VERIFIED + CLEAN` apps.
  - Updated/new app is re-hashed and freshly scanned.
- **Evidence to Capture:** Recorded cold/warm/post-update elapsed times (seconds), installed app count, and screenshots/logcat (`AppScannerEngine`).
- **Criteria:** `PASS` if warm scan < 15s and updated app invalidates cache; `PARTIAL` if > 15s on very large app sets (>150 heavy apps) with working cache; `FAIL` if cache serves stale data after APK update or skips `UNKNOWN`/`SUSPICIOUS` apps.

## UPD-11 — OEM System / Pre-Installed App Identification
- **Steps:**
  1. Enable **Include System Apps** in **App Security** on a physical OEM phone (e.g., Xiaomi/MIUI/HyperOS, Samsung OneUI, Lenovo/ZUI, OnePlus/ColorOS).
  2. Scan and inspect pre-installed `/system` and `/product` apps (e.g., OEM Notes, Dialer, Gallery) and updated system apps (`FLAG_UPDATED_SYSTEM_APP`).
- **Expected Result:**
  - Genuine `/system` and `/product` OEM apps with `FLAG_SYSTEM`/`FLAG_UPDATED_SYSTEM_APP` and valid non-debug signatures classify `VERIFIED` with `showUninstallAction = false`.
- **Evidence to Capture:** Screenshots of 3+ OEM system apps showing partition path/provenance and `VERIFIED` status.
- **Criteria:** `PASS` if genuine OEM preloads classify `VERIFIED` with no false malware alerts; `PARTIAL` if tested on single OEM; `FAIL` if genuine OEM preload is flagged `MALICIOUS`/`SUSPICIOUS`.

## UPD-13 — Privacy Score Calibration
- **Steps:**
  1. Open **Privacy Audit** on the physical phone.
  2. Inspect **WhatsApp Business**, **Truecaller**, a **Game/Media** app, and overall **Privacy Health Score**.
  3. Revoke one sensitive permission (e.g., Location or Camera) in Android Settings, refresh **Privacy Audit**, and verify the score updates.
- **Expected Result:**
  - WhatsApp Business and Truecaller do **not** receive false `CRITICAL` solely from standard foreground permissions.
  - Revoked permissions are excluded from the app's risk score on refresh.
- **Evidence to Capture:** Screenshots before and after revoking a permission showing updated risk score and granted capabilities.
- **Criteria:** `PASS` if scores reflect actual granted permissions and no false `CRITICAL` occurs on WhatsApp Business/Truecaller; `FAIL` if ungranted permissions are counted or standard communication apps are marked `CRITICAL`.

## UPD-14 — Manage Permissions
- **Steps:**
  1. In **Privacy Audit**, tap **Manage Permissions** on any listed application card.
  2. Verify Android opens the exact **App Info** settings screen (`ACTION_APPLICATION_DETAILS_SETTINGS`) for that package.
- **Expected Result:**
  - Correct app's Android Settings page opens immediately without crash or wrong-app redirect.
- **Evidence to Capture:** Screen recording or before/after screenshots showing tapped app card and resulting Android App Info screen.
- **Criteria:** `PASS` if exact app's Android App Info opens; `FAIL` if wrong app opens, screen crashes, or no fallback message appears when Settings is unavailable.

## UPD-21 — DNS / Network Trust Classification
- **Steps:**
  1. Disconnect Wi-Fi and connect via **Mobile Data (SIM)** on Jio, Airtel, Vi, or BSNL.
  2. Open **Wi-Fi & Network Security**, tap Refresh, and record observed DNS servers and security level.
  3. Repeat on **Home/Office Wi-Fi** (WPA2/WPA3) and **Open Wi-Fi** (if safely available in lab).
- **Expected Result:**
  - BSNL primary Anycast recursive resolver (`61.1.1.1`) -> `ISP_CARRIER_DNS`.
  - CGNAT (`100.64.0.0/10`, `10.x`), Jio `2409:40d4::`, uncorroborated BSNL regionals (`61.0.x.x`, `218.248.112.49`), and unverified carrier/external cellular DNS -> `CAUTION` (never blindly `SECURE`).
  - Google `8.8.8.8` / Cloudflare `1.1.1.1` -> `TRUSTED_PUBLIC`.
- **Evidence to Capture:** Screenshots of **Wi-Fi & Network Security** on cellular SIM and Wi-Fi showing transport, DNS IPs, and findings.
- **Criteria:** `PASS` if live SIM DNS is accurately classified and unverified/CGNAT stays `CAUTION`; `FAIL` if unknown/CGNAT DNS is marked `SECURE` or crashes on IPv6.

## UPD-22 — Wi-Fi Details & Private DNS Shortcut
- **Steps:**
  1. Connect to a 2.4 GHz or 5 GHz Wi-Fi network (test both with Location permission denied and granted if applicable on OS version).
  2. Open **Wi-Fi & Network Security** and verify SSID and frequency band (`2.4 GHz` / `5 GHz`).
  3. When Private DNS is Off, tap **Enable Private DNS** and verify Android opens Network/Private DNS settings.
- **Expected Result:**
  - Real SSID and band are shown when OS allows; `"Hidden / Location Permission Required"` is shown when restricted — never fabricated.
  - **Enable Private DNS** opens Android Network Settings (or fallback Settings with guidance Toast).
- **Evidence to Capture:** Screenshots of Wi-Fi Security screen (showing real or restricted SSID/band) and resulting Android Settings screen.
- **Criteria:** `PASS` if real SSID/band match router and Private DNS shortcut opens Settings cleanly; `FAIL` if fabricated SSID/frequency appears or button crashes.
