# 🛡️ AndroidGuard: On-Device Data Leakage Detection for Benign Android Applications

**Project Code:** F26-081-AndroidGuard  
**Degree:** BS Cyber Security  
**Institution:** FAST National University of Computer and Emerging Sciences (FAST-NUCES), Islamabad  
**Team Members:** Musab Ahmad & Muhammad Hussain  
**Milestone Status:** FYP-I Final Ready (`fyp1-final`, Rules Frozen at `v1.3.1-rules-frozen / b373848`)

---

## 1. Project Context & Scope

AndroidGuard is a non-root client-server mobile privacy auditing platform designed to inspect Play Store Android applications without APK tampering, root access, or TLS MITM certificates:

1. **Android Client (`android_app/`):** Built with Kotlin & Jetpack Compose. Enumerates installed user apps, computes streaming SHA-256 hashes, queues static scans against the backend, operates an isolated per-app local `VpnService`, correlates runtime destinations against static code paths, and exports A4 PDF dossiers.
2. **Analysis Server (`api/` + `fallback_analyzer/`):** FastAPI backend with an offline web UI (`/ui` and `/`), a single-tenant scan queue, Tier-1 FlowDroid precision taint analysis (`1800s` default `FLOWDROID_TIMEOUT_SECONDS`, configurable per scan in the Web UI), automatic Tier-2 Fallback analysis, persistent coverage metadata, and SHA-256 report caching.

### Core Guardrails
- **Detection Only:** Audits and reports data access and runtime traffic; does not block packets at the kernel level.
- **No Speculative Numeric Scores or Letter Grades:** Avoids arbitrary `0–10` / `A–F` heuristics in runtime dossiers; presents concrete protocol observations, threat feed matches, and verified static source-to-sink traces.
- **Strict Benchmark Hygiene:** Synthetic ground-truth assertions (`27 + 1`), development/regression checks (`6`), and held-out app rounds are tracked separately to prevent overfitting.

---

## 2. Four-Iteration Roadmap

| Iteration | Focus Area | Status | Key Deliverables |
| :---: | :--- | :---: | :--- |
| **Iteration 1** | **Static Analysis** | **Completed (FYP-I Mid)** | Dual-tier pipeline (FlowDroid 15 GB heap / `1800s` default timeout + zero-disk DEX/AXML & Smali Fallback), SuSi + Axplorer dead-code pruning, SHA-256 pre-check cache (`<0.5s`), persistent `tier1_outcome` (`success`, `timeout Ns`, `OOM`, `crash`), and `static_sources_by_category` counts. |
| **Iteration 2** | **Dynamic Network Auditing & Hybrid Correlation** | **Completed (FYP-I Final)** | Non-root `VpnService` (`addAllowedApplication`), QUIC `UDP:443` drop + IPv6 blackhole forcing IPv4 TCP fallback, DNS/TLS SNI/HTTP PII parsing, Disconnect.me + EasyPrivacy + URLhaus + DDNS/webhook + CDN/SDK catalog, reverse-DNS & hardened brand-token first-party inference, `correlatedRisk` source sensitivity (`HIGH`/`MEDIUM`/`LOW`), 1:1 metrics, unified A4 PDF dossiers, and server dashboard. |
| **Iteration 3** | **Policy Scraping** | **Planned (FYP-II Mid)** | Automated extraction of Google Play Store Data Safety Section (DSS), developer website domain, and external privacy policy URLs. See [`docs/BACKLOG_FYP2.md`](docs/BACKLOG_FYP2.md). |
| **Iteration 4** | **LLM Compliance Mapping** | **Planned (FYP-II Final)** | Cross-checking observed static/dynamic data flows against scraped DSS and privacy policy disclosures. See [`docs/BACKLOG_FYP2.md`](docs/BACKLOG_FYP2.md). |

---

## 3. Repository Structure

```text
FYP/
├── android_app/                    # Kotlin + Jetpack Compose Android client
│   ├── app/src/main/assets/        # Synced threat_intelligence.json catalog (version 1.3.0)
│   └── app/src/main/java/com/fyp/androidguard/
│       ├── MainActivity.kt         # UI, sequential static queue, PDF preview, About/Rules display
│       ├── network/                # Retrofit ApiClient + dynamic/ (PacketParser, ThreatIntelligenceMatcher)
│       ├── services/               # AnalysisService, AndroidGuardVpnService, DynamicAuditManager
│       └── utils/                  # CryptoUtils (SHA-256), ReportExporter (Separate Static & Unified PDFs)
├── api/
│   ├── main.py                     # FastAPI REST endpoints + status/scans/cache-delete API
│   ├── static/                     # Light-first offline server web UI (HTML/CSS/vanilla JS at / and /ui)
│   ├── coverage.py                 # Tier-1 failure, APK metadata, coverage flags, rules_version, source stats
│   └── tests/                      # 11 backend API, UI, and coverage tests
├── dynamic_auditor/
│   ├── first_party.py              # Shared reverse-DNS TLD helper (parity-tested vs Kotlin)
│   ├── packet_parser.py            # Python reference parser (DNS, TLS SNI, HTTP PII, raw sockets)
│   ├── threat_matcher.py           # Threat matcher (parity with ThreatIntelligenceMatcher.kt)
│   └── tests/                      # 23 parser, matcher, and parity unit tests
├── fallback_analyzer/              # Tier-2 in-memory DEX/AXML & Smali AST taint analyzer (18 unit tests)
├── scripts/
│   ├── fetch_threat_datasets.py    # Builds threat_intelligence.json / .db + syncs Android assets
│   ├── evaluate_ground_truth.py    # Split benchmark: (a) 27+1 synthetic cases & (b) 6 regression checks
│   └── evaluate_heldout.py         # Offline static-candidate CSV exporter & doc-URL filter
├── docs/
│   ├── BACKLOG_FYP2.md             # Round-1/Round-2 gaps and FYP-II roadmap
│   └── evidence/                   # Saved Round-1 CSV, Round-2 held-out PDFs/CSV, pre-v1.2 baselines
├── F26-081-AndroidGuard-Latex/     # Tracked FYP-I report LaTeX source & figures
├── CHANGELOG.md                    # Post-evaluation rule changes and 6-app before/after summary
└── requirements.txt                # Python runtime & test dependencies
```

---

## 4. Setup & Running on a Clean Machine

### Prerequisites
- **Python 3.10+** (tested on 3.10, 3.11, 3.12)
- **Java JDK 11+** (needed for Gradle/Android builds and FlowDroid Tier-1)
- **Android SDK** (`ANDROID_HOME` set, or `sdk.dir=...` configured in `android_app/local.properties`)

### Step 1: Clone & Install Python Dependencies
```powershell
git clone https://github.com/Hussain648568/AndroidGuard.git
cd AndroidGuard
python -m venv .venv
.venv\Scripts\activate          # Linux/macOS: source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
pip install -r fallback_analyzer/requirements.txt
```

*(Optional — only needed when running Tier-1 FlowDroid or Tier-2 CLI static scans on APKs locally):*
- Download/refresh the threat catalog with `python scripts/fetch_threat_datasets.py`. Note that `tests/` and `evaluate_ground_truth.py` automatically fall back to the tracked asset `android_app/app/src/main/assets/threat_intelligence.json` even when `datasets/` has not been populated locally.
- For full Tier-1/Tier-2 APK scanning (`api/main.py` / `fallback_analyzer`), ensure `datasets/SourcesAndSinks.txt`, `datasets/framework-map-25.txt`, `datasets/sdk-map-25.txt`, and `androguard` are available, and configure Android platform SDK path if FlowDroid is used.

### Step 2: Start the FastAPI Backend Server & Local Web UI
```powershell
uvicorn api.main:app --host 0.0.0.0 --port 8080
```
- **Local Web UI:** Open `http://127.0.0.1:8080/ui` (or `http://127.0.0.1:8080/`). Offline plain HTML/CSS/vanilla JS (light-first projector-readable theme with Dark/Light toggle):
  - **Status & Environment:** Live queue status, `rules_version`, `FLOWDROID_TIMEOUT_SECONDS`, saved Tier-1/Tier-2 counts, `runs/` disk path & usage, Python/Java availability.
  - **Upload & Progress:** Drag-and-drop or pick an `.apk` (`POST /api/v1/analyze`) with an optional **Tier 1 time limit** selector (`1800s` default / `600s` / `180s` / `60s` / custom `10–7200s`) to track Tier 1 / Tier 2 fallback / cache hit and final Tier-1 outcome (including scans launched from the phone).
  - **Saved Scans & Report Drawer:** Searchable table with app label/package, plain-English Tier-1 outcomes, coverage level, `"x of y"` sensitive source paths, `source -> sink` findings list, JSON download (`GET /api/v1/scans/{sha256}?download=1`), and confirmed cache deletion (`DELETE /api/v1/cache/{sha256}`).
- **Security Note (LAN-Only):** This server has **no authentication**. Run it only on a trusted local network / Wi-Fi, or bind locally (`--host 127.0.0.1`) with `adb reverse tcp:8080 tcp:8080`.
- **API Docs (Swagger):** Open `http://127.0.0.1:8080/docs`.
- **Optional Timeout Override:** Tier-1 FlowDroid defaults to `1800` seconds (30 minutes) via `FLOWDROID_TIMEOUT_SECONDS`. For quick demos, select `180 s` directly in the Web UI or set `$env:FLOWDROID_TIMEOUT_SECONDS="180"`.

### Step 3: Build & Install the Android APK
Create `android_app/local.properties` pointing to your Android SDK if not generated by Android Studio (e.g., `sdk.dir=C:\\Users\\<you>\\AppData\\Local\\Android\\Sdk`), then:
```powershell
cd android_app
./gradlew :app:assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```
*(If testing over USB against a local backend, forward port 8080: `adb reverse tcp:8080 tcp:8080`; otherwise configure your LAN IP in the app's **Server, Cache & About** settings dialog.)*

### Step 4: Run Live Monitor & Export a Privacy Dossier
1. Open **AndroidGuard** on the phone and optionally run a **Static Scan** first on the target app (or launch **Live Monitor** directly).
2. Tap **Live Monitor** on an app and grant Android's non-root VPN prompt (`VpnService`).
3. Interact with the target app for 1–2 minutes so it triggers API calls, images, and ad/analytics SDKs.
4. Return to **AndroidGuard**, tap **Stop Monitoring**, and inspect the live endpoint summary cards (`External Servers`, `Trackers`, `Unclassified (owner unverified)`, `Correlated Risks`).
5. Tap **View Unified PDF** to preview the generated A4 dossier (`AndroidGuard_<App>_Dossier.pdf`, stamped with `Rules Version`), or use **Share** / History cache cleanup as needed.

---

## 5. Running Tests & Ground-Truth Benchmark

```powershell
# 1. All Python unit & integration tests (52 tests)
python -m pytest fallback_analyzer/tests/ api/tests/ dynamic_auditor/tests/ -v

# 2. Split synthetic ground-truth (27+1) & real-app regression (6/6) benchmark
python scripts/evaluate_ground_truth.py

# 3. Android unit tests (9 domain tests in DynamicPacketParserTest + 1 boilerplate ExampleUnitTest)
cd android_app
./gradlew :app:testDebugUnitTest
```

---

## 6. Rules Version Policy

AndroidGuard freezes classification rules behind immutable annotated Git tags before live held-out device testing so precision/recall numbers remain auditable:

| Tag | Meaning | Evaluation Role |
|---|---|---|
| `v1.2-rules-frozen` | First frozen rule baseline (`6c8efa4`) | Used to run **Round-1** live held-out evaluation (`inDrive`, `NetMirror`, `Qibla`, `File Viewer`, `Samsung Calendar`, `LeakBench` — 106 hosts). |
| `v1.3` | Post-Round-1 rule & catalog refinement (`0eebcd1`) | Token-level keywords, brand-token first-party inference, files-only `correlatedRisk` fix, AppsFlyer/Adikteev/CDN seeds, `"Unclassified (owner unverified)"` rename, high-upload dossier note. Converted the 6 Round-1 apps into development/regression apps. |
| `v1.3.1-rules-frozen` | Hardened brand-token freeze (`b373848`) | Restricted brand-token inference to exact token or `token ± {app, apps, api, cdn, cloud, mobile, services}`, blocking free/suspicious TLDs, DDNS, webhook bins, and threat feeds. Evaluated live in **Round 2** (`Golootlo`, `KFC Pakistan`, `Voice Recorder` — 50 hosts). |
| `fyp1-final` | Final FYP-I freeze | Preserves `v1.3.1-rules-frozen` rule logic plus non-rule `rules_version` telemetry, server web dashboard, documentation, and `docs/evidence/`. |

Every report JSON and PDF dossier header embeds its exact `rules_version` (e.g., `v1.3.1-rules-frozen / b373848`). Rule changes after `v1.3.1-rules-frozen` are deferred to FYP-II ([`docs/BACKLOG_FYP2.md`](docs/BACKLOG_FYP2.md)).

---

## 7. Known Limitations

- **Tier-2 Static Heuristics & Coverage Blind Spots:** When Tier-1 FlowDroid times out or exhausts heap on large multi-dex APKs, Tier-2 uses structural regex proximity (Levels 1–3) over bytecode without full inter-procedural pointer aliasing. Static scanning also cannot inspect JS bytecode in React Native (`libhermes.so`), Dart AOT snapshots (`libflutter.so`), or runtime-loaded native/reflection code; empty static results on such apps mean *"coverage limited"*, not *"clean"*.
- **Per-Package (App-Level) Correlation:** Static privacy-source-to-network paths are linked per package rather than per socket call-stack; thus all confirmed tracker contacts of an app receive the same static source annotation. Generic file I/O (`"Device Files & Storage"`) no longer triggers `[CORRELATED RISK]`.
- **No TLS Payload Decryption:** Android 7+ Network Security Config and certificate pinning break MITM inspection without root. Correlated findings on HTTPS traffic prove co-occurrence of sensitive code paths and tracker communication, not payload contents.
- **Encrypted DNS / QUIC / IPv6 Handling:** Encrypted Client Hello (ECH) and custom in-app DNS-over-HTTPS (DoH) conceal hostnames. QUIC (`UDP:443`) is dropped and IPv6 (`fd00:1::2/128`, `::/0`) is blackholed inside TUN to force standard IPv4 `TCP:443` fallback; native IPv6-only inspection is deferred to FYP-II.
- **DNS Tunneling & High-Upload Thresholds:** Length cutoffs (label $>50$ or total QNAME $>100$ below RFC 1035 limits `63`/`253`) and unclassified upload outliers ($\ge 100\text{ KB}$ and $\ge 5\times$ peer median upload, currently not download-ratio weighted) are chosen empirical heuristics, not protocol standards.
- **Catalog & Brand-Token Coverage Gaps (Observed in Round 2):** Strict suffix-token matching missed `crashlyticsreports-pa.googleapis.com`; Disconnect.me lacked sibling ad-tech domains (`tiktokpangle.us`, `pglstatp.com`, `byteoversea.com`); shared tenant subdomains (`*.firebaseio.com`) and short two-token brand names (`io.bramerz.kfc` → `kfcpakistan.com`) conservatively stay `Unclassified (owner unverified)` until FYP-II Play Store developer website verification.
