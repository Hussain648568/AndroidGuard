# AndroidGuard Changelog

## v1.3.1-rules-frozen — Brand-Token Hardening & Round-2 Evaluation Freeze

- **Hardened Rule 6b (`ThreatMatcher` & `ThreatIntelligenceMatcher`):** First-party brand-token inference now triggers **only** when a domain's registrable label equals a distinctive package/app token ($\ge 5$ chars, excluding stoplists) OR equals the token plus/minus one controlled backend word (`app`, `apps`, `api`, `cdn`, `cloud`, `mobile`, `services`).
- **Adversarial & feed exclusions:** Explicitly blocked for suspicious/free TLDs (`xyz`, `top`, `tk`, `ml`, `ga`, `cf`, `gq`, `click`, etc.), dynamic DNS suffixes, exfiltration webhook bins, and any domain matched by URLhaus, EasyPrivacy, or Disconnect (`trackers` catalog).
- **Development app counts unchanged:** Re-verified across all 6 development apps (*inDrive*: 11 first-party, *Samsung Calendar*: 1 first-party, *NetMirror* / *Qibla* / *File Viewer* / *LeakBench*: 0 brand-token matches, 0 regressions).
- **No catalog seed or other rule changes:** Identical feeds to `v1.3`; frozen at tag `v1.3.1-rules-frozen` ahead of Round-2 live held-out testing.

## v1.3 — Post-Evaluation Rule & Reporting Refinement

- **Baseline frozen evaluation tag:** `v1.2-rules-frozen` (`6c8efa4`) remains untouched on git history.
- **Tooling-only commits prior to v1.3:** `82c75ee` (Tier-1 crash reason persistence, static-candidate CSV export, doc-URL filtering) and `7fe7e50` (shared Python/Kotlin `topTlds` parity test, `static_sources_by_category` JSON/PDF count).
- **Dataset shift notice:** The 6 Round-1 live apps (*inDrive*, *NetMirror*, *Qibla Direction*, *File Viewer*, *Samsung Calendar*, and *LeakBench*) are now treated as **development/regression apps**; they are no longer claimed as held-out evaluation apps after `v1.3`.

---

### Changes in `v1.3`

| Change | Reason | Rule / Artifact Scope |
|---|---|---|
| **Token-level tracker keyword matching (Rule 6a & 5)** | **Round-1 live finding:** Substring matching flagged `issuetracker.google.com` via `"tracker"` inside `"issuetracker"`. DNS labels are now split on `.`, `-`, and `_` and checked against exact tokens or controlled suffixes (`appmetrica`, `crashlytics`, `doubleclick`, `adservice`, `adserver`, `adsdk`). | `ThreatMatcher` / `ThreatIntelligenceMatcher` (`v1.3` rules) |
| **Brand-token first-party inference (Rule 6b)** | **Round-1 live finding:** Non-reverse-DNS packages missed own infrastructure (`sinet.startup.inDriver` → `*.indriverapp.com` / `indrive.com`, `com.samsung.android.calendar` → `vas.samsungapps.com`). Distinctive package/label tokens ($\ge 5$ chars, excluding stoplist) now infer `First-Party (Inferred)` **only after** tracker/EasyPrivacy feeds (`doubleclick.net`, `com.example.app` remain protected). | `ThreatMatcher` / `ThreatIntelligenceMatcher` (`v1.3` rules) |
| **Suppress `[CORRELATED RISK]` on generic files-only sources & soften dossier headline** | **Round-1 live finding:** *File Viewer* received 16 `[CORRELATED RISK]` tags from uncategorized `FileInputStream.read` (`"Device Files & Storage"`), even though reading local files is expected behavior and severity was `LOW`. Generic files-only sources no longer trigger `correlatedRisk` or `[CORRELATED RISK]`, and the Executive Summary notes *"Static code paths exist but sources are generic"* when no identified sensitive API source (`IMEI`, `GPS`, `Contacts`, `Account`, `Ad-ID`, `DB/Cursor`) exists. | `ThreatMatcher` / `ThreatIntelligenceMatcher` (`v1.3` rules), `DynamicAuditManager`, `ReportExporter` |
| **Catalog-driven SDK & public CDN seeds (with source comments)** | **Round-1 live finding:** Live runs surfaced real third-party attribution/ad-tech SDKs missed by Disconnect.me (`appsflyersdk.com` in *inDrive*, `adikteev.com` in *Qibla Direction*) and popular public JS/media CDNs (`code.jquery.com`, `cdnjs.cloudflare.com`, `unpkg.com`, `cdn.jsdelivr.net`, `jsdelivr.net`, `ssl-images-amazon.com`, `nflxso.net`). Seeds now live in `scripts/fetch_threat_datasets.py` → `threat_intelligence.json` / `.db` / Android assets with suffix-matched CDN lookup. | `fetch_threat_datasets.py`, `threat_intelligence.json` (`1.3.0`), `AuditPacketModels` (`v1.3` catalog) |
| **Rename `"Listed, owner unverified"` → `"Unclassified (owner unverified)"`** | **Round-1 live finding:** Clarify summary terminology consistently across UI/PDF dossiers, Python modules, tests, `README.md`, and LaTeX chapters without altering classification semantics. | `ReportExporter`, `README.md`, LaTeX docs (`v1.3` reporting) |
| **High-volume unclassified upload heuristic note** | **Round-1 live finding:** *inDrive* uploaded `410.7 KB` to `ingest.clairvoyance.cloud` against an ~`3–11 KB` peer median. Added a non-escalating dossier note (`"Unclassified, high upload volume: review manually"`) when an unclassified flow (`isOwnerUnverified`) uploads $\ge 100\text{ KB}$ and $\ge 5\times$ the median upload bytes of peer hosts in the session. **Thresholds ($\ge 100\text{ KB}$, $\ge 5\times$ median) are chosen heuristics, not a protocol standard.** Severity remains unchanged. | `ThreatMatcher` / `ThreatIntelligenceMatcher` helper, `ReportExporter` (`v1.3` dossier note) |

---

### Before (`v1.2-rules-frozen`) vs. After (`v1.3`) Across the 6 Development Apps

Replayed against the 106 live Round-1 observed hosts using each app's actual static context (`inDrive`: `DB/Cursor + Files`; `File Viewer`: `Files-only`; `LeakBench`: `GPS`; `NetMirror`/`Qibla`/`Calendar`: no identified sensitive network-sink taint):

| App (Live Hosts) | Trackers (Before → After) | Unclassified / Owner Unverified (Before → After) | First-Party Inferred (Before → After) | `[CORRELATED RISK]` Tags (Before → After) | High-Upload Unclassified Note (`v1.3`) |
|---|---:|---:|---:|---:|---|
| **inDrive** (`29`) | 7 → **10** *(+3 `appsflyersdk.com`)* | 18 → **4** *(-11 own backend, -3 AppsFlyer)* | 0 → **11** *(`indriverapp.com`, `indrive.com`)* | 7 → **10** *(DB source + trackers)* | `ingest.clairvoyance.cloud` (`410.7 KB`) |
| **NetMirror** (`18`) | 6 → **6** | 8 → **5** *(-3 CDNs: jQuery, Amazon, Netflix)* | 0 → **0** | 0 → **0** | None *(max `32.8 KB < 100 KB`)* |
| **Qibla Direction** (`27`) | 12 → **14** *(+2 `adikteev.com`)* | 2 → **0** | 0 → **0** | 0 → **0** | None |
| **File Viewer** (`26`) | 16 → **16** | 0 → **0** | 0 → **0** | 16 → **0** *(files-only suppressed)* | None |
| **Samsung Calendar** (`1`) | 0 → **0** | 1 → **0** | 0 → **1** *(`vas.samsungapps.com`)* | 0 → **0** | None |
| **LeakBench** (`5`, reference) | 2 → **2** | 0 → **0** | 0 → **0** | 3 → **3** *(`4/4` GPS/IMEI sources unchanged)* | None |
