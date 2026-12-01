# FYP-II Engineering Backlog (`AndroidGuard`)

The items below consolidate empirical findings from FYP-I Rounds 1 and 2 alongside Iterations 3–4 roadmap deliverables. Classification rules and catalog feeds remain frozen at `v1.3.1-rules-frozen` (`b373848`) for FYP-I sign-off; these items are scoped strictly for **FYP-II**.

---

## 1. Threat Intelligence & Classification Improvements (from Live Rounds 1–2)

1. **Expand Public Blocklists & Attribution/Ad-Tech Coverage**
   - **Evidence:** Voice Recorder (Round 2) contacted `api16-access-ttp.tiktokpangle.us`, `sf16-static.i18n-pglstatp.com`, and `mssdk-sg-bu.byteoversea.com` (ByteDance Pangle sibling infrastructure) while only `pangle.io` was in the seed catalog; NetMirror contacted unclassified `.top` / `.kim` streaming/ad hosts.
   - **Plan:** Integrate larger curated public lists (e.g., DuckDuckGo Tracker Radar + Disconnect `entities.json` ownership mappings, Hagezi / AdGuard mobile tracker lists) via `scripts/fetch_threat_datasets.py`.

2. **Fix `crashlyticsreports` Token Regression**
   - **Evidence:** Golootlo (Round 2) contacted `crashlyticsreports-pa.googleapis.com` (`Content / Cloud Service` instead of `Telemetry / Analytics`). In `v1.3`, replacing substring matching with controlled suffixes (`crashlytics`) stopped matching `"crashlyticsreports"`.
   - **Plan:** Add controlled prefix matching (`tok.startswith(("crashlytics", "appmetrica", ...))`) or map `crashlyticsreports-pa.googleapis.com` cleanly in the catalog without re-enabling unconstrained substring hits like `issuetracker`.

3. **Distinguish Session-Replay & Telemetry Risk Labels**
   - **Evidence:** Golootlo uploaded `278.0 KB` to Microsoft Clarity (`l.clarity.ms`) alongside `www.clarity.ms`. Session-replay SDKs pose higher UI/keystroke exposure than lightweight crash pings, yet both currently share the generic `Analytics` / `AD / TRACKER` badge.
   - **Plan:** Add a dedicated `"Session Replay"` category in the threat catalog with tailored plain-English explanations in the dossier.

4. **Refine High-Upload Unclassified Note Using Upload/Download Ratio**
   - **Evidence:** In KFC Pakistan (Round 2), `cdn-img-kfc.simx.au` triggered `"Unclassified, high upload volume: review manually"` because its TLS requests/headers totaled `129.8 KB` sent (>= `100 KB`), even though it downloaded `4.67 MB` of menu images (`sent / recv ≈ 0.027`). By contrast, telemetry/exfil collectors (`ingest.clairvoyance.cloud`: `410.7 KB` sent vs `63.3 KB` recv, ratio `≈ 6.5`; `l.clarity.ms`: `278.0 KB` sent vs `23.8 KB` recv, ratio `≈ 11.7`) are upload-heavy.
   - **Plan:** Factor upload-to-download ratio (e.g. require `bytesSent >= max(100 KB, 5x median)` **and** `bytesSent >= 0.5 * bytesReceived` or high ratio threshold) so image CDNs are not flagged alongside upload-dominant endpoints.

5. **Two-Token Brand & Shared-Platform Subdomain Ownership**
   - **Evidence:**
     - `mobile.kfcpakistan.com` in KFC Pakistan (`io.bramerz.kfc`) was not inferred first-party because `"kfc"` (`< 5` chars) + `"pakistan"` (from app label `"KFC Pakistan"`) span two tokens.
     - `golootlo-prod.firebaseio.com` in Golootlo sits on shared tenant platform `firebaseio.com` where prefix ownership (`<brand>-prod.firebaseio.com`) differs from standard registrable-domain inference.
   - **Plan:** Cross-verify multi-token developer domains via Play Store developer websites scraped in Iteration 3 rather than weakening token-length guards blindly, and label multi-tenant cloud hosts explicitly (`Firebase RTDB Tenant` / `Cloud Run Instance`).

---

## 2. Dynamic Capture, UX & Reporting Enhancements

6. **Full IPv6 Relay & Packet Inspection**
   - **Status in FYP-I:** Dual-stack IPv6 packets are currently routed into TUN (`fd00:1::2/128`, `::/0`) and blackholed so apps fall back cleanly to IPv4 TCP/TLS where SNI is inspected.
   - **FYP-II Plan:** Implement full IPv6 header parsing and protected IPv6 socket relay in `AndroidGuardVpnService` for IPv6-only networks.

7. **Live Session Duration & Zero-Endpoint Unified Dossiers**
   - **Evidence:** Offline apps with 0 external contacts during monitoring currently do not emit a standalone Unified PDF proof, and session length is not recorded.
   - **Plan:** Track `startMs → stopMs` monitoring duration in `DynamicAuditManager` and export valid `"0 External Servers Observed (Offline during audit window)"` Unified History + PDF reports.

---

## 3. FYP-II Iterations 3 & 4 Core Pipeline

8. **Iteration 3 — Automated Privacy Policy & Play Store DSS Scraping**
   - Headless scraper for Google Play Store **Data Safety Section (DSS)**, developer website domain (providing verified first-party domain signals), and privacy policy URLs; flag missing/broken privacy policies.

9. **Iteration 4 — LLM Policy-to-Behavior Compliance Mapping**
   - Map static/dynamic findings against scraped DSS disclosures and privacy policy statements to flag undeclared data harvesting, benchmarked against annotated compliance datasets.
