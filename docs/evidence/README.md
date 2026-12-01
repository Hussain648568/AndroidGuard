# Live Evaluation Evidence Index

This directory preserves the empirical dossiers and per-host CSV evaluations collected during FYP-I without cherry-picking. Every artifact is labeled with the exact rules version under which it was generated.

## Directory Layout

| Subdirectory | Rules Version | Contents |
|---|---|---|
| `pre_v1.2/` | Pre-`v1.2-rules-frozen` | Early prototype dossiers motivating `v1.2` fixes (`FileViewer`, `LeakBench`, `Yango` PDF exports). |
| `round1/` | `v1.2-rules-frozen` (`6c8efa4`) | Round-1 held-out CSV across 6 apps (`106` live hosts: `inDrive`, `NetMirror`, `LeakBench`, `Qibla Direction`, `File Viewer`, `Samsung Calendar`). These 6 apps became development/regression apps after Round 1 (`v1.3`). *(Individual Round-1 PDF files were kept on device; host rows and verdicts are preserved verbatim in the CSV.)* |
| `round2/` | `v1.3.1-rules-frozen` (`b373848`) | Round-2 held-out PDF dossiers + 50-host CSV across 3 fresh Play Store apps (`Golootlo`, `KFC Pakistan`, `Voice Recorder`), exported directly from the `v1.3.1-rules-frozen` build. |

## Artifacts Inventory

### Pre-`v1.2` Baseline Dossiers
- [`pre_v1.2/FileViewer_pre-v1.2_2026-11-28.pdf`](pre_v1.2/FileViewer_pre-v1.2_2026-11-28.pdf) — Demonstrated early false `HIGH` escalation from non-network `Intent.setAction` sinks and font CDNs.
- [`pre_v1.2/LeakBench_pre-v1.2_2026-11-29.pdf`](pre_v1.2/LeakBench_pre-v1.2_2026-11-29.pdf) — Controlled synthetic reference verification (5 endpoints: `webhook.site`, `example.com` cleartext leak, `graph.facebook.com`, `eu.i.posthog.com`, `fonts.gstatic.com`).
- [`pre_v1.2/Yango_pre-v1.2_2026-11-29.pdf`](pre_v1.2/Yango_pre-v1.2_2026-11-29.pdf) — Demonstrated umbrella-brand unverified ownership (`yango.com`) and generic `FileInputStream` propagation.

### Round 1 Held-Out Live Audit (`v1.2-rules-frozen` / `6c8efa4`)
- [`round1/round1_live_hosts_v1.2-rules-frozen_6c8efa4.csv`](round1/round1_live_hosts_v1.2-rules-frozen_6c8efa4.csv) — **106 live hosts** across `inDrive` (29), `NetMirror` (18), `Qibla` (27), `FileViewer` (26), `LeakBench` (5), `Calendar` (1):
  - **0 false HIGH** alerts across the 5 Play Store apps (`LeakBench` intentionally triggers reference `HIGH` alerts).
  - **41 / 41** tracker label precision (`89%` recall across the 5 Play Store apps; 5 missed SDK seeds fixed in `v1.3`).

### Round 2 Held-Out Live Audit (`v1.3.1-rules-frozen` / `b373848`)
- [`round2/round2_live_hosts_v1.3.1-rules-frozen_b373848.csv`](round2/round2_live_hosts_v1.3.1-rules-frozen_b373848.csv) — **50 live hosts** across `KFC Pakistan` (17), `Voice Recorder` (18), `Golootlo` (15):
- [`round2/Golootlo_v1.3.1-rules-frozen_b373848.pdf`](round2/Golootlo_v1.3.1-rules-frozen_b373848.pdf) — 15 servers, 5 trackers (including Microsoft Clarity `l.clarity.ms` at `278.0 KB` sent), **5 / 5** `*.golootlo.pk` correctly inferred first-party, 0 false `HIGH`; revealed `crashlyticsreports-pa.googleapis.com` suffix regression and `golootlo-prod.firebaseio.com` shared platform subdomain gap.
- [`round2/KFC_Pakistan_v1.3.1-rules-frozen_b373848.pdf`](round2/KFC_Pakistan_v1.3.1-rules-frozen_b373848.pdf) — 17 servers, 2 trackers, 10 Content/CDN, 5 unclassified (`mobile.kfcpakistan.com` missed two-token brand; `cdn-img-kfc.simx.au` high-upload note with `129.8 KB` sent vs `4.67 MB` recv; dev/mock APIs `jsonplaceholder.typicode.com`, `fakestoreapi.com`, `dummyapi.online`), 0 false `HIGH`.
- [`round2/Voice_Recorder_v1.3.1-rules-frozen_b373848.pdf`](round2/Voice_Recorder_v1.3.1-rules-frozen_b373848.pdf) — 18 servers, 9 trackers (AdMob, DoubleClick, Meta, Pangle `pangle.io`), 6 Content/CDN, 3 missed ByteDance Pangle sibling hosts (`tiktokpangle.us`, `pglstatp.com`, `byteoversea.com`), 0 false `HIGH`.
