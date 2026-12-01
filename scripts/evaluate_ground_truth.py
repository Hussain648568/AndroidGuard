#!/usr/bin/env python3
"""
AndroidGuard Iteration 2 - Controlled Ground-Truth Evaluation Benchmark
Strictly separates:
  (a) Synthetic Ground-Truth Cases (used for headline Precision / Recall / F1 / FPR, asserting exact classification + severity)
  (b) Real-App Regression Cases (tracked separately so headline metrics do not double-count regression tuning)
"""

import os
import sys
import tempfile
import zipfile

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from api.coverage import assess_static_coverage
from dynamic_auditor.packet_parser import ParsedPacket, ProtocolType
from dynamic_auditor.threat_matcher import (
    ThreatClassification,
    ThreatLevel,
    ThreatMatcher,
)


def make_packet(
    domain=None,
    dst_ip="93.184.216.34",
    dst_port=443,
    protocol=ProtocolType.TCP,
    dns_qtype=None,
    is_plaintext_http=False,
    detected_pii=None,
    is_raw_ip=False,
):
    return ParsedPacket(
        protocol=protocol,
        src_ip="10.0.0.2",
        dst_ip=dst_ip,
        src_port=45000,
        dst_port=dst_port,
        raw_length=256,
        payload_length=200,
        domain=domain,
        dns_qtype=dns_qtype,
        sni=domain if (protocol == ProtocolType.TCP and dst_port == 443 and domain) else None,
        http_host=domain if is_plaintext_http else None,
        is_plaintext_http=is_plaintext_http,
        detected_pii=detected_pii or [],
        is_raw_ip_connection=is_raw_ip,
    )


def _is_alert(classification: ThreatClassification, threat_level: ThreatLevel) -> bool:
    return (
        classification in {
            ThreatClassification.COMMERCIAL_TRACKER,
            ThreatClassification.PLAINTEXT_PII,
            ThreatClassification.SUSPICIOUS_INFRASTRUCTURE,
            ThreatClassification.MALWARE_C2,
            ThreatClassification.RAW_IP_EXFILTRATION,
        }
        or threat_level in {ThreatLevel.MEDIUM, ThreatLevel.HIGH, ThreatLevel.CRITICAL}
    )


def run_benchmark():
    dataset_path = os.path.join(ROOT_DIR, "datasets", "trackers", "threat_intelligence.json")
    if not os.path.exists(dataset_path):
        dataset_path = os.path.join(ROOT_DIR, "android_app", "app", "src", "main", "assets", "threat_intelligence.json")
    matcher = ThreatMatcher(dataset_path=dataset_path)

    # (name, pkt, fp_hints, static_srcs, pkg_name, app_label, expected_alert, exp_cls, exp_lvl, exp_corr, exp_unverified)
    synthetic_cases = [
        # --- (a) SYNTHETIC GROUND-TRUTH POSITIVES ---
        (
            "HTTP Cleartext IMEI+GPS Leak",
            make_packet("api.insecure-collect.com", dst_port=80, is_plaintext_http=True, detected_pii=["imei", "lat"]),
            [], ["Device Hardware ID (IMEI / SIM)"], None, None,
            True, ThreatClassification.PLAINTEXT_PII, ThreatLevel.HIGH, True, False,
        ),
        (
            "Vendor Analytics + Sensitive IMEI Source Stays HIGH",
            make_packet("app.adjust.com"),
            [], ["Device Hardware ID (IMEI / SIM)"], "com.example.shop", "ShopDemo",
            True, ThreatClassification.COMMERCIAL_TRACKER, ThreatLevel.HIGH, True, False,
        ),
        (
            "HTTPS Tracker + GPS Correlation",
            make_packet("graph.facebook.com"),
            [], ["GPS Location Data"], "com.example.shop", "ShopDemo",
            True, ThreatClassification.COMMERCIAL_TRACKER, ThreatLevel.HIGH, True, False,
        ),
        (
            "Rule 6a: Tracker Keyword Overrides Disconnect Content",
            make_packet("report.appmetrica.yandex.net"),
            [], ["GPS Location Data"], "com.example.demo", "DemoApp",
            True, ThreatClassification.COMMERCIAL_TRACKER, ThreatLevel.HIGH, True, False,
        ),
        (
            "Tracker + DB-Only Taint -> MEDIUM",
            make_packet("app.adjust.com"),
            [], ["Stored App Database / User Records"], "com.example.demo", "DemoApp",
            True, ThreatClassification.COMMERCIAL_TRACKER, ThreatLevel.MEDIUM, True, False,
        ),
        (
            "Mobile Ad SDK Untainted Baseline -> MEDIUM",
            make_packet("unityads.unity3d.com"),
            [], [], "com.example.game", "GameDemo",
            True, ThreatClassification.COMMERCIAL_TRACKER, ThreatLevel.MEDIUM, False, False,
        ),
        (
            "Own-Brand Root Domain Capped at MEDIUM (Owner Unverified)",
            make_packet("facebook.com"),
            [], ["Device Hardware ID (IMEI / SIM)"], "com.acme.facebook", "Facebook Lite",
            True, ThreatClassification.COMMERCIAL_TRACKER, ThreatLevel.MEDIUM, False, True,
        ),
        (
            "Dynamic DNS Attacker C2 Tunnel",
            make_packet("drop-loot.duckdns.org"),
            [], [], None, None,
            True, ThreatClassification.SUSPICIOUS_INFRASTRUCTURE, ThreatLevel.CRITICAL, False, False,
        ),
        (
            "Disposable Exfiltration Webhook Bin",
            make_packet("capture-123.webhook.site"),
            [], [], None, None,
            True, ThreatClassification.SUSPICIOUS_INFRASTRUCTURE, ThreatLevel.CRITICAL, False, False,
        ),
        (
            "DNS Tunneling Threshold (>50 char label)",
            make_packet(("a" * 58) + ".exfil-dns.org", dst_ip="8.8.8.8", dst_port=53, protocol=ProtocolType.UDP, dns_qtype=1),
            [], [], None, None,
            True, ThreatClassification.SUSPICIOUS_INFRASTRUCTURE, ThreatLevel.HIGH, False, False,
        ),
        (
            "Raw IP Backdoor Port Socket",
            make_packet(None, dst_ip="198.51.100.44", dst_port=4444, is_raw_ip=True),
            [], [], None, None,
            True, ThreatClassification.RAW_IP_EXFILTRATION, ThreatLevel.HIGH, False, False,
        ),
        (
            "Catalog Seed: AppsFlyer Attribution SDK",
            make_packet("jn8dkc.inapps.appsflyersdk.com"),
            [], [], "com.example.demo", "DemoApp",
            True, ThreatClassification.COMMERCIAL_TRACKER, ThreatLevel.MEDIUM, False, False,
        ),
        (
            "Catalog Seed: Adikteev Mobile Retargeting SDK",
            make_packet("impression-eu.adikteev.com"),
            [], [], "com.example.demo", "DemoApp",
            True, ThreatClassification.COMMERCIAL_TRACKER, ThreatLevel.MEDIUM, False, False,
        ),
        (
            "Brand-Token Guard: Tracker Feed Wins Over Package Brand",
            make_packet("doubleclick.net"),
            ["google.com"], [], "com.google.android.youtube", "YouTube",
            True, ThreatClassification.COMMERCIAL_TRACKER, ThreatLevel.MEDIUM, False, False,
        ),
        # --- (a) SYNTHETIC GROUND-TRUTH NEGATIVES / LOW NON-ALERTS ---
        (
            "First-Party Inferred App Backend",
            make_packet("api.examplebank.com"),
            ["examplebank.com"], [], "com.examplebank.app", "ExampleBank",
            False, ThreatClassification.FIRST_PARTY, ThreatLevel.BENIGN, False, False,
        ),
        (
            "Brand-Token First-Party Backend (Distinctive Package Token)",
            make_packet("api.partnerapp.com"),
            [], [], "org.vendor.partner", "Partner",
            False, ThreatClassification.FIRST_PARTY, ThreatLevel.BENIGN, False, False,
        ),
        (
            "Brand-Token Rejects Non-Backend Suffix & Free TLD (.xyz)",
            make_packet("partner-login.xyz"),
            [], [], "org.vendor.partner", "Partner",
            False, ThreatClassification.UNKNOWN_THIRD_PARTY, ThreatLevel.LOW, False, True,
        ),
        (
            "Brand-Token Rejects Uncontrolled Prefix (.top)",
            make_packet("partner-update.top"),
            [], [], "org.vendor.partner", "Partner",
            False, ThreatClassification.UNKNOWN_THIRD_PARTY, ThreatLevel.LOW, False, True,
        ),
        (
            "Brand-Token Rejects Bare Brand on Suspicious TLD (.xyz)",
            make_packet("partner.xyz"),
            [], [], "org.vendor.partner", "Partner",
            False, ThreatClassification.UNKNOWN_THIRD_PARTY, ThreatLevel.LOW, False, True,
        ),
        (
            "Token-Level Keyword Does Not Flag issuetracker Portal",
            make_packet("issuetracker.google.com"),
            [], ["GPS Location Data"], None, None,
            False, ThreatClassification.UNKNOWN_THIRD_PARTY, ThreatLevel.LOW, False, False,
        ),
        (
            "Tracker + Files-Only Taint Downgraded to LOW (No Correlated Tag)",
            make_packet("app.adjust.com"),
            [], ["Device Files & Storage"], "com.example.demo", "DemoApp",
            True, ThreatClassification.COMMERCIAL_TRACKER, ThreatLevel.LOW, False, False,
        ),
        (
            "Benign Google Fonts CSS CDN With Files Taint",
            make_packet("fonts.googleapis.com"),
            [], ["Device Files & Storage"], None, None,
            False, ThreatClassification.UNKNOWN_THIRD_PARTY, ThreatLevel.LOW, False, False,
        ),
        (
            "Catalog Seed: Public JS Library CDN (jQuery / jsDelivr)",
            make_packet("code.jquery.com"),
            [], [], None, None,
            False, ThreatClassification.UNKNOWN_THIRD_PARTY, ThreatLevel.LOW, False, False,
        ),
        (
            "Catalog Seed: Static Media Delivery CDN (Amazon / Netflix)",
            make_packet("images-eu.ssl-images-amazon.com"),
            [], [], None, None,
            False, ThreatClassification.UNKNOWN_THIRD_PARTY, ThreatLevel.LOW, False, False,
        ),
        (
            "Google User Content Image CDN",
            make_packet("lh3.googleusercontent.com"),
            [], [], None, None,
            False, ThreatClassification.UNKNOWN_THIRD_PARTY, ThreatLevel.LOW, False, False,
        ),
        (
            "Normal Long DNS Shard (<50 char label, below RFC 1035 limits)",
            make_packet("qsn9yb-dnsotls-ds.metric.gstatic.com", dst_ip="8.8.8.8", dst_port=53, protocol=ProtocolType.UDP, dns_qtype=1),
            [], [], None, None,
            False, ThreatClassification.UNKNOWN_THIRD_PARTY, ThreatLevel.LOW, False, False,
        ),
        (
            "Unclassified External Host + GPS Gets No CORRELATED Tag",
            make_packet("api.unclassified-partner.io"),
            ["examplebank.com"], ["GPS Location Data"], "com.examplebank.app", "ExampleBank",
            False, ThreatClassification.UNKNOWN_THIRD_PARTY, ThreatLevel.LOW, False, True,
        ),
    ]

    # --- (b) REAL-APP REGRESSION CASES (Excluded from headline Precision/Recall) ---
    regression_cases = [
        (
            "PostHog Analytics Endpoint (Bookkaru regression)",
            make_packet("eu.i.posthog.com"),
            ["bookkaru.com"], [], "com.bookkaru", "Bookkaru",
            True, ThreatClassification.COMMERCIAL_TRACKER, ThreatLevel.MEDIUM, False, False,
        ),
        (
            "PostHog + Sensitive Location (LeakBench regression -> HIGH)",
            make_packet("eu.i.posthog.com"),
            [], ["GPS Location Data"], "com.fyp.leakbench", "LeakBench",
            True, ThreatClassification.COMMERCIAL_TRACKER, ThreatLevel.HIGH, True, False,
        ),
        (
            "Firebase Logging Telemetry (Bookkaru regression)",
            make_packet("firebaselogging-pa.googleapis.com"),
            ["bookkaru.com"], [], "com.bookkaru", "Bookkaru",
            True, ThreatClassification.COMMERCIAL_TRACKER, ThreatLevel.MEDIUM, False, False,
        ),
        (
            "Mobile Ad SDK Liftoff (File Viewer regression)",
            make_packet("ads.liftoff.io"),
            [], [], "com.sharpened.androidfileviewer", "File Viewer",
            True, ThreatClassification.COMMERCIAL_TRACKER, ThreatLevel.MEDIUM, False, False,
        ),
        (
            "Google Static Fonts CDN (File Viewer regression)",
            make_packet("fonts.gstatic.com"),
            [], ["Device Files & Storage"], "com.sharpened.androidfileviewer", "File Viewer",
            False, ThreatClassification.UNKNOWN_THIRD_PARTY, ThreatLevel.LOW, False, False,
        ),
        (
            "Bookkaru First-Party Backend & Partner CDN",
            make_packet("ticketghar.pk"),
            ["bookkaru.com"], [], "com.bookkaru", "Bookkaru",
            False, ThreatClassification.UNKNOWN_THIRD_PARTY, ThreatLevel.LOW, False, True,
        ),
    ]

    tp = fp = tn = fn = 0
    syn_failures = 0
    print("=== (a) SYNTHETIC GROUND-TRUTH BENCHMARK (HEADLINE METRICS) ===")
    print(f"{'Case':<58} | {'Expected':<26} | {'Predicted':<26} | {'Status'}")
    print("-" * 124)

    for name, pkt, fp_hints, static_srcs, pkg, lbl, exp_alert, exp_cls, exp_lvl, exp_corr, exp_unv in synthetic_cases:
        res = matcher.evaluate_packet(
            pkt,
            first_party_domains=fp_hints,
            static_taint_sources=static_srcs,
            package_name=pkg,
            app_label=lbl,
        )
        pred_alert = _is_alert(res.classification, res.threat_level)
        # Note: files-only correlated tracker produces COMMERCIAL_TRACKER + LOW + correlated_risk=True
        # Check exact class, severity, correlated_risk, owner_unverified assertions!
        exact_ok = (
            res.classification == exp_cls
            and res.threat_level == exp_lvl
            and res.correlated_risk == exp_corr
            and res.is_owner_unverified == exp_unv
        )
        if not exact_ok:
            syn_failures += 1

        if exp_alert and pred_alert:
            tp += 1
        elif exp_alert and not pred_alert:
            fn += 1
        elif not exp_alert and pred_alert:
            fp += 1
        else:
            tn += 1

        exp_str = f"{exp_cls.name[:14]}({exp_lvl.name})"
        pred_str = f"{res.classification.name[:14]}({res.threat_level.name})"
        print(f"{name:<58} | {exp_str:<26} | {pred_str:<26} | {'PASS' if exact_ok else 'FAIL'}")

    # Coverage-limited Tier-2 synthetic check
    with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as tf:
        tmp_apk = tf.name
    try:
        with zipfile.ZipFile(tmp_apk, "w") as zf:
            zf.writestr("assets/index.android.bundle", b"console.log(1);")
            zf.writestr("lib/arm64-v8a/libhermes.so", b"\x7fELF")
        cov = assess_static_coverage(
            apk_path=tmp_apk,
            engine="Fallback",
            tier1_outcome="timeout 180s",
            configured_timeout_seconds=180,
            blind_spots=[{"flag": "reflection"}] * 30,
        )
    finally:
        if os.path.exists(tmp_apk):
            os.remove(tmp_apk)

    cov_ok = (
        cov["static_coverage"] == "limited"
        and cov["tier1_outcome"] == "timeout 180s"
        and cov["configured_timeout_seconds"] == 180
        and "React Native / Hermes" in cov["static_coverage_reason"]
    )
    if not cov_ok:
        syn_failures += 1
    print(f"{'Coverage-Limited Tier-2 Case (RN/Hermes + timeout 180s)':<58} | {'limited (timeout 180s)':<26} | {cov['static_coverage']:<26} | {'PASS' if cov_ok else 'FAIL'}")

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    print("\n=== HEADLINE SYNTHETIC METRICS (Section a only; excludes regressions) ===")
    print(f"Synthetic Flow Cases : {len(synthetic_cases)} + 1 static coverage check | Exact Severity Failures: {syn_failures}")
    print(f"Confusion            : TP={tp}, TN={tn}, FP={fp}, FN={fn}")
    print(f"Precision / Recall   : {precision * 100:.1f}% / {recall * 100:.1f}% | F1: {f1 * 100:.1f}% | FPR: {fpr * 100:.1f}%")

    print("\n=== (b) REAL-APP REGRESSION CASES (Excluded from headline P/R) ===")
    reg_failures = 0
    for name, pkt, fp_hints, static_srcs, pkg, lbl, _, exp_cls, exp_lvl, exp_corr, exp_unv in regression_cases:
        res = matcher.evaluate_packet(
            pkt,
            first_party_domains=fp_hints,
            static_taint_sources=static_srcs,
            package_name=pkg,
            app_label=lbl,
        )
        exact_ok = (
            res.classification == exp_cls
            and res.threat_level == exp_lvl
            and res.correlated_risk == exp_corr
            and res.is_owner_unverified == exp_unv
        )
        if not exact_ok:
            reg_failures += 1
        print(f"{name:<58} | {exp_cls.name[:14]}({exp_lvl.name}) | {res.classification.name[:14]}({res.threat_level.name}) | {'PASS' if exact_ok else 'FAIL'}")

    print(f"Regression Checks    : {len(regression_cases) - reg_failures}/{len(regression_cases)} PASS")

    if syn_failures > 0 or reg_failures > 0 or fp > 0 or fn > 0:
        sys.exit(1)


if __name__ == "__main__":
    run_benchmark()
