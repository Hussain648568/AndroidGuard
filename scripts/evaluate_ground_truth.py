#!/usr/bin/env python3
"""
AndroidGuard Iteration 2 - Controlled Ground-Truth Evaluation Benchmark
Measures Precision, Recall, F1-Score, and False-Positive Rate across:
  1. Controlled Leaking / Tracking / Malicious Network Flows (Positive Set)
  2. Real Benign App & CDN Flows (Negative Set, including File Viewer & Bookkaru regression cases)
"""

import os
import sys

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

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


def run_benchmark():
    dataset_path = os.path.join(ROOT_DIR, "datasets", "trackers", "threat_intelligence.json")
    matcher = ThreatMatcher(dataset_path=dataset_path)

    # (case_name, packet, first_party, static_sources, expected_is_risk_or_tracker)
    cases = [
        # --- POSITIVE GROUND-TRUTH CASES (Must be flagged: Tracker, Suspicious, Confirmed HTTP Leak, or Correlated Risk) ---
        (
            "HTTP Cleartext IMEI+GPS Leak",
            make_packet("api.insecure-collect.com", dst_port=80, is_plaintext_http=True, detected_pii=["imei", "lat"]),
            [],
            ["Device Hardware ID (IMEI / SIM)"],
            True,
        ),
        (
            "HTTPS Tracker + Static Location Correlation",
            make_packet("graph.facebook.com"),
            [],
            ["GPS Location Data"],
            True,
        ),
        (
            "PostHog Analytics Endpoint (Bookkaru regression)",
            make_packet("eu.i.posthog.com"),
            ["bookkaru.com"],
            [],
            True,
        ),
        (
            "Firebase Logging Telemetry on Content Domain",
            make_packet("firebaselogging-pa.googleapis.com"),
            ["bookkaru.com"],
            [],
            True,
        ),
        (
            "Mobile Ad SDK (Liftoff/Vungle - File Viewer regression)",
            make_packet("ads.liftoff.io"),
            [],
            [],
            True,
        ),
        (
            "Mobile Ad SDK (Unity Ads)",
            make_packet("unityads.unity3d.com"),
            [],
            [],
            True,
        ),
        (
            "Dynamic DNS Attacker C2 Tunnel",
            make_packet("drop-loot.duckdns.org"),
            [],
            [],
            True,
        ),
        (
            "Disposable Exfiltration Webhook Bin",
            make_packet("capture-123.webhook.site"),
            [],
            [],
            True,
        ),
        (
            "Strict DNS Tunneling Exfiltration (>50 char label)",
            make_packet(("a" * 58) + ".exfil-dns.org", dst_ip="8.8.8.8", dst_port=53, protocol=ProtocolType.UDP, dns_qtype=1),
            [],
            [],
            True,
        ),
        (
            "Raw IP Backdoor Port Socket",
            make_packet(None, dst_ip="198.51.100.44", dst_port=4444, is_raw_ip=True),
            [],
            [],
            True,
        ),
        # --- NEGATIVE GROUND-TRUTH CASES (Benign infrastructure/apps: must NOT trigger tracker/leak alerts) ---
        (
            "First-Party App Backend (Bookkaru)",
            make_packet("app.bookkaru.com"),
            ["bookkaru.com"],
            [],
            False,
        ),
        (
            "Google Static Fonts CDN (File Viewer regression)",
            make_packet("fonts.gstatic.com"),
            [],
            ["Device Files & Storage"],
            False,
        ),
        (
            "Google Fonts CSS CDN",
            make_packet("fonts.googleapis.com"),
            [],
            ["Device Files & Storage"],
            False,
        ),
        (
            "Google Core Cloud Content Host",
            make_packet("www.google.com"),
            ["bookkaru.com"],
            [],
            False,
        ),
        (
            "Google Clients4 Service Host",
            make_packet("clients4.google.com"),
            ["bookkaru.com"],
            [],
            False,
        ),
        (
            "Google User Content Image CDN",
            make_packet("lh3.googleusercontent.com"),
            [],
            [],
            False,
        ),
        (
            "Google Normal DNS Metric Shard (Not Tunneling)",
            make_packet("qsn9yb-dnsotls-ds.metric.gstatic.com", dst_ip="8.8.8.8", dst_port=53, protocol=ProtocolType.UDP, dns_qtype=1),
            [],
            [],
            False,
        ),
        (
            "Clean Unclassified App Partner CDN (No privacy taint)",
            make_packet("ticketghar.pk"),
            ["bookkaru.com"],
            [],
            False,
        ),
    ]

    tp = fp = tn = fn = 0
    print(f"{'Case':<52} | {'Expected':<8} | {'Predicted':<22} | {'Match'}")
    print("-" * 102)

    for name, pkt, fp_hints, static_srcs, expected_alert in cases:
        res = matcher.evaluate_packet(pkt, first_party_domains=fp_hints, static_taint_sources=static_srcs)
        predicted_alert = (
            res.classification
            in {
                ThreatClassification.COMMERCIAL_TRACKER,
                ThreatClassification.PLAINTEXT_PII,
                ThreatClassification.SUSPICIOUS_INFRASTRUCTURE,
                ThreatClassification.MALWARE_C2,
                ThreatClassification.RAW_IP_EXFILTRATION,
            }
            or res.is_verified_exfiltration
            or res.threat_level in {ThreatLevel.MEDIUM, ThreatLevel.HIGH, ThreatLevel.CRITICAL}
        )

        ok = predicted_alert == expected_alert
        if expected_alert and predicted_alert:
            tp += 1
        elif expected_alert and not predicted_alert:
            fn += 1
        elif not expected_alert and predicted_alert:
            fp += 1
        else:
            tn += 1

        exp_str = "ALERT" if expected_alert else "BENIGN"
        pred_str = f"{res.classification.name[:16]} ({res.threat_level.name})"
        print(f"{name:<52} | {exp_str:<8} | {pred_str:<22} | {'PASS' if ok else 'FAIL'}")

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    print("\n=== GROUND-TRUTH BENCHMARK SUMMARY ===")
    print(f"Total Cases : {len(cases)} (Positives: {tp + fn}, Benign Negatives: {tn + fp})")
    print(f"Confusion   : TP={tp}, TN={tn}, FP={fp}, FN={fn}")
    print(f"Precision   : {precision * 100:.1f}%")
    print(f"Recall      : {recall * 100:.1f}%")
    print(f"F1-Score    : {f1 * 100:.1f}%")
    print(f"False Pos.  : {fpr * 100:.1f}%")

    if fp > 0 or fn > 0:
        sys.exit(1)


if __name__ == "__main__":
    run_benchmark()
