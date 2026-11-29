"""
Offline held-out evaluation script for frozen ThreatMatcher rules ("static endpoint candidates" mode).

Extracts candidate HTTPS/HTTP hostnames from DEX bytecode and JS/Flutter bundles,
filters out detectable documentation/comment/schema URLs, derives first-party hints
using the shared reverse-DNS helper matching DynamicAuditManager.kt, and exports
the full per-host classification table across all evaluated APKs to CSV.
"""

import argparse
import csv
import hashlib
import json
import os
import re
import sys
import zipfile
from typing import Any, Dict, List, Set, Tuple

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from api.coverage import (
    SOURCE_PRIORITY_ORDER,
    describe_plain_privacy_source,
    inspect_apk_frameworks,
    is_network_sink,
    summarize_static_sources_by_category,
)
from dynamic_auditor.first_party import REVERSE_DNS_TOP_TLDS, derive_first_party_hints
from dynamic_auditor.packet_parser import ParsedPacket, ProtocolType
from dynamic_auditor.threat_matcher import ThreatClassification, ThreatLevel, ThreatMatcher

URL_HOST_RE = re.compile(rb"https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})")

# Held-out APKs preserved under runs/uploads/
DEFAULT_HELDOUT_APKS = [
    ("inDrive", "sinet.startup.inDriver", "inDrive", "runs/uploads/12ccc156-8b93-44c9-92a7-5fca54d6dcee.apk"),
    ("NetMirror", "app.netmirror.netmirrornew", "NetMirror", "runs/uploads/cbc5d277-3c14-42a0-ac45-3a146248832f.apk"),
    ("My Zong", "com.zong.customercare", "MyZong", "runs/uploads/cf0e97f5-2ae8-4a5a-8160-a13970e45eee.apk"),
    ("KFC Pakistan", "io.bramerz.kfc", "KFC Pakistan", "runs/uploads/80bd21b7-5286-49a2-b635-faae91ee5357.apk"),
    ("Qibla Compass", "qibla.compass.finddirection.hijricalendar", "Qibla Direction", "runs/uploads/cb462020-dd94-4056-a77b-382882261e03.apk"),
    ("YouTube", "com.google.android.youtube", "YouTube", "runs/uploads/c78c71a3-7cdd-4bc5-a069-0fae1a345234.apk"),
]

_DOC_EXACT_OR_SUFFIX_DOMAINS = (
    "github.com",
    "github.io",
    "crbug.com",
    "issuetracker.google.com",
    "youtrack.jetbrains.com",
    "schemas.android.com",
    "w3.org",
    "xml.org",
    "xml.apache.org",
    "ns.adobe.com",
    "aomedia.org",
    "dashif.org",
    "example.com",
    "www.android.com",
    "react.dev",
    "flutter.dev",
    "dart.dev",
    "pub.dev",
    "kotlin.dev",
)

_DOC_PREFIXES = ("docs.", "doc.", "developer.", "developers.")


def is_doc_or_comment_host(host: str) -> bool:
    """Returns True when a host extracted from APK constants is a detectable doc/issue/schema URL."""
    h = host.lower().strip(".")
    if not h:
        return True
    if h.startswith(_DOC_PREFIXES):
        return True
    for dom in _DOC_EXACT_OR_SUFFIX_DOMAINS:
        if h == dom or h.endswith("." + dom):
            return True
    return False


def _friendly_label(res) -> str:
    if res.threat_level == ThreatLevel.CRITICAL:
        return "CRITICAL ALERT"
    if res.is_owner_unverified:
        return "External server (owner unverified)"
    if res.threat_level == ThreatLevel.HIGH:
        return "HIGH RISK"
    if res.classification == ThreatClassification.COMMERCIAL_TRACKER:
        return "AD / TRACKER"
    if res.threat_level == ThreatLevel.BENIGN:
        return "SAFE / APP SERVER"
    if res.classification == ThreatClassification.UNKNOWN_THIRD_PARTY:
        if "cdn" in res.category.lower() or "content" in res.category.lower():
            return "CONTENT / CDN"
        return "External server (owner unverified)"
    return "External server (owner unverified)"


def extract_static_candidate_hosts(apk_path: str) -> Tuple[List[str], List[str]]:
    """Extracts unique hosts from DEX and app JS bundles, split into kept vs dropped doc/comment hosts."""
    raw_hosts: Set[str] = set()
    with zipfile.ZipFile(apk_path, "r") as zf:
        for name in zf.namelist():
            is_dex = name.endswith(".dex")
            is_bundle = name == "assets/index.android.bundle" or (
                name.startswith("assets/") and name.endswith((".js", ".json"))
            )
            if not (is_dex or is_bundle):
                continue
            data = zf.read(name)
            for m in URL_HOST_RE.finditer(data):
                h = m.group(1).decode("ascii", errors="ignore").lower().strip(".")
                if "." in h and not any(c.isdigit() for c in h.split(".")[-1]):
                    raw_hosts.add(h)

    kept: List[str] = []
    dropped: List[str] = []
    for h in sorted(raw_hosts):
        if is_doc_or_comment_host(h):
            dropped.append(h)
        else:
            kept.append(h)
    return kept, dropped


def load_cached_static_context(apk_path: str) -> Dict[str, Any]:
    with open(apk_path, "rb") as f:
        sha256 = hashlib.sha256(f.read()).hexdigest()
    cache_path = os.path.join(ROOT_DIR, "runs", "cache", f"{sha256}.json")
    frameworks = inspect_apk_frameworks(apk_path)

    if not os.path.exists(cache_path):
        return {
            "engine": "not_cached",
            "tier1_outcome": "not cached yet",
            "static_coverage": "limited" if frameworks else "not_run",
            "static_sources": [],
            "static_sources_by_category": summarize_static_sources_by_category(None),
            "frameworks": frameworks,
        }

    with open(cache_path, "r", encoding="utf-8") as cf:
        report = json.load(cf)

    engine = report.get("engine", "Unknown")
    tier1_outcome = report.get("tier1_outcome") or (
        "success" if str(engine).lower() == "flowdroid" else "not persisted (pre-v1.2 cache)"
    )
    static_coverage = report.get("static_coverage") or (
        "limited" if frameworks else ("tier2_heuristic" if engine == "Fallback" else "full")
    )

    findings = report.get("findings", [])
    sources_by_cat = report.get("static_sources_by_category") or summarize_static_sources_by_category(findings)

    sources_seen: List[str] = []
    for item in findings:
        so = item.get("source") or {}
        si = item.get("sink") or {}
        src_sig = so.get("target_signature") or so.get("method") or ""
        snk_sig = si.get("target_signature") or si.get("method") or ""
        if not is_network_sink(snk_sig):
            continue
        plain = describe_plain_privacy_source(src_sig, so.get("category"))
        if plain and plain not in sources_seen:
            sources_seen.append(plain)

    sources_seen.sort(
        key=lambda lbl: SOURCE_PRIORITY_ORDER.index(lbl)
        if lbl in SOURCE_PRIORITY_ORDER else len(SOURCE_PRIORITY_ORDER)
    )

    return {
        "engine": engine,
        "tier1_outcome": tier1_outcome,
        "static_coverage": static_coverage,
        "static_sources": sources_seen,
        "static_sources_by_category": sources_by_cat,
        "frameworks": frameworks,
    }


def evaluate_heldout(csv_path: str) -> List[Dict[str, Any]]:
    matcher = ThreatMatcher()
    rows: List[Dict[str, Any]] = []

    print(f"=== STATIC ENDPOINT CANDIDATES EVALUATION (v1.2-rules-frozen; topTlds={REVERSE_DNS_TOP_TLDS}) ===")
    for app_name, package_name, app_label, rel_apk in DEFAULT_HELDOUT_APKS:
        apk_path = os.path.join(ROOT_DIR, rel_apk)
        if not os.path.exists(apk_path):
            print(f"[SKIP] Missing APK: {rel_apk}")
            continue

        ctx = load_cached_static_context(apk_path)
        fp_hints = derive_first_party_hints(package_name)
        kept_hosts, dropped_docs = extract_static_candidate_hosts(apk_path)

        counts = {"SAFE / APP SERVER": 0, "AD / TRACKER": 0, "CONTENT / CDN": 0, "HIGH RISK": 0, "External server (owner unverified)": 0}
        for host in kept_hosts:
            pkt = ParsedPacket(
                protocol=ProtocolType.TCP,
                src_ip="10.0.0.2",
                dst_ip="0.0.0.0",
                src_port=12345,
                dst_port=443,
                raw_length=128,
                payload_length=100,
                domain=host,
            )
            res = matcher.evaluate_packet(
                pkt,
                first_party_domains=fp_hints,
                static_taint_sources=ctx["static_sources"],
                package_name=package_name,
                app_label=app_label,
            )
            lbl = _friendly_label(res)
            counts[lbl] = counts.get(lbl, 0) + 1
            rows.append({
                "mode": "static endpoint candidates",
                "app_name": app_name,
                "package_name": package_name,
                "static_tier": ctx["engine"],
                "tier1_outcome": ctx["tier1_outcome"],
                "static_coverage": ctx["static_coverage"],
                "host": host,
                "classification": res.classification.value,
                "label": lbl,
                "severity": res.threat_level.value,
                "category": res.category,
                "entity": res.entity,
                "is_owner_unverified": str(res.is_owner_unverified).lower(),
                "correlated_risk": str(res.correlated_risk).lower(),
                "correlated_static_source": res.correlated_static_source or "",
                "manual_owner_label": "",
            })

        sbc = ctx["static_sources_by_category"]
        print(
            f"- {app_name} ({package_name}): engine={ctx['engine']}, tier1_outcome={ctx['tier1_outcome']!r}, "
            f"coverage={ctx['static_coverage']}, fp_hints={fp_hints}, "
            f"static_sources={ctx['static_sources'][:3]} "
            f"({sbc['identified_sensitive_paths']} of {sbc['network_sink_paths']} network-sink paths mapped, UNKNOWN={sbc['UNKNOWN']}), "
            f"kept_hosts={len(kept_hosts)}, dropped_doc_hosts={len(dropped_docs)} {dropped_docs[:6]}"
        )
        print(f"  label_counts={counts}")

    os.makedirs(os.path.dirname(os.path.abspath(csv_path)), exist_ok=True)
    fieldnames = [
        "mode", "app_name", "package_name", "static_tier", "tier1_outcome",
        "static_coverage", "host", "classification", "label", "severity",
        "category", "entity", "is_owner_unverified", "correlated_risk",
        "correlated_static_source", "manual_owner_label",
    ]
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print(f"\nExported {len(rows)} total static endpoint candidates rows to: {csv_path}")
    return rows


def main():
    parser = argparse.ArgumentParser(description="Evaluate held-out APKs in static endpoint candidates mode.")
    parser.add_argument(
        "--csv",
        default=os.path.join(ROOT_DIR, "runs", "heldout_static_endpoint_candidates.csv"),
        help="Destination path for full per-host CSV export.",
    )
    args = parser.parse_args()
    evaluate_heldout(args.csv)


if __name__ == "__main__":
    main()
