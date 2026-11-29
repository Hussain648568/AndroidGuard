"""
AndroidGuard - 5-Tier Threat Intelligence & Exfiltration Matcher
Correlates parsed packet metadata against threat datasets, dynamic DNS, and static taint traces.
"""

import os
import json
import sqlite3
from enum import Enum
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Set, Tuple

from .packet_parser import ParsedPacket


class ThreatLevel(str, Enum):
    BENIGN = "BENIGN"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ThreatClassification(str, Enum):
    FIRST_PARTY = "FIRST_PARTY"
    COMMERCIAL_TRACKER = "COMMERCIAL_TRACKER"
    PLAINTEXT_PII = "PLAINTEXT_PII"
    SUSPICIOUS_INFRASTRUCTURE = "SUSPICIOUS_INFRASTRUCTURE"
    MALWARE_C2 = "MALWARE_C2"
    RAW_IP_EXFILTRATION = "RAW_IP_EXFILTRATION"
    UNKNOWN_THIRD_PARTY = "UNKNOWN_THIRD_PARTY"


@dataclass
class ThreatMatchResult:
    classification: ThreatClassification
    threat_level: ThreatLevel
    domain: Optional[str]
    category: Optional[str] = None
    entity: Optional[str] = None
    reason: str = ""
    correlated_static_source: Optional[str] = None
    is_verified_exfiltration: bool = False
    details: Dict[str, str] = field(default_factory=dict)


class ThreatMatcher:
    """
    High-performance in-memory and SQLite-backed threat matcher.
    Supports exact domain lookups, multi-level subdomain suffix matching,
    Dynamic DNS detection, and static taint correlation.
    """

    def __init__(self, dataset_path: Optional[str] = None):
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if not dataset_path:
            json_candidate = os.path.join(base_dir, "datasets", "trackers", "threat_intelligence.json")
            db_candidate = os.path.join(base_dir, "datasets", "trackers", "threat_intelligence.db")
            if os.path.exists(json_candidate):
                dataset_path = json_candidate
            elif os.path.exists(db_candidate):
                dataset_path = db_candidate
            else:
                dataset_path = None

        self.trackers: Dict[str, Dict[str, str]] = {}
        self.easyprivacy: Set[str] = set()
        self.malware_c2: Set[str] = set()
        self.dynamic_dns_suffixes: List[str] = []
        self.exfiltration_bins: List[str] = []
        self.suspicious_ports: Set[int] = {21, 23, 1337, 4444, 5555, 6667, 8888, 9999, 31337}
        self.benign_cdn_domains: Set[str] = {
            "fonts.gstatic.com", "fonts.googleapis.com", "www.gstatic.com",
            "lh3.googleusercontent.com", "lh4.googleusercontent.com",
            "lh5.googleusercontent.com", "lh6.googleusercontent.com",
            "redirector.gvt1.com", "redirector.gvt1-cn.com"
        }

        if dataset_path and os.path.exists(dataset_path):
            if dataset_path.endswith(".json"):
                self._load_from_json(dataset_path)
            elif dataset_path.endswith(".db"):
                self._load_from_sqlite(dataset_path)
        else:
            self._load_fallback_defaults()

    def _load_from_json(self, path: str):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.trackers = data.get("trackers", {})
            self.easyprivacy = set(data.get("easyprivacy_domains", []))
            self.malware_c2 = set(data.get("malware_c2_domains", []))
            self.dynamic_dns_suffixes = data.get("dynamic_dns_suffixes", [])
            self.exfiltration_bins = data.get("exfiltration_bins", [])
            self.suspicious_ports = set(data.get("suspicious_ports", []))
        except Exception:
            self._load_fallback_defaults()

    def _load_from_sqlite(self, path: str):
        try:
            conn = sqlite3.connect(path)
            cur = conn.cursor()
            cur.execute("SELECT domain, category, entity FROM trackers")
            self.trackers = {row[0]: {"category": row[1], "entity": row[2]} for row in cur.fetchall()}

            try:
                cur.execute("SELECT domain FROM easyprivacy_trackers")
                self.easyprivacy = {row[0] for row in cur.fetchall()}
            except sqlite3.OperationalError:
                self.easyprivacy = set()

            cur.execute("SELECT domain FROM malware_c2")
            self.malware_c2 = {row[0] for row in cur.fetchall()}
            
            cur.execute("SELECT suffix FROM dynamic_dns")
            self.dynamic_dns_suffixes = [row[0] for row in cur.fetchall()]
            conn.close()
        except Exception:
            self._load_fallback_defaults()

    def _load_fallback_defaults(self):
        """Bundled minimal offline fallbacks."""
        self.trackers = {
            "google-analytics.com": {"category": "Analytics", "entity": "Google"},
            "adservice.google.com": {"category": "Advertising", "entity": "Google"},
            "googlesyndication.com": {"category": "Advertising", "entity": "Google"},
            "pagead2.googlesyndication.com": {"category": "Advertising", "entity": "Google"},
            "graph.facebook.com": {"category": "Social", "entity": "Meta"},
            "facebook.com": {"category": "Social", "entity": "Meta"},
            "appsflyer.com": {"category": "Analytics", "entity": "AppsFlyer"},
            "adjust.com": {"category": "Analytics", "entity": "Adjust"},
            "branch.io": {"category": "Analytics", "entity": "Branch"},
            "amplitude.com": {"category": "Analytics", "entity": "Amplitude"},
        }
        self.easyprivacy = {"et.nytimes.com", "metrics.icloud.com", "pixel.advertising.com"}
        self.malware_c2 = {
            "evil-c2-server.duckdns.org",
            "stealer-exfil.ngrok.io",
            "0x0x0pp.duckdns.org"
        }
        self.dynamic_dns_suffixes = [
            "duckdns.org", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
            "loca.lt", "serveo.net", "no-ip.com", "ddns.net"
        ]
        self.exfiltration_bins = [
            "webhook.site", "requestcatcher.com", "pipedream.net", "beeceptor.com"
        ]
        self.suspicious_ports = {21, 23, 1337, 4444, 5555, 6667, 8888, 9999, 31337}

    _TRACKER_KEYWORD_TOKENS = (
        "analytics", "telemetry", "metrics", "appmetrica", "crashlytics",
        "pixel", "tracking", "tracker", "adservice", "adserver", "adsdk",
        "doubleclick", "logging", "beacon", "stats",
    )

    @classmethod
    def _has_tracker_keyword(cls, domain: str) -> bool:
        for lbl in domain.lower().split("."):
            if lbl in ("ad", "ads") or lbl.startswith("ad-") or lbl.startswith("ads-") or lbl.endswith("-ads") or lbl.startswith("ads"):
                return True
            if any(tok in lbl for tok in cls._TRACKER_KEYWORD_TOKENS):
                return True
        return False

    @staticmethod
    def _is_root_domain_key(key: str) -> bool:
        parts = key.lower().split(".")
        return len(parts) <= 2 or (len(parts) == 3 and len(parts[1]) <= 3 and len(parts[2]) == 2)

    def _is_explicit_tracker_subdomain(self, domain: str) -> bool:
        labels = domain.lower().split(".")
        if len(labels) < 3:
            return domain.lower() in self.easyprivacy
        sub_labels = labels[:-2]
        for lbl in sub_labels:
            if lbl in ("ad", "ads") or any(tok in lbl for tok in self._TRACKER_KEYWORD_TOKENS):
                return True
        return domain.lower() in self.easyprivacy

    def _match_domain_suffix(self, domain: str, catalog: Dict[str, Dict[str, str]]) -> Optional[Tuple[str, Dict[str, str]]]:
        """
        Matches domain and all parent labels against catalog.
        E.g. sub.analytics.google.com -> checks 'sub.analytics.google.com', 'analytics.google.com', 'google.com'.
        """
        parts = domain.lower().split(".")
        for i in range(len(parts) - 1):
            candidate = ".".join(parts[i:])
            if candidate in catalog:
                return candidate, catalog[candidate]
        return None

    def _match_set_suffix(self, domain: str, catalog: Set[str]) -> Optional[str]:
        """Matches domain and parent labels against a set of domains."""
        parts = domain.lower().split(".")
        for i in range(len(parts) - 1):
            candidate = ".".join(parts[i:])
            if candidate in catalog:
                return candidate
        return None

    def _is_dns_tunneling(self, domain: str, packet: ParsedPacket) -> Optional[str]:
        """
        Strict zero-FP check for DNS data exfiltration tunneling.
        Triggers only on abnormally long encoded payloads in DNS queries (>50 char label or >100 char total QNAME).
        """
        if packet.dns_qtype is None:
            return None
        labels = domain.split(".")
        max_label = max((len(l) for l in labels), default=0)
        if len(domain) > 100 or max_label > 50:
            return f"Abnormally long DNS query ({len(domain)} chars, max label {max_label} chars) indicative of DNS tunneling."
        return None

    def evaluate_packet(
        self,
        packet: ParsedPacket,
        first_party_domains: Optional[List[str]] = None,
        static_taint_sources: Optional[List[str]] = None
    ) -> ThreatMatchResult:
        """
        Evaluates a parsed packet and classifies its threat level and exfiltration risk.
        """
        domain = packet.domain.lower() if packet.domain else None
        first_party = [d.lower() for d in (first_party_domains or [])]
        static_sources = static_taint_sources or []

        # 1. Check for Active Malware / C2 Domain
        if domain:
            if domain in self.malware_c2:
                return ThreatMatchResult(
                    classification=ThreatClassification.MALWARE_C2,
                    threat_level=ThreatLevel.CRITICAL,
                    domain=domain,
                    category="Malware C2",
                    entity="Abuse.ch / URLhaus",
                    reason=f"Destination matches confirmed active malware Command & Control infrastructure.",
                    is_verified_exfiltration=bool(static_sources),
                    correlated_static_source=static_sources[0] if static_sources else None
                )

        # 2. Check for Dynamic DNS & Fast-Flux Tunneling Infrastructure (Attacker Sinks)
        if domain:
            for ddns in self.dynamic_dns_suffixes:
                if domain == ddns or domain.endswith("." + ddns):
                    return ThreatMatchResult(
                        classification=ThreatClassification.SUSPICIOUS_INFRASTRUCTURE,
                        threat_level=ThreatLevel.CRITICAL,
                        domain=domain,
                        category="Dynamic DNS / Tunneling",
                        entity="Free/Disposable Host",
                        reason=f"Destination utilizes dynamic DNS/tunneling service ({ddns}), characteristic of attacker exfiltration.",
                        is_verified_exfiltration=bool(static_sources),
                        correlated_static_source=static_sources[0] if static_sources else None
                    )

            for bin_domain in self.exfiltration_bins:
                if domain == bin_domain or domain.endswith("." + bin_domain):
                    return ThreatMatchResult(
                        classification=ThreatClassification.SUSPICIOUS_INFRASTRUCTURE,
                        threat_level=ThreatLevel.CRITICAL,
                        domain=domain,
                        category="Exfiltration Webhook Bin",
                        entity="Disposable Collector",
                        reason=f"Destination uses out-of-band request collector ({bin_domain}) commonly employed for data theft.",
                        is_verified_exfiltration=bool(static_sources),
                        correlated_static_source=static_sources[0] if static_sources else None
                    )

        # 2b. Check Strict DNS Tunneling Heuristic
        if domain:
            tunnel_reason = self._is_dns_tunneling(domain, packet)
            if tunnel_reason:
                return ThreatMatchResult(
                    classification=ThreatClassification.SUSPICIOUS_INFRASTRUCTURE,
                    threat_level=ThreatLevel.CRITICAL if static_sources else ThreatLevel.HIGH,
                    domain=domain,
                    category="DNS Exfiltration / Tunneling",
                    entity="Protocol Anomaly",
                    reason=tunnel_reason,
                    is_verified_exfiltration=bool(static_sources),
                    correlated_static_source=static_sources[0] if static_sources else None
                )

        # 3. Check for Raw IP Socket Connections on Suspicious Backdoor Ports
        if packet.is_raw_ip_connection or packet.dst_port in self.suspicious_ports:
            return ThreatMatchResult(
                classification=ThreatClassification.RAW_IP_EXFILTRATION,
                threat_level=ThreatLevel.HIGH,
                domain=packet.dst_ip,
                category="Raw IP Socket",
                entity=f"Port {packet.dst_port}",
                reason=f"Application connects directly to raw IP address {packet.dst_ip}:{packet.dst_port} bypassing standard domain resolution.",
                is_verified_exfiltration=bool(static_sources),
                correlated_static_source=static_sources[0] if static_sources else None
            )

        # 4. Check for Plaintext HTTP Transmission of Sensitive PII
        if packet.is_plaintext_http and packet.detected_pii:
            pii_list_str = ", ".join(packet.detected_pii)
            return ThreatMatchResult(
                classification=ThreatClassification.PLAINTEXT_PII,
                threat_level=ThreatLevel.HIGH,
                domain=domain or packet.dst_ip,
                category="Unencrypted PII Leak",
                entity=packet.http_host or "Plaintext Server",
                reason=f"Cleartext HTTP request exposes sensitive PII indicators ({pii_list_str}) vulnerable to MITM interception.",
                is_verified_exfiltration=True,
                correlated_static_source=static_sources[0] if static_sources else packet.detected_pii[0]
            )

        # 5. Check First-Party Whitelist (Inferred via package reverse-DNS)
        if domain and not self._is_explicit_tracker_subdomain(domain):
            for fp in first_party:
                if domain == fp or domain.endswith("." + fp):
                    return ThreatMatchResult(
                        classification=ThreatClassification.FIRST_PARTY,
                        threat_level=ThreatLevel.BENIGN,
                        domain=domain,
                        category="Application Backend (Inferred)",
                        entity="First-Party (Inferred)",
                        reason="Domain inferred as first-party backend via app package reverse-DNS.",
                        is_verified_exfiltration=False
                    )

        # 5b. Benign Static Font / Image / System Asset CDNs
        if domain and domain in self.benign_cdn_domains:
            return ThreatMatchResult(
                classification=ThreatClassification.UNKNOWN_THIRD_PARTY,
                threat_level=ThreatLevel.LOW,
                domain=domain,
                category="Static Asset / Font CDN",
                entity="Content Delivery",
                reason="Fetches standard fonts, images, or app media assets.",
                is_verified_exfiltration=False
            )

        # 6. Check Commercial Tracker & Advertising Networks (Disconnect.me + EasyPrivacy)
        if domain:
            tracker_match = self._match_domain_suffix(domain, self.trackers)
            ep_match = self._match_set_suffix(domain, self.easyprivacy)
            if tracker_match:
                matched_domain, meta = tracker_match
                category = meta.get("category", "Tracking")
                entity = meta.get("entity", "Third Party")

                if category.lower() == "content" and not ep_match:
                    return ThreatMatchResult(
                        classification=ThreatClassification.UNKNOWN_THIRD_PARTY,
                        threat_level=ThreatLevel.LOW,
                        domain=domain,
                        category="Content / Cloud Service",
                        entity=entity,
                        reason=f"Connects to {entity} cloud/content service.",
                        is_verified_exfiltration=False
                    )

                display_category = "Telemetry / Analytics" if category.lower() == "content" else category
                is_verified = bool(static_sources)
                single_feed_domain_only = (
                    self._is_root_domain_key(matched_domain)
                    and not ep_match
                    and not self._has_tracker_keyword(domain)
                )
                effective_level = (
                    ThreatLevel.MEDIUM
                    if single_feed_domain_only or not is_verified
                    else ThreatLevel.HIGH
                )
                if single_feed_domain_only and is_verified:
                    reason_text = f"Listed as {display_category} (domain-level), owner unverified. Correlated static access: {static_sources[0]}."
                elif single_feed_domain_only:
                    reason_text = f"Listed as {display_category} (domain-level), owner unverified."
                elif is_verified:
                    reason_text = f"Correlated risk: App code accesses {static_sources[0]} toward a network sink and contacted {entity} ({display_category})."
                else:
                    reason_text = f"Contacts {entity} {display_category.lower()} network (commonly used for ads or analytics)."

                return ThreatMatchResult(
                    classification=ThreatClassification.COMMERCIAL_TRACKER,
                    threat_level=effective_level,
                    domain=domain,
                    category=display_category,
                    entity=entity,
                    reason=reason_text,
                    is_verified_exfiltration=is_verified,
                    correlated_static_source=static_sources[0] if is_verified else None
                )

            if ep_match:
                is_verified = bool(static_sources)
                reason_suffix = f" Correlated code access: {static_sources[0]}." if is_verified else ""
                return ThreatMatchResult(
                    classification=ThreatClassification.COMMERCIAL_TRACKER,
                    threat_level=ThreatLevel.MEDIUM if not is_verified else ThreatLevel.HIGH,
                    domain=domain,
                    category="Privacy / Telemetry",
                    entity="EasyPrivacy Filter",
                    reason=f"Known tracking/telemetry domain via EasyPrivacy ({ep_match}).{reason_suffix}",
                    is_verified_exfiltration=is_verified,
                    correlated_static_source=static_sources[0] if is_verified else None
                )

        # 7. Unclassified Third-Party Domain (Promote as correlated risk if static privacy taint exists)
        if domain and static_sources:
            return ThreatMatchResult(
                classification=ThreatClassification.UNKNOWN_THIRD_PARTY,
                threat_level=ThreatLevel.MEDIUM,
                domain=domain,
                category="External Server + Privacy Path",
                entity="Third Party",
                reason=f"Correlated risk: App code accesses {static_sources[0]} and connects to an unclassified external server.",
                is_verified_exfiltration=True,
                correlated_static_source=static_sources[0]
            )

        return ThreatMatchResult(
            classification=ThreatClassification.UNKNOWN_THIRD_PARTY,
            threat_level=ThreatLevel.LOW,
            domain=domain or packet.dst_ip,
            category="Unclassified",
            entity="Third Party",
            reason="Unclassified external endpoint.",
            is_verified_exfiltration=False
        )
