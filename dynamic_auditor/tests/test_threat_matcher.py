"""
Unit tests for AndroidGuard 5-tier threat intelligence and static-dynamic correlator.
"""

import pytest
from dynamic_auditor.packet_parser import ParsedPacket, ProtocolType
from dynamic_auditor.threat_matcher import (
    ThreatMatcher,
    ThreatLevel,
    ThreatClassification
)


@pytest.fixture
def matcher():
    return ThreatMatcher()


def test_first_party_domain_benign(matcher):
    packet = ParsedPacket(
        protocol=ProtocolType.TCP,
        src_ip="10.0.0.1",
        dst_ip="104.20.1.1",
        src_port=40000,
        dst_port=443,
        raw_length=100,
        payload_length=80,
        domain="api.mybank.com",
        sni="api.mybank.com"
    )
    result = matcher.evaluate_packet(packet, first_party_domains=["mybank.com"])
    assert result.classification == ThreatClassification.FIRST_PARTY
    assert result.threat_level == ThreatLevel.BENIGN
    assert not result.correlated_risk


def test_commercial_tracker_matching(matcher):
    packet = ParsedPacket(
        protocol=ProtocolType.TCP,
        src_ip="10.0.0.1",
        dst_ip="142.250.1.1",
        src_port=40001,
        dst_port=443,
        raw_length=120,
        payload_length=100,
        domain="pagead2.googlesyndication.com",
        sni="pagead2.googlesyndication.com"
    )
    result = matcher.evaluate_packet(packet)
    assert result.classification == ThreatClassification.COMMERCIAL_TRACKER
    assert result.threat_level == ThreatLevel.MEDIUM
    assert result.entity == "Google"
    assert not result.correlated_risk


def test_commercial_tracker_static_taint_correlation(matcher):
    """When static taint shows sensitive data reached network, correlated_risk is set by sensitivity."""
    packet = ParsedPacket(
        protocol=ProtocolType.TCP,
        src_ip="10.0.0.1",
        dst_ip="142.250.1.1",
        src_port=40001,
        dst_port=443,
        raw_length=120,
        payload_length=100,
        domain="graph.facebook.com",
        sni="graph.facebook.com"
    )
    result = matcher.evaluate_packet(
        packet,
        static_taint_sources=["TelephonyManager.getDeviceId() -> IMEI"]
    )
    assert result.classification == ThreatClassification.COMMERCIAL_TRACKER
    assert result.threat_level == ThreatLevel.HIGH
    assert result.correlated_risk
    assert result.correlated_static_source == "TelephonyManager.getDeviceId() -> IMEI"


def test_plaintext_http_pii_leak(matcher):
    packet = ParsedPacket(
        protocol=ProtocolType.TCP,
        src_ip="10.0.0.1",
        dst_ip="198.51.100.10",
        src_port=40002,
        dst_port=80,
        raw_length=200,
        payload_length=160,
        domain="unsecured-backend.org",
        is_plaintext_http=True,
        detected_pii=["imei", "gps"]
    )
    result = matcher.evaluate_packet(packet)
    assert result.classification == ThreatClassification.PLAINTEXT_PII
    assert result.threat_level == ThreatLevel.HIGH
    assert not result.correlated_risk


def test_dynamic_dns_attacker_sink(matcher):
    packet = ParsedPacket(
        protocol=ProtocolType.TCP,
        src_ip="10.0.0.1",
        dst_ip="192.0.2.1",
        src_port=40003,
        dst_port=443,
        raw_length=150,
        payload_length=110,
        domain="data-stealer-endpoint.duckdns.org",
        sni="data-stealer-endpoint.duckdns.org"
    )
    result = matcher.evaluate_packet(packet)
    assert result.classification == ThreatClassification.SUSPICIOUS_INFRASTRUCTURE
    assert result.threat_level == ThreatLevel.CRITICAL


def test_exfiltration_webhook_bin(matcher):
    packet = ParsedPacket(
        protocol=ProtocolType.TCP,
        src_ip="10.0.0.1",
        dst_ip="192.0.2.2",
        src_port=40004,
        dst_port=443,
        raw_length=150,
        payload_length=110,
        domain="exfil.webhook.site",
        sni="exfil.webhook.site"
    )
    result = matcher.evaluate_packet(packet)
    assert result.classification == ThreatClassification.SUSPICIOUS_INFRASTRUCTURE
    assert result.threat_level == ThreatLevel.CRITICAL


def test_malware_c2_urlhaus(matcher):
    packet = ParsedPacket(
        protocol=ProtocolType.TCP,
        src_ip="10.0.0.1",
        dst_ip="192.0.2.3",
        src_port=40005,
        dst_port=443,
        raw_length=150,
        payload_length=110,
        domain="0x0x0pp.duckdns.org",
        sni="0x0x0pp.duckdns.org"
    )
    result = matcher.evaluate_packet(packet)
    # Both MALWARE_C2 and SUSPICIOUS_INFRASTRUCTURE are critical threats; malware check takes precedence
    assert result.classification == ThreatClassification.MALWARE_C2
    assert result.threat_level == ThreatLevel.CRITICAL


def test_raw_ip_backdoor_connection(matcher):
    packet = ParsedPacket(
        protocol=ProtocolType.TCP,
        src_ip="10.0.0.1",
        dst_ip="185.220.101.5",
        src_port=40006,
        dst_port=4444,
        raw_length=60,
        payload_length=20,
        domain=None,
        is_raw_ip_connection=True
    )
    result = matcher.evaluate_packet(packet)
    assert result.classification == ThreatClassification.RAW_IP_EXFILTRATION
    assert result.threat_level == ThreatLevel.HIGH


def test_easyprivacy_subdomain_matching(matcher):
    packet = ParsedPacket(
        protocol=ProtocolType.TCP,
        src_ip="10.0.0.1",
        dst_ip="151.101.65.164",
        src_port=40007,
        dst_port=443,
        raw_length=150,
        payload_length=110,
        domain="a.et.nytimes.com",
        sni="a.et.nytimes.com"
    )
    result = matcher.evaluate_packet(packet)
    assert result.classification == ThreatClassification.COMMERCIAL_TRACKER
    assert result.threat_level == ThreatLevel.MEDIUM


def test_strict_dns_tunneling_detection(matcher):
    # Long hex-encoded subdomain (>50 char label) -> DNS Tunneling
    tunnel_packet = ParsedPacket(
        protocol=ProtocolType.UDP,
        src_ip="10.0.0.1",
        dst_ip="8.8.8.8",
        src_port=52000,
        dst_port=53,
        raw_length=140,
        payload_length=110,
        domain=("a" * 58) + ".exfil-custom.com",
        dns_qtype=1
    )
    res_tunnel = matcher.evaluate_packet(tunnel_packet)
    assert res_tunnel.classification == ThreatClassification.SUSPICIOUS_INFRASTRUCTURE
    assert res_tunnel.threat_level == ThreatLevel.HIGH

    # Normal Google CDN/DNS shard (21 char label) -> NOT flagged as DNS tunneling or tracker leak
    normal_shard = ParsedPacket(
        protocol=ProtocolType.UDP,
        src_ip="10.0.0.1",
        dst_ip="8.8.8.8",
        src_port=52001,
        dst_port=53,
        raw_length=90,
        payload_length=60,
        domain="qsn9yb-dnsotls-ds.metric.gstatic.com",
        dns_qtype=1
    )
    res_normal = matcher.evaluate_packet(normal_shard)
    assert res_normal.classification != ThreatClassification.SUSPICIOUS_INFRASTRUCTURE
    assert res_normal.threat_level == ThreatLevel.LOW
    assert not res_normal.correlated_risk


def test_unknown_third_party_no_correlated_tag(matcher):
    packet = ParsedPacket(
        protocol=ProtocolType.TCP,
        src_ip="10.0.0.1",
        dst_ip="203.0.113.50",
        src_port=40008,
        dst_port=443,
        raw_length=150,
        payload_length=110,
        domain="api.undeclared-collector.io",
        sni="api.undeclared-collector.io"
    )
    res = matcher.evaluate_packet(
        packet,
        static_taint_sources=["LocationManager.getLastKnownLocation()"]
    )
    assert res.classification == ThreatClassification.UNKNOWN_THIRD_PARTY
    assert res.threat_level == ThreatLevel.LOW
    assert not res.correlated_risk
    assert res.is_owner_unverified


def test_own_brand_cap_sensitivity_and_content_override():
    full_matcher = ThreatMatcher(dataset_path="datasets/trackers/threat_intelligence.json")

    def pkt(dom: str) -> ParsedPacket:
        return ParsedPacket(
            protocol=ProtocolType.TCP, src_ip="10.0.0.1", dst_ip="93.158.134.11",
            src_port=43000, dst_port=443, raw_length=120, payload_length=90, domain=dom, sni=dom
        )

    # Own-brand root hit capped at MEDIUM + is_owner_unverified (no CORRELATED tag)
    res_own = full_matcher.evaluate_packet(
        pkt("facebook.com"),
        package_name="com.acme.facebook",
        app_label="Facebook Lite",
        static_taint_sources=["GPS Location Data"]
    )
    assert res_own.classification == ThreatClassification.COMMERCIAL_TRACKER
    assert res_own.threat_level == ThreatLevel.MEDIUM
    assert res_own.is_owner_unverified
    assert not res_own.correlated_risk
    assert "owner unverified" in res_own.reason

    # Unrelated Disconnect root hit keeps normal HIGH severity with sensitive source
    res_posthog = full_matcher.evaluate_packet(
        pkt("eu.i.posthog.com"),
        package_name="com.example.shop",
        app_label="ShopDemo",
        static_taint_sources=["GPS Location Data"]
    )
    assert res_posthog.classification == ThreatClassification.COMMERCIAL_TRACKER
    assert res_posthog.threat_level == ThreatLevel.HIGH
    assert res_posthog.correlated_risk
    assert not res_posthog.is_owner_unverified

    # Rule 6a: tracker keyword overrides Disconnect Content category
    res_appmetrica = full_matcher.evaluate_packet(
        pkt("report.appmetrica.yandex.net"),
        static_taint_sources=["GPS Location Data"]
    )
    assert res_appmetrica.classification == ThreatClassification.COMMERCIAL_TRACKER
    assert res_appmetrica.threat_level == ThreatLevel.HIGH
    assert res_appmetrica.correlated_risk

    # Source sensitivity tiers on commercial tracker: DB -> MEDIUM, files-only -> LOW
    res_db = full_matcher.evaluate_packet(pkt("app.adjust.com"), static_taint_sources=["Stored App Database / User Records"])
    assert res_db.threat_level == ThreatLevel.MEDIUM
    assert res_db.correlated_risk

    res_files = full_matcher.evaluate_packet(pkt("app.adjust.com"), static_taint_sources=["Device Files & Storage"])
    assert res_files.threat_level == ThreatLevel.LOW
    assert not res_files.correlated_risk
    assert res_files.correlated_static_source is None


def test_token_level_keyword_matching():
    full_matcher = ThreatMatcher(dataset_path="datasets/trackers/threat_intelligence.json")

    def pkt(dom: str) -> ParsedPacket:
        return ParsedPacket(
            protocol=ProtocolType.TCP, src_ip="10.0.0.1", dst_ip="142.250.1.1",
            src_port=43100, dst_port=443, raw_length=120, payload_length=90, domain=dom, sni=dom
        )

    res_issue = full_matcher.evaluate_packet(pkt("issuetracker.google.com"), static_taint_sources=["GPS Location Data"])
    assert res_issue.classification == ThreatClassification.UNKNOWN_THIRD_PARTY
    assert res_issue.threat_level == ThreatLevel.LOW
    assert res_issue.category == "Content / Cloud Service"
    assert not res_issue.correlated_risk

    for tracked in ("report.appmetrica.yandex.net", "ads.vungle.com", "firebase-settings.crashlytics.com"):
        res_tr = full_matcher.evaluate_packet(pkt(tracked))
        assert res_tr.classification == ThreatClassification.COMMERCIAL_TRACKER


def test_brand_token_first_party_inference():
    full_matcher = ThreatMatcher(dataset_path="datasets/trackers/threat_intelligence.json")

    def pkt(dom: str) -> ParsedPacket:
        return ParsedPacket(
            protocol=ProtocolType.TCP, src_ip="10.0.0.1", dst_ip="52.1.2.3",
            src_port=43200, dst_port=443, raw_length=120, payload_length=90, domain=dom, sni=dom
        )

    res_indriver = full_matcher.evaluate_packet(
        pkt("api-gw-cf.sa.apse1.aws.indriverapp.com"),
        package_name="sinet.startup.inDriver",
        app_label="inDrive",
    )
    assert res_indriver.classification == ThreatClassification.FIRST_PARTY
    assert res_indriver.threat_level == ThreatLevel.BENIGN
    assert res_indriver.entity == "First-Party (Inferred)"

    res_indrive = full_matcher.evaluate_packet(
        pkt("indrive.com"),
        package_name="sinet.startup.inDriver",
        app_label="inDrive",
    )
    assert res_indrive.classification == ThreatClassification.FIRST_PARTY
    assert res_indrive.threat_level == ThreatLevel.BENIGN

    res_samsung = full_matcher.evaluate_packet(
        pkt("vas.samsungapps.com"),
        package_name="com.samsung.android.calendar",
        app_label="Calendar",
    )
    assert res_samsung.classification == ThreatClassification.FIRST_PARTY
    assert res_samsung.threat_level == ThreatLevel.BENIGN

    res_yt_ad = full_matcher.evaluate_packet(
        pkt("doubleclick.net"),
        first_party_domains=["google.com"],
        package_name="com.google.android.youtube",
        app_label="YouTube",
    )
    assert res_yt_ad.classification == ThreatClassification.COMMERCIAL_TRACKER

    res_example = full_matcher.evaluate_packet(
        pkt("example.com"),
        package_name="com.example.app",
        app_label="Example",
    )
    assert res_example.classification != ThreatClassification.FIRST_PARTY

    # Hardened exclusions: non-backend words, suspicious/free TLDs, DDNS, webhook bins
    for bad_dom, pkg, lbl in (
        ("samsung-update.top", "com.samsung.android.calendar", "Calendar"),
        ("indrive-login.xyz", "sinet.startup.inDriver", "inDrive"),
        ("indriver-tracker.com", "sinet.startup.inDriver", "inDrive"),
        ("samsung.xyz", "com.samsung.android.calendar", "Calendar"),
        ("samsung.duckdns.org", "com.samsung.android.calendar", "Calendar"),
        ("indrive.webhook.site", "sinet.startup.inDriver", "inDrive"),
    ):
        r_bad = full_matcher.evaluate_packet(pkt(bad_dom), package_name=pkg, app_label=lbl)
        assert r_bad.classification != ThreatClassification.FIRST_PARTY, f"{bad_dom} must not be first-party"


def test_v13_catalog_seeds_and_cdn_categories():
    full_matcher = ThreatMatcher(dataset_path="datasets/trackers/threat_intelligence.json")

    def pkt(dom: str) -> ParsedPacket:
        return ParsedPacket(
            protocol=ProtocolType.TCP, src_ip="10.0.0.1", dst_ip="198.51.100.2",
            src_port=43300, dst_port=443, raw_length=120, payload_length=90, domain=dom, sni=dom
        )

    # 1. Mobile attribution tracker seed
    res_af = full_matcher.evaluate_packet(pkt("jn8dkc.launches.appsflyersdk.com"))
    assert res_af.classification == ThreatClassification.COMMERCIAL_TRACKER
    assert res_af.threat_level == ThreatLevel.MEDIUM
    assert res_af.category == "Analytics"

    # 2. Ad-tech advertising seed
    res_adk = full_matcher.evaluate_packet(pkt("impression-eu.adikteev.com"))
    assert res_adk.classification == ThreatClassification.COMMERCIAL_TRACKER
    assert res_adk.threat_level == ThreatLevel.MEDIUM
    assert res_adk.category == "Advertising"

    # 3. Public JS/CSS library CDNs
    for lib_cdn in ("code.jquery.com", "cdnjs.cloudflare.com", "unpkg.com", "cdn.jsdelivr.net"):
        res_lib = full_matcher.evaluate_packet(pkt(lib_cdn))
        assert res_lib.classification == ThreatClassification.UNKNOWN_THIRD_PARTY
        assert res_lib.threat_level == ThreatLevel.LOW
        assert not res_lib.correlated_risk

    # 4. Media / image delivery CDNs (subdomain suffix matching)
    for media_cdn in ("images-eu.ssl-images-amazon.com", "occ-0-2186-2164.1.nflxso.net"):
        res_med = full_matcher.evaluate_packet(pkt(media_cdn))
        assert res_med.classification == ThreatClassification.UNKNOWN_THIRD_PARTY
        assert res_med.threat_level == ThreatLevel.LOW
        assert not res_med.correlated_risk


def test_high_upload_unclassified_heuristic():
    assert ThreatMatcher.is_high_upload_unclassified(
        bytes_sent=420_000,
        is_owner_unverified=True,
        other_bytes_sent=[1_100, 2_700, 3_900, 10_800, 29_900],
    )
    # Normal <100 KB upload is never flagged
    assert not ThreatMatcher.is_high_upload_unclassified(
        bytes_sent=32_800,
        is_owner_unverified=True,
        other_bytes_sent=[1_800, 3_000, 5_900],
    )
    # Verified tracker is never flagged as unclassified high-upload
    assert not ThreatMatcher.is_high_upload_unclassified(
        bytes_sent=420_000,
        is_owner_unverified=False,
        other_bytes_sent=[1_800, 3_000, 5_900],
    )
