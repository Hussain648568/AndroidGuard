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
    assert not result.is_verified_exfiltration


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
    assert not result.is_verified_exfiltration


def test_commercial_tracker_static_taint_correlation(matcher):
    """When static taint shows sensitive data reached network, exfiltration is verified."""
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
    assert result.is_verified_exfiltration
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
    assert result.is_verified_exfiltration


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
    assert not res_normal.is_verified_exfiltration


def test_unknown_third_party_with_static_taint_promotion(matcher):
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
    assert res.threat_level == ThreatLevel.MEDIUM
    assert res.is_verified_exfiltration
    assert res.correlated_static_source == "LocationManager.getLastKnownLocation()"
