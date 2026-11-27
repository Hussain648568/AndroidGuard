"""
Unit tests for AndroidGuard pure byte-level packet parser.
Tests DNS QNAME extraction, TLS SNI parsing, Plaintext HTTP PII detection, and malformed packet safety.
"""

import struct
import socket
import pytest
from dynamic_auditor.packet_parser import PacketParser, ProtocolType, parse_ip_packet


def build_ipv4_packet(proto: int, src_ip: str, dst_ip: str, transport_payload: bytes) -> bytes:
    """Helper to synthesize a valid IPv4 packet header."""
    version_ihl = (4 << 4) | 5
    tos = 0
    total_len = 20 + len(transport_payload)
    packet_id = 54321
    flags_frag = 0
    ttl = 64
    checksum = 0
    src_bytes = socket.inet_aton(src_ip)
    dst_bytes = socket.inet_aton(dst_ip)
    
    header = struct.pack("!BBHHHBBH4s4s", version_ihl, tos, total_len, packet_id, flags_frag, ttl, proto, checksum, src_bytes, dst_bytes)
    return header + transport_payload


def build_udp_dns_query(qname: str, qtype: int = 1) -> bytes:
    """Helper to synthesize RFC 1035 UDP DNS packet."""
    src_port = 52345
    dst_port = 53
    
    # DNS header: ID=0x1234, Flags=0x0100 (Standard query, RD=1), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    dns_header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    
    # Encode QNAME labels
    qname_bytes = bytearray()
    for part in qname.split("."):
        b_part = part.encode("ascii")
        qname_bytes.append(len(b_part))
        qname_bytes.extend(b_part)
    qname_bytes.append(0)  # null terminator
    
    # QTYPE and QCLASS (IN=1)
    qname_bytes.extend(struct.pack("!HH", qtype, 1))
    
    dns_payload = dns_header + bytes(qname_bytes)
    udp_len = 8 + len(dns_payload)
    udp_header = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    return udp_header + dns_payload


def build_tls_client_hello(server_name: str) -> bytes:
    """Helper to synthesize RFC 5246 / RFC 6066 TLS ClientHello with SNI extension."""
    src_port = 49152
    dst_port = 443
    
    # SNI extension: Type=0x0000, Length, ServerNameListLen, NameType=0, NameLen, Name
    sni_bytes = server_name.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(sni_bytes)) + sni_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    
    extensions = struct.pack("!H", len(sni_ext)) + sni_ext
    
    # Handshake payload
    client_version = struct.pack("!H", 0x0303)  # TLS 1.2
    random_bytes = b"\x01" * 32
    session_id = b"\x00"  # length 0
    cipher_suites = struct.pack("!HH", 2, 0x002F)  # TLS_RSA_WITH_AES_128_CBC_SHA
    compression = b"\x01\x00"  # 1 byte len, null compression
    
    handshake_body = client_version + random_bytes + session_id + cipher_suites + compression + extensions
    handshake_header = struct.pack("!B", 0x01) + struct.pack("!I", len(handshake_body))[1:]  # Type 1, 24-bit len
    handshake = handshake_header + handshake_body
    
    # Record header: Type 0x16 (Handshake), Version 0x0301, Length
    record_header = struct.pack("!BHH", 0x16, 0x0301, len(handshake))
    tls_payload = record_header + handshake
    
    # TCP header: SrcPort, DstPort, Seq, Ack, Offset(5*4=20), Flags(PSH|ACK), Window, Checksum, Urgent
    tcp_header = struct.pack("!HHIIBBHHH", src_port, dst_port, 1000, 2000, (5 << 4), 0x18, 65535, 0, 0)
    return tcp_header + tls_payload


def test_udp_dns_query_extraction():
    """Verify UDP DNS query parsing."""
    udp_dns = build_udp_dns_query("graph.facebook.com", qtype=1)
    ip_packet = build_ipv4_packet(17, "10.0.0.2", "8.8.8.8", udp_dns)
    
    parsed = parse_ip_packet(ip_packet)
    assert parsed is not None
    assert parsed.protocol == ProtocolType.UDP
    assert parsed.src_ip == "10.0.0.2"
    assert parsed.dst_ip == "8.8.8.8"
    assert parsed.dst_port == 53
    assert parsed.domain == "graph.facebook.com"
    assert parsed.dns_qtype == 1


def test_tls_sni_extraction():
    """Verify TLS ClientHello SNI parsing."""
    tcp_tls = build_tls_client_hello("telemetry.appsflyer.com")
    ip_packet = build_ipv4_packet(6, "192.168.1.100", "104.244.42.1", tcp_tls)
    
    parsed = parse_ip_packet(ip_packet)
    assert parsed is not None
    assert parsed.protocol == ProtocolType.TCP
    assert parsed.src_port == 49152
    assert parsed.dst_port == 443
    assert parsed.sni == "telemetry.appsflyer.com"
    assert parsed.domain == "telemetry.appsflyer.com"
    assert not parsed.is_plaintext_http


def test_plaintext_http_pii_detection():
    """Verify plaintext HTTP request parsing and PII parameter detection."""
    http_data = (
        b"GET /collect?user_id=12345&imei=354892019283741&gps_lat=33.7294&token=eyJhbGciOi HTTP/1.1\r\n"
        b"Host: analytics.unencrypted-tracker.net\r\n"
        b"User-Agent: AndroidApp/1.0\r\n\r\n"
    )
    tcp_header = struct.pack("!HHIIBBHHH", 40000, 80, 100, 200, (5 << 4), 0x18, 65535, 0, 0)
    ip_packet = build_ipv4_packet(6, "10.0.2.15", "198.51.100.20", tcp_header + http_data)
    
    parsed = parse_ip_packet(ip_packet)
    assert parsed is not None
    assert parsed.protocol == ProtocolType.TCP
    assert parsed.dst_port == 80
    assert parsed.http_method == "GET"
    assert parsed.http_host == "analytics.unencrypted-tracker.net"
    assert parsed.domain == "analytics.unencrypted-tracker.net"
    assert parsed.is_plaintext_http
    assert "imei" in [p.lower() for p in parsed.detected_pii]
    assert "token" in [p.lower() for p in parsed.detected_pii]


def test_raw_ip_connection():
    """Verify raw IP connection with non-standard port and no SNI/domain."""
    raw_payload = b"\xde\xad\xbe\xef\xca\xfe\xba\xbe"
    tcp_header = struct.pack("!HHIIBBHHH", 45000, 4444, 10, 20, (5 << 4), 0x18, 65535, 0, 0)
    ip_packet = build_ipv4_packet(6, "10.0.0.5", "185.220.101.5", tcp_header + raw_payload)
    
    parsed = parse_ip_packet(ip_packet)
    assert parsed is not None
    assert parsed.protocol == ProtocolType.TCP
    assert parsed.dst_port == 4444
    assert parsed.domain is None
    assert parsed.is_raw_ip_connection


def test_malformed_truncated_packets():
    """Verify parser safely rejects truncated or corrupt bytes without unhandled exceptions."""
    assert parse_ip_packet(b"") is None
    assert parse_ip_packet(b"\x45\x00\x00") is None
    assert parse_ip_packet(b"\x50\x00\x00\x14" + b"\x00"*16) is None  # IPv5
    assert parse_ip_packet(b"\x45" + b"\xFF"*19) is not None  # Should not raise exception
