"""
AndroidGuard - Pure Byte-Level Network Packet Parser
Extracts DNS QNAMEs, TLS ClientHello SNI headers, and Plaintext HTTP PII from raw TUN packets.
Zero external dependencies, cross-platform portable to Android Kotlin/Java ByteBuffer.
"""

import struct
import socket
import re
from enum import Enum
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any, Tuple


class ProtocolType(str, Enum):
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    OTHER = "OTHER"


@dataclass
class ParsedPacket:
    protocol: ProtocolType
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    raw_length: int
    payload_length: int
    # Application layer metadata
    domain: Optional[str] = None
    dns_qtype: Optional[int] = None
    sni: Optional[str] = None
    http_method: Optional[str] = None
    http_host: Optional[str] = None
    http_path: Optional[str] = None
    is_plaintext_http: bool = False
    detected_pii: List[str] = field(default_factory=list)
    is_raw_ip_connection: bool = False


# High-risk sensitive PII keys commonly leaked in query parameters or POST bodies
PII_INDICATOR_REGEX = re.compile(
    r"(?i)\b(imei|imsi|mac|mac_address|android_id|advertising_id|gaid|idfa|device_id|"
    r"lat|latitude|lon|longitude|gps|gps_lat|gps_lon|location|location_data|"
    r"email|user_email|phone|phone_number|msisdn|contacts|"
    r"token|auth_token|access_token|password|bearer|secret)\b"
)


class PacketParser:
    """High-speed pure byte-level packet inspector."""

    @staticmethod
    def parse(packet_bytes: bytes) -> Optional[ParsedPacket]:
        """Parses a raw IP packet (IPv4) received from Android TUN / VpnService."""
        if not packet_bytes or len(packet_bytes) < 20:
            return None

        # 1. Inspect IP Version
        version = (packet_bytes[0] >> 4) & 0x0F
        if version != 4:
            # We focus on IPv4 (most Android app traffic)
            return None

        # IPv4 Header Length
        ihl = (packet_bytes[0] & 0x0F) * 4
        if len(packet_bytes) < ihl:
            return None

        # Protocol & IP Addresses
        proto_num = packet_bytes[9]
        try:
            src_ip = socket.inet_ntoa(packet_bytes[12:16])
            dst_ip = socket.inet_ntoa(packet_bytes[16:20])
        except Exception:
            return None

        transport_bytes = packet_bytes[ihl:]

        if proto_num == 17:  # UDP
            return PacketParser._parse_udp(packet_bytes, ihl, src_ip, dst_ip, transport_bytes)
        elif proto_num == 6:  # TCP
            return PacketParser._parse_tcp(packet_bytes, ihl, src_ip, dst_ip, transport_bytes)
        else:
            return ParsedPacket(
                protocol=ProtocolType.OTHER,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=0,
                dst_port=0,
                raw_length=len(packet_bytes),
                payload_length=len(transport_bytes)
            )

    @staticmethod
    def _parse_udp(raw_packet: bytes, ihl: int, src_ip: str, dst_ip: str, udp_bytes: bytes) -> Optional[ParsedPacket]:
        """Parses UDP header and extracts DNS QNAME if port is 53."""
        if len(udp_bytes) < 8:
            return None

        src_port, dst_port, length, _ = struct.unpack("!HHHH", udp_bytes[:8])
        payload = udp_bytes[8:length]

        dns_domain = None
        dns_qtype = None

        # Check for DNS traffic (standard port 53 or 5353 mDNS)
        if dst_port == 53 or src_port == 53 or dst_port == 5353:
            dns_domain, dns_qtype = PacketParser.extract_dns_query(payload)

        return ParsedPacket(
            protocol=ProtocolType.UDP,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            raw_length=len(raw_packet),
            payload_length=len(payload),
            domain=dns_domain,
            dns_qtype=dns_qtype
        )

    @staticmethod
    def _parse_tcp(raw_packet: bytes, ihl: int, src_ip: str, dst_ip: str, tcp_bytes: bytes) -> Optional[ParsedPacket]:
        """Parses TCP header, extracts TLS SNI or Plaintext HTTP PII."""
        if len(tcp_bytes) < 20:
            return None

        src_port, dst_port = struct.unpack("!HH", tcp_bytes[:4])
        # Data Offset (header length) is upper 4 bits of byte 12
        data_offset = ((tcp_bytes[12] >> 4) & 0x0F) * 4
        if len(tcp_bytes) < data_offset:
            return None

        payload = tcp_bytes[data_offset:]
        sni = None
        http_method = None
        http_host = None
        http_path = None
        is_plaintext_http = False
        detected_pii: List[str] = []

        # 1. Check for TLS ClientHello (HTTPS SNI)
        if len(payload) > 5 and payload[0] == 0x16:  # Handshake record
            sni = PacketParser.extract_tls_sni(payload)

        # 2. Check for Plaintext HTTP (Port 80 or HTTP methods)
        if not sni and len(payload) > 4:
            is_http, method, host, path, pii_matches = PacketParser.extract_http_telemetry(payload)
            if is_http:
                is_plaintext_http = True
                http_method = method
                http_host = host
                http_path = path
                detected_pii = pii_matches

        # Determine effective domain
        effective_domain = sni or http_host

        return ParsedPacket(
            protocol=ProtocolType.TCP,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            raw_length=len(raw_packet),
            payload_length=len(payload),
            domain=effective_domain,
            sni=sni,
            http_method=http_method,
            http_host=http_host,
            http_path=http_path,
            is_plaintext_http=is_plaintext_http,
            detected_pii=detected_pii,
            is_raw_ip_connection=(effective_domain is None and len(payload) > 0 and dst_port not in (53, 80, 443, 853))
        )

    @staticmethod
    def extract_dns_query(dns_bytes: bytes) -> Tuple[Optional[str], Optional[int]]:
        """
        Parses RFC 1035 DNS Question section from UDP payload.
        Returns (domain_name, qtype).
        """
        if len(dns_bytes) < 12:
            return None, None

        # DNS Header: ID(2), Flags(2), QDCOUNT(2), ANCOUNT(2), NSCOUNT(2), ARCOUNT(2)
        qdcount = struct.unpack("!H", dns_bytes[4:6])[0]
        if qdcount < 1:
            return None, None

        offset = 12
        labels = []
        max_hops = 100  # Avoid infinite loop in malformed packets

        while offset < len(dns_bytes) and max_hops > 0:
            length = dns_bytes[offset]
            offset += 1
            if length == 0:
                # End of QNAME
                break
            if (length & 0xC0) == 0xC0:
                # Compression pointer in Question (rare but supported)
                if offset >= len(dns_bytes):
                    break
                pointer_offset = ((length & 0x3F) << 8) | dns_bytes[offset]
                offset += 1
                # Resolve pointer label if needed
                ptr_labels = []
                p = pointer_offset
                while p < len(dns_bytes) and dns_bytes[p] != 0 and len(ptr_labels) < 20:
                    l = dns_bytes[p]
                    if (l & 0xC0) == 0xC0:
                        break
                    p += 1
                    ptr_labels.append(dns_bytes[p:p+l].decode("ascii", errors="replace"))
                    p += l
                if ptr_labels:
                    labels.extend(ptr_labels)
                break

            if offset + length > len(dns_bytes):
                return None, None

            label = dns_bytes[offset:offset+length].decode("ascii", errors="replace")
            labels.append(label)
            offset += length
            max_hops -= 1

        if not labels:
            return None, None

        domain = ".".join(labels).lower()

        # Read QTYPE (2 bytes)
        qtype = None
        if offset + 2 <= len(dns_bytes):
            qtype = struct.unpack("!H", dns_bytes[offset:offset+2])[0]

        return domain, qtype

    @staticmethod
    def extract_tls_sni(payload: bytes) -> Optional[str]:
        """
        Extracts Server Name Indication (SNI, RFC 6066) from TLS ClientHello.
        Handshake Record: 0x16, Version(2), Length(2)
        Handshake Message: 0x01 (ClientHello), Length(3), Version(2), Random(32)...
        """
        if len(payload) < 43 or payload[0] != 0x16:
            return None

        try:
            # Skip Record Header (5 bytes: ContentType[1], Version[2], RecordLength[2])
            offset = 5
            handshake_type = payload[offset]
            if handshake_type != 0x01:  # Must be ClientHello
                return None

            # Skip Handshake Type(1) + Handshake Length(3) + Client Version(2) + Random(32)
            offset += 4 + 2 + 32
            if offset >= len(payload):
                return None

            # Session ID
            session_id_len = payload[offset]
            offset += 1 + session_id_len
            if offset + 2 > len(payload):
                return None

            # Cipher Suites
            cipher_suites_len = struct.unpack("!H", payload[offset:offset+2])[0]
            offset += 2 + cipher_suites_len
            if offset + 1 > len(payload):
                return None

            # Compression Methods
            comp_len = payload[offset]
            offset += 1 + comp_len
            if offset + 2 > len(payload):
                return None

            # Extensions Length
            extensions_total_len = struct.unpack("!H", payload[offset:offset+2])[0]
            offset += 2
            extensions_end = offset + extensions_total_len
            if extensions_end > len(payload):
                extensions_end = len(payload)

            # Iterate over extensions
            while offset + 4 <= extensions_end:
                ext_type, ext_len = struct.unpack("!HH", payload[offset:offset+4])
                offset += 4
                ext_data_end = offset + ext_len
                if ext_data_end > extensions_end:
                    break

                # 0x0000 = server_name (SNI)
                if ext_type == 0x0000:
                    sni_offset = offset
                    if sni_offset + 2 > ext_data_end:
                        break
                    # ServerNameList length (2 bytes)
                    sni_list_len = struct.unpack("!H", payload[sni_offset:sni_offset+2])[0]
                    sni_offset += 2
                    if sni_offset + 3 > ext_data_end:
                        break
                    # NameType (1 byte, 0 = host_name)
                    name_type = payload[sni_offset]
                    sni_offset += 1
                    if name_type == 0x00:
                        name_len = struct.unpack("!H", payload[sni_offset:sni_offset+2])[0]
                        sni_offset += 2
                        if sni_offset + name_len <= ext_data_end:
                            sni_bytes = payload[sni_offset:sni_offset+name_len]
                            return sni_bytes.decode("ascii", errors="replace").lower()

                offset = ext_data_end

        except Exception:
            return None

        return None

    @staticmethod
    def extract_http_telemetry(payload: bytes) -> Tuple[bool, Optional[str], Optional[str], Optional[str], List[str]]:
        """
        Parses plaintext HTTP request header, Host, and checks for sensitive PII query/body leaks.
        Returns: (is_http, method, host, path, detected_pii)
        """
        try:
            # Check for common HTTP verbs
            text_preview = payload[:min(len(payload), 1024)].decode("iso-8859-1")
            first_line = text_preview.split("\r\n", 1)[0]
            parts = first_line.split(" ")
            if len(parts) >= 2 and parts[0] in ("GET", "POST", "PUT", "HEAD", "DELETE", "OPTIONS", "PATCH"):
                method = parts[0]
                path = parts[1]
                host = None

                # Search Host: header
                host_match = re.search(r"(?i)\r?\nHost:\s*([^\r\n:]+)", text_preview)
                if host_match:
                    host = host_match.group(1).strip().lower()

                # Scan for PII in URL path & request payload
                payload_text = payload.decode("iso-8859-1", errors="ignore")
                matches = list(set(PII_INDICATOR_REGEX.findall(payload_text)))

                return True, method, host, path, matches
        except Exception:
            pass

        return False, None, None, None, []


def parse_ip_packet(packet_bytes: bytes) -> Optional[ParsedPacket]:
    """Convenience functional wrapper for packet parsing."""
    return PacketParser.parse(packet_bytes)
