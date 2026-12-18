"""Tests for 0.3.0 features."""

from __future__ import annotations

import socket
import struct

from pcap_triage.core import Capture, RawPacket, analyze, decode_packet


def _tcp_get() -> bytes:
    tcp = struct.pack("!HHIIBBHHH", 40000, 8080, 1, 1, 5 << 4, 0x18, 2048, 0, 0)
    tcp += b"GET /index.html HTTP/1.1\r\nHost: example\r\n\r\n"
    return (
        struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            20 + len(tcp),
            1,
            0,
            64,
            6,
            0,
            socket.inet_aton("10.0.0.1"),
            socket.inet_aton("10.0.0.2"),
        )
        + tcp
    )


def _dns_query() -> bytes:
    label = b"a" * 60
    dns = (
        struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        + bytes([len(label)])
        + label
        + b"\x03com\x00"
    )
    dns += struct.pack("!HH", 1, 1)
    udp = struct.pack("!HHHH", 53000, 53, 8 + len(dns), 0) + dns
    return (
        struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            20 + len(udp),
            2,
            0,
            64,
            17,
            0,
            socket.inet_aton("10.0.0.3"),
            socket.inet_aton("10.0.0.4"),
        )
        + udp
    )


def test_v030_linktypes_http_and_suspicious_dns() -> None:
    ip_tcp = _tcp_get()
    assert decode_packet(struct.pack("<I", 2) + ip_tcp, 0).http_request is True
    assert decode_packet(struct.pack(">I", 2) + ip_tcp, 108).http_request is True
    sll2 = struct.pack("!HHIHBB8s", 0x0800, 0, 1, 1, 0, 0, b"\0" * 8) + ip_tcp
    decoded = decode_packet(sll2, 276)
    assert decoded.protocol == "TCP" and decoded.dport == 8080
    assert decode_packet(b"\x00\x00", 0) is None
    assert decode_packet(b"\x00" * 10, 276) is None
    ip_dns = _dns_query()
    dns_decoded = decode_packet(ip_dns, 101)
    assert dns_decoded.dns_query and len(dns_decoded.dns_query) > 60
    packets = (
        RawPacket(1, 1.0, ip_tcp, len(ip_tcp), 101),
        RawPacket(2, 2.0, ip_dns, len(ip_dns), 101),
    )
    triage = analyze(Capture("raw", "little", "micro", ("raw",), packets, 100, 100))
    codes = {f.code for f in triage.findings}
    assert "cleartext-http" in codes
    assert "dns-suspicious-query" in codes
