"""Tests for pcap-triage."""

from __future__ import annotations

import base64
import contextlib
import io
import json
import random
import socket
import struct
import sys
from pathlib import Path

import pytest

from pcap_triage import __version__
from pcap_triage.cli import main
from pcap_triage.core import (
    PcapError,
    analyze,
    decode_packet,
    parse_capture,
)
from pcap_triage.report import render_text


def _ipv4(src: str, dst: str, proto: int, payload: bytes, flags_frag: int = 0) -> bytes:
    total = 20 + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total,
        0,
        flags_frag,
        64,
        proto,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    return header + payload


def _ipv6(src: str, dst: str, nxt: int, payload: bytes) -> bytes:
    header = struct.pack("!IHBB", 6 << 28, len(payload), nxt, 64)
    return (
        header
        + socket.inet_pton(socket.AF_INET6, src)
        + socket.inet_pton(socket.AF_INET6, dst)
        + payload
    )


def _tcp(sport: int, dport: int, flags: int, payload: bytes = b"") -> bytes:
    header = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, flags, 65535, 0, 0)
    return header + payload


def _udp(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def _eth(payload: bytes, ethertype: int = 0x0800, vlan: bool = False) -> bytes:
    head = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb"
    if vlan:
        return head + struct.pack("!HHH", 0x8100, 1, ethertype) + payload
    return head + struct.pack("!H", ethertype) + payload


def _dns_query(name: str) -> bytes:
    qname = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


def _pcap(packets: list[bytes], endian: str = "<", nano: bool = False, linktype: int = 1) -> bytes:
    if endian == "<":
        magic = b"\x4d\x3c\xb2\xa1" if nano else b"\xd4\xc3\xb2\xa1"
    else:
        magic = b"\xa1\xb2\x3c\x4d" if nano else b"\xa1\xb2\xc3\xd4"
    out = magic + struct.pack(endian + "HHiIII", 2, 4, 0, 0, 65535, linktype)
    for index, packet in enumerate(packets, start=1):
        out += struct.pack(endian + "IIII", 1700000000 + index, 500000, len(packet), len(packet))
        out += packet
    return out


def _pcapng(packets: list[bytes], big_endian: bool = False, tsresol: int | None = None) -> bytes:
    endian = ">" if big_endian else "<"
    bom = b"\x1a\x2b\x3c\x4d" if big_endian else b"\x4d\x3c\x2b\x1a"

    def block(block_type: int, body: bytes) -> bytes:
        pad = (-len(body)) % 4
        body = body + b"\x00" * pad
        total = 12 + len(body)
        return (
            struct.pack(endian + "II", block_type, total) + body + struct.pack(endian + "I", total)
        )

    shb_body = bom + struct.pack(endian + "HHq", 1, 0, -1)
    out = block(0x0A0D0D0A, shb_body)
    idb_body = struct.pack(endian + "HHI", 1, 0, 65535)
    if tsresol is not None:
        idb_body += struct.pack(endian + "HH", 9, 1) + bytes([tsresol]) + b"\x00\x00\x00"
        idb_body += struct.pack(endian + "HH", 0, 0)
    out += block(1, idb_body)
    for index, packet in enumerate(packets, start=1):
        ticks = 1700000000000000 + index * 1000
        body = struct.pack(
            endian + "IIIII",
            0,
            ticks >> 32,
            ticks & 0xFFFFFFFF,
            len(packet),
            len(packet),
        )
        body += packet + b"\x00" * ((-len(packet)) % 4)
        out += block(6, body)
    return out


def _demo_packets() -> list[bytes]:
    scan = [
        _eth(_ipv4("203.0.113.10", "198.51.100.20", 6, _tcp(41000 + i, port, 0x02)))
        for i, port in enumerate([21, 22, 23, 25, 80])
    ]
    http = _eth(
        _ipv4(
            "203.0.113.10",
            "198.51.100.20",
            6,
            _tcp(42000, 80, 0x18, b"GET /status HTTP/1.1\r\nHost: demo\r\n\r\n"),
        )
    )
    dns = _eth(_ipv4("192.0.2.53", "192.0.2.10", 17, _udp(53000, 53, _dns_query("Example.COM"))))
    return scan + [http, dns]


def test_classic_pcap_triage_and_findings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "demo.pcap"
    path.write_bytes(_pcap(_demo_packets()))
    exit_code = main([str(path)])
    out = capsys.readouterr().out
    assert exit_code == 0
    assert "format: pcap little-endian microsecond" in out
    assert "linktypes: Ethernet" in out
    assert "packets: 7" in out
    assert "dns queries: example.com" in out
    assert "[medium] tcp-syn-scan" in out
    assert "sent SYN to 5 ports" in out
    assert "[low] cleartext: cleartext http protocol traffic observed" in out
    assert "flows:" in out

    strict_code = main([str(path), "--strict"])
    assert strict_code == 2


def test_json_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "demo.pcap"
    path.write_bytes(_pcap(_demo_packets()))
    assert main([str(path), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["format"]["name"] == "pcap"
    assert data["packets"] == 7
    assert data["dns_queries"] == ["example.com"]
    assert data["protocols"] == {"TCP": 6, "UDP": 1, "ICMP": 0, "OTHER": 0}
    assert data["findings"][0]["code"] == "tcp-syn-scan"
    assert len(data["flows"]) == 7


def test_big_endian_nanosecond_and_no_findings(tmp_path: Path) -> None:
    packet = _eth(_ipv4("192.0.2.1", "192.0.2.2", 6, _tcp(50000, 443, 0x02)))
    data = _pcap([packet], endian=">", nano=True)
    capture = parse_capture(data)
    assert capture.endian == "big"
    assert capture.resolution == "nanosecond"
    assert capture.packets[0].timestamp == pytest.approx(1700000001.5)
    triage = analyze(capture)
    assert triage.findings == ()
    assert triage.protocol_counts["TCP"] == 1


def test_pcapng_enhanced_packet_and_big_endian(tmp_path: Path) -> None:
    packets = _demo_packets()
    data = _pcapng(packets, big_endian=True, tsresol=9)
    capture = parse_capture(data)
    assert capture.format_name == "pcapng"
    assert capture.endian == "big"
    assert len(capture.packets) == 7
    assert capture.packets[0].timestamp == pytest.approx(1700000.000001)
    triage = analyze(capture)
    assert triage.protocol_counts["TCP"] == 6
    assert triage.dns_queries == ("example.com",)


def test_pcapng_simple_packet_and_skip_unknown_block() -> None:
    endian = "<"
    bom = b"\x4d\x3c\x2b\x1a"

    def block(block_type: int, body: bytes) -> bytes:
        pad = (-len(body)) % 4
        total = 12 + len(body) + pad
        return (
            struct.pack(endian + "II", block_type, total)
            + body
            + b"\x00" * pad
            + struct.pack(endian + "I", total)
        )

    out = block(0x0A0D0D0A, bom + struct.pack(endian + "HHq", 1, 0, -1))
    out += block(1, struct.pack(endian + "HHI", 1, 0, 65535))
    out += block(0x0BAD, b"ignored")
    packet = _eth(_ipv4("192.0.2.1", "192.0.2.2", 6, _tcp(1, 2, 0x02)))
    out += block(3, struct.pack(endian + "I", len(packet)) + packet)
    capture = parse_capture(out)
    assert len(capture.packets) == 1
    assert capture.packets[0].timestamp == 0.0
    assert analyze(capture).flows[0].dport == 2


@pytest.mark.parametrize(
    "data, message",
    [
        (b"", "empty or truncated"),
        (b"not-a-capture", "unrecognized capture format"),
        (b"\x0a\x0d\x0d\x0a" + b"\x00" * 10, "truncated pcapng section header"),
        (_pcap([], linktype=999), "unsupported link type 999"),
    ],
)
def test_parse_errors(data: bytes, message: str) -> None:
    with pytest.raises(PcapError, match=message):
        parse_capture(data)


def test_truncated_classic_capture() -> None:
    header = _pcap([])
    with pytest.raises(PcapError, match="truncated pcap global header"):
        parse_capture(header[:10])
    with pytest.raises(PcapError, match="truncated packet data"):
        parse_capture(header + struct.pack("<IIII", 1, 0, 100, 100) + b"x")


def test_pcapng_truncated_and_bad_blocks() -> None:
    valid = _pcapng([_eth(_ipv4("192.0.2.1", "192.0.2.2", 17, _udp(1, 2, b"")))])
    with pytest.raises(PcapError, match="invalid pcapng block length"):
        parse_capture(valid[:-2])
    # Two concatenated sections are valid pcapng and each section resets the
    # interface numbering.
    both = parse_capture(valid + valid)
    assert len(both.packets) == 2
    bad_bom = bytearray(valid)
    bad_bom[8:12] = b"XXXX"
    with pytest.raises(PcapError, match="byte-order magic"):
        parse_capture(bytes(bad_bom))
    mismatch = bytearray(valid)
    mismatch[-4:] = struct.pack("<I", 999)
    with pytest.raises(PcapError, match="length mismatch"):
        parse_capture(bytes(mismatch))


def test_pcapng_epb_unknown_interface_and_truncated_packet() -> None:
    valid = bytearray(_pcapng([_eth(_ipv4("192.0.2.1", "192.0.2.2", 17, _udp(1, 2, b"")))]))
    # EPB starts after SHB (28 bytes) and IDB (20 bytes): interface id is at offset 56.
    assert struct.unpack("<I", valid[56:60])[0] == 0
    bad_iface = bytearray(valid)
    bad_iface[56:60] = struct.pack("<I", 3)
    with pytest.raises(PcapError, match="unknown interface"):
        parse_capture(bytes(bad_iface))
    # SHB + IDB only (28 + 20 bytes) with an EPB that claims too much data.
    endian = "<"
    bom = b"\x4d\x3c\x2b\x1a"

    def block(block_type: int, body: bytes) -> bytes:
        total = 12 + len(body)
        return (
            struct.pack(endian + "II", block_type, total) + body + struct.pack(endian + "I", total)
        )

    out = block(0x0A0D0D0A, bom + struct.pack(endian + "HHq", 1, 0, -1))
    out += block(1, struct.pack(endian + "HHI", 1, 0, 65535))
    out += block(6, struct.pack(endian + "IIIII", 0, 0, 0, 200, 200))
    with pytest.raises(PcapError, match="truncated pcapng packet data"):
        parse_capture(out)


def test_decode_variants() -> None:
    # Linux cooked capture (linktype 113).
    ip = _ipv4("192.0.2.1", "192.0.2.2", 17, _udp(1234, 53, _dns_query("a.example")))
    sll = b"\x00" * 14 + struct.pack("!H", 0x0800) + ip
    decoded = decode_packet(sll, 113)
    assert decoded is not None
    assert decoded.dns_query == "a.example"
    assert decode_packet(b"\x00" * 8, 113) is None
    # VLAN-tagged Ethernet ICMP.
    icmp = _eth(_ipv4("192.0.2.1", "192.0.2.2", 1, b"\x08\x00"), vlan=True)
    decoded_icmp = decode_packet(icmp, 1)
    assert decoded_icmp is not None
    assert decoded_icmp.protocol == "ICMP"
    # IPv6 UDP DNS.
    dns_payload = _udp(5353, 53, _dns_query("v6.example"))
    ipv6 = _eth(_ipv6("2001:db8::1", "2001:db8::2", 17, dns_payload), ethertype=0x86DD)
    decoded_v6 = decode_packet(ipv6, 1)
    assert decoded_v6 is not None
    assert decoded_v6.src == "2001:db8::1"
    assert decoded_v6.dns_query == "v6.example"
    # Raw IP link types.
    assert decode_packet(ip, 228) is not None
    assert decode_packet(_ipv6("2001:db8::1", "2001:db8::2", 58, b""), 229) is not None
    assert decode_packet(b"", 101) is None
    assert decode_packet(ip, 101) is not None
    assert decode_packet(b"\x00" * 20, 101) is None
    assert decode_packet(b"\x00" * 10, 1) is None
    assert decode_packet(ip, 999) is None


def test_decode_malformed_and_other_protocols() -> None:
    short_tcp = _eth(_ipv4("192.0.2.1", "192.0.2.2", 6, b"\x00" * 4))
    decoded = decode_packet(short_tcp, 1)
    assert decoded is not None and decoded.protocol == "OTHER"
    short_udp = _eth(_ipv4("192.0.2.1", "192.0.2.2", 17, b"\x00" * 4))
    decoded_udp = decode_packet(short_udp, 1)
    assert decoded_udp is not None and decoded_udp.protocol == "OTHER"
    gre = _eth(_ipv4("192.0.2.1", "192.0.2.2", 47, b""))
    decoded_gre = decode_packet(gre, 1)
    assert decoded_gre is not None and decoded_gre.protocol == "OTHER"
    arp = _eth(b"\x00" * 28, ethertype=0x0806)
    assert decode_packet(arp, 1) is None
    fragment = _eth(_ipv4("192.0.2.1", "192.0.2.2", 6, _tcp(1, 2, 0x02), flags_frag=1))
    frag_decoded = decode_packet(fragment, 1)
    assert frag_decoded is not None and frag_decoded.protocol == "OTHER"


def test_dns_edge_cases() -> None:
    response = struct.pack("!HHHHHH", 1, 0x8180, 1, 0, 0, 0) + b"\x07example\x00\x00\x01\x00\x01"
    assert (
        decode_packet(_eth(_ipv4("192.0.2.53", "192.0.2.10", 17, _udp(53, 5000, response))), 1)
        is not None
    )
    bad_len = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x20abc"
    assert (
        decode_packet(_eth(_ipv4("192.0.2.10", "192.0.2.53", 17, _udp(5000, 53, bad_len))), 1)
        is not None
    )
    pointer = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c"
    assert (
        decode_packet(_eth(_ipv4("192.0.2.10", "192.0.2.53", 17, _udp(5000, 53, pointer))), 1)
        is not None
    )
    no_zero = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x01a"
    assert (
        decode_packet(_eth(_ipv4("192.0.2.10", "192.0.2.53", 17, _udp(5000, 53, no_zero))), 1)
        is not None
    )
    root = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x00"
    assert (
        decode_packet(_eth(_ipv4("192.0.2.10", "192.0.2.53", 17, _udp(5000, 53, root))), 1)
        is not None
    )


def test_high_volume_scan_and_flow_cap() -> None:
    packets = []
    for port in range(1, 25):
        packets.append(
            _eth(_ipv4("203.0.113.5", "198.51.100.9", 6, _tcp(10000 + port, port, 0x02)))
        )
    capture = parse_capture(_pcap(packets))
    triage = analyze(capture)
    assert triage.findings[0].severity == "high"
    text = render_text("scan.pcap", triage)
    assert "[high] tcp-syn-scan" in text
    assert "more flows (use --json for all)" in text


def test_cleartext_telnet_and_icmp() -> None:
    packets = [
        _eth(_ipv4("192.0.2.1", "192.0.2.2", 6, _tcp(40000, 23, 0x18, b"login: "))),
        _eth(_ipv4("192.0.2.1", "192.0.2.2", 1, b"\x08\x00")),
        b"\x00" * 10,
    ]
    triage = analyze(parse_capture(_pcap(packets)))
    assert triage.protocol_counts == {"TCP": 1, "UDP": 0, "ICMP": 1, "OTHER": 1}
    assert any(
        finding.message == "cleartext telnet protocol traffic observed"
        for finding in triage.findings
    )
    text = render_text("sample.pcap", triage)
    assert "icmp=1 other=1" in text


def test_empty_capture_and_cli_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    empty = tmp_path / "empty.pcap"
    empty.write_bytes(_pcap([]))
    assert main([str(empty)]) == 0
    out = capsys.readouterr().out
    assert "packets: 0" in out
    assert "dns queries: none" in out
    assert "findings: 0" in out
    assert main([str(tmp_path / "missing.pcap")]) == 1
    assert "error: cannot read" in capsys.readouterr().err
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"nope")
    assert main([str(bad)]) == 1
    assert "error: unrecognized capture format" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert str(exc.value.code) == "0"
    assert capsys.readouterr().out.strip() == f"pcap-triage {__version__}"


def test_report_roundtrip_uses_base64_marker(tmp_path: Path) -> None:
    # Keep a tiny base64 round-trip in the test data path to exercise report stability.
    packet = _eth(_ipv4("192.0.2.1", "192.0.2.2", 6, _tcp(123, 456, 0x02)))
    encoded = base64.b64encode(_pcap([packet]))
    capture = parse_capture(base64.b64decode(encoded))
    triage = analyze(capture)
    assert triage.flows[0].packets == 1


def test_host_sweep_flag_anomaly_fragmentation_and_extra_cleartext() -> None:
    packets = [
        _eth(_ipv4("203.0.113.7", f"198.51.100.{index}", 6, _tcp(30000, 445, 0x02)))
        for index in range(1, 7)
    ]
    packets += [
        _eth(_ipv4("203.0.113.7", "198.51.100.1", 6, _tcp(30000, 445, 0x00))),
        _eth(_ipv4("203.0.113.7", "198.51.100.1", 6, _tcp(30000, 445, 0x29))),
        _eth(_ipv4("203.0.113.7", "198.51.100.1", 6, _tcp(30001, 6379, 0x18, b"AUTH x\r\n"))),
        _eth(_ipv4("203.0.113.7", "198.51.100.1", 17, _udp(5000, 53, b"\x00" * 12), flags_frag=1)),
    ]
    triage = analyze(parse_capture(_pcap(packets)))
    codes = {finding.code: finding for finding in triage.findings}
    assert codes["tcp-host-sweep"].severity == "medium"
    assert "port 445 on 6 hosts" in codes["tcp-host-sweep"].message
    assert codes["tcp-flag-anomaly"].severity == "medium"
    assert "null" in codes["tcp-flag-anomaly"].message
    assert "xmas" in codes["tcp-flag-anomaly"].message
    assert codes["ip-fragmentation"].severity == "low"
    assert "1 fragmented IP packets" in codes["ip-fragmentation"].message
    assert codes["cleartext"].message == "cleartext redis protocol traffic observed"


def test_ipv4_first_fragment_and_ipv6_extension_headers() -> None:
    first_fragment = _eth(
        _ipv4("192.0.2.1", "192.0.2.2", 6, _tcp(40000, 80, 0x02), flags_frag=0x2000)
    )
    decoded = decode_packet(first_fragment, 1)
    assert decoded is not None
    assert decoded.protocol == "TCP"
    assert decoded.dport == 80
    assert decoded.fragmented is True
    non_first = _eth(_ipv4("192.0.2.1", "192.0.2.2", 6, b"\x00" * 8, flags_frag=0x0008))
    decoded_non_first = decode_packet(non_first, 1)
    assert decoded_non_first is not None
    assert decoded_non_first.protocol == "OTHER"

    udp = _udp(1234, 53, _dns_query("ext.example"))
    hop_by_hop = struct.pack("!BB", 17, 0) + b"\x00" * 6
    ipv6_ext = _eth(_ipv6("2001:db8::1", "2001:db8::2", 0, hop_by_hop + udp), ethertype=0x86DD)
    decoded_ext = decode_packet(ipv6_ext, 1)
    assert decoded_ext is not None
    assert decoded_ext.protocol == "UDP"
    assert decoded_ext.dns_query == "ext.example"
    assert decoded_ext.fragmented is False

    frag_header = struct.pack("!BBH", 17, 0, 0x0008) + b"\x00" * 4
    ipv6_frag = _eth(
        _ipv6("2001:db8::1", "2001:db8::2", 44, frag_header + b"\x00" * 8), ethertype=0x86DD
    )
    decoded_frag = decode_packet(ipv6_frag, 1)
    assert decoded_frag is not None
    assert decoded_frag.protocol == "OTHER"
    assert decoded_frag.fragmented is True

    first_v6_frag = struct.pack("!BBH", 17, 0, 0x0000) + b"\x00" * 4
    ipv6_first = _eth(
        _ipv6("2001:db8::1", "2001:db8::2", 44, first_v6_frag + udp), ethertype=0x86DD
    )
    decoded_first = decode_packet(ipv6_first, 1)
    assert decoded_first is not None
    assert decoded_first.protocol == "UDP"
    assert decoded_first.fragmented is True
    assert decoded_first.dns_query == "ext.example"


def test_multi_file_directory_stdin_and_strict(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    captures = tmp_path / "caps"
    nested = captures / "nested"
    nested.mkdir(parents=True)
    (captures / "demo.pcap").write_bytes(_pcap(_demo_packets()))
    (nested / "clean.cap").write_bytes(
        _pcap([_eth(_ipv4("192.0.2.1", "192.0.2.2", 6, _tcp(50000, 443, 0x02)))])
    )
    (captures / "notes.txt").write_text("ignore", encoding="utf-8")

    assert main([str(captures)]) == 0
    out = capsys.readouterr().out
    assert "== " in out
    assert "demo.pcap" in out and "clean.cap" in out
    assert "notes.txt" not in out
    assert "total captures: 2, total findings:" in out

    assert main([str(captures), "--strict"]) == 2
    capsys.readouterr()

    assert main([str(captures), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["file_count"] == 2
    assert data["finding_count"] >= 2
    assert len(data["files"]) == 2

    bad = captures / "bad.pcapng"
    bad.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 10)
    assert main([str(captures)]) == 1
    captured = capsys.readouterr()
    assert "bad.pcapng" in captured.err
    assert "truncated pcapng section header" in captured.err
    bad.unlink()

    empty = tmp_path / "empty"
    empty.mkdir()
    assert main([str(empty)]) == 1
    assert "contains no capture files" in capsys.readouterr().err

    stdin = io.BytesIO(_pcap(_demo_packets()))
    monkeypatch.setattr(sys, "stdin", type("FakeStdin", (), {"buffer": stdin})())
    assert main(["-", "--json", "--strict"]) == 2
    stdin_data = json.loads(capsys.readouterr().out)
    assert stdin_data["file"] == "-"
    assert stdin_data["packets"] == 7


def test_fuzz_mutated_captures_raise_or_parse() -> None:
    rng = random.Random(1337)
    seeds = [_pcap(_demo_packets()), _pcapng(_demo_packets())]
    for seed in seeds:
        for _ in range(150):
            mutated = bytearray(seed)
            for _ in range(rng.randint(1, 5)):
                mutated[rng.randrange(len(mutated))] = rng.randrange(256)
            try:
                capture = parse_capture(bytes(mutated))
            except PcapError:
                continue
            triage = analyze(capture)
            assert triage.protocol_counts["TCP"] >= 0
        for size in range(0, 30):
            with contextlib.suppress(PcapError):
                parse_capture(seed[:size])
    for _ in range(300):
        payload = bytes(rng.randrange(256) for _ in range(rng.randint(0, 80)))
        with contextlib.suppress(PcapError):
            parse_capture(payload)
