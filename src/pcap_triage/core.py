"""Capture parsing, packet decoding and triage analysis."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass

PCAP_MAGICS: dict[bytes, tuple[str, str]] = {
    b"\xd4\xc3\xb2\xa1": ("<", "microsecond"),
    b"\xa1\xb2\xc3\xd4": (">", "microsecond"),
    b"\x4d\x3c\xb2\xa1": ("<", "nanosecond"),
    b"\xa1\xb2\x3c\x4d": (">", "nanosecond"),
}

LINKTYPE_NAMES: dict[int, str] = {
    1: "Ethernet",
    113: "Linux cooked",
    101: "Raw IP",
    228: "Raw IPv4",
    229: "Raw IPv6",
}

CLEARTEXT_PORTS: dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    23: "telnet",
    25: "smtp",
    80: "http",
    110: "pop3",
    143: "imap",
    389: "ldap",
    3306: "mysql",
    5432: "postgres",
    6379: "redis",
    11211: "memcached",
}

SCAN_PORT_THRESHOLD = 5
SCAN_HOST_THRESHOLD = 5
HTTP_METHODS = (
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
)
SEVERITY_RANK: dict[str, int] = {"high": 0, "medium": 1, "low": 2}

# TCP flag combinations that do not belong to a normal connection setup.
ANOMALOUS_TCP_FLAGS: dict[int, str] = {
    0x00: "null",
    0x01: "fin-only",
    0x29: "xmas",
    0x03: "syn-fin",
    0x06: "syn-rst",
    0x07: "syn-rst-fin",
}

IPV6_EXTENSION_HEADERS = frozenset({0, 43, 44, 60, 135, 139, 140})


class PcapError(ValueError):
    """Raised when a capture cannot be parsed."""


@dataclass(frozen=True)
class RawPacket:
    number: int
    timestamp: float
    data: bytes
    original_length: int
    linktype: int


@dataclass(frozen=True)
class Capture:
    format_name: str
    endian: str
    resolution: str
    linktypes: tuple[str, ...]
    packets: tuple[RawPacket, ...]
    captured_bytes: int
    original_bytes: int


@dataclass(frozen=True)
class DecodedPacket:
    src: str
    dst: str
    protocol: str
    sport: int | None
    dport: int | None
    tcp_flags: int
    payload_len: int
    dns_query: str | None
    fragmented: bool = False
    http_request: bool = False


@dataclass(frozen=True)
class Flow:
    protocol: str
    src: str
    sport: int | None
    dst: str
    dport: int | None
    packets: int
    payload_bytes: int


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    message: str


@dataclass(frozen=True)
class Triage:
    capture: Capture
    flows: tuple[Flow, ...]
    dns_queries: tuple[str, ...]
    protocol_counts: dict[str, int]
    findings: tuple[Finding, ...]


def _parse_classic(data: bytes) -> Capture:
    magic = data[:4]
    endian, resolution = PCAP_MAGICS[magic]
    if len(data) < 24:
        raise PcapError("truncated pcap global header")
    _major, _minor, _zone, _sigfigs, _snaplen, network = struct.unpack(
        endian + "HHiIII", data[4:24]
    )
    linktype = network & 0x0FFFFFFF
    if linktype not in LINKTYPE_NAMES:
        raise PcapError(f"unsupported link type {linktype}")
    divisor = 1_000_000_000 if resolution == "nanosecond" else 1_000_000
    offset = 24
    packets: list[RawPacket] = []
    while offset < len(data):
        if len(data) - offset < 16:
            raise PcapError(f"truncated packet header at offset {offset}")
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(
            endian + "IIII", data[offset : offset + 16]
        )
        offset += 16
        if incl_len > len(data) - offset:
            raise PcapError(f"truncated packet data at packet {len(packets) + 1}")
        payload = data[offset : offset + incl_len]
        offset += incl_len
        packets.append(
            RawPacket(
                number=len(packets) + 1,
                timestamp=ts_sec + ts_frac / divisor,
                data=payload,
                original_length=orig_len,
                linktype=linktype,
            )
        )
    return Capture(
        format_name="pcap",
        endian="little" if endian == "<" else "big",
        resolution=resolution,
        linktypes=(LINKTYPE_NAMES[linktype],),
        packets=tuple(packets),
        captured_bytes=sum(len(packet.data) for packet in packets),
        original_bytes=sum(packet.original_length for packet in packets),
    )


def _pcapng_timestamp(ticks: int, resolution: int) -> float:
    if resolution & 0x80:
        return ticks / float(1 << (resolution & 0x7F))
    return ticks / (10.0**resolution)


def _parse_pcapng(data: bytes) -> Capture:
    if len(data) < 28:
        raise PcapError("truncated pcapng section header")
    offset = 0
    endian = "<"
    section_seen = False
    section_endian = "<"
    interfaces: list[tuple[int, int, int]] = []
    packets: list[RawPacket] = []
    while offset < len(data):
        if len(data) - offset < 12:
            raise PcapError("truncated pcapng block")
        raw_type = data[offset : offset + 4]
        if raw_type == b"\x0a\x0d\x0d\x0a":
            if len(data) - offset < 28:
                raise PcapError("truncated pcapng section header")
            bom = data[offset + 8 : offset + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise PcapError("invalid pcapng byte-order magic")
            total = struct.unpack(endian + "I", data[offset + 4 : offset + 8])[0]
            if total < 28 or total % 4 != 0 or offset + total > len(data):
                raise PcapError("invalid pcapng section length")
            trailing = struct.unpack(endian + "I", data[offset + total - 4 : offset + total])[0]
            if trailing != total:
                raise PcapError("pcapng block length mismatch")
            if not section_seen:
                section_endian = endian
                section_seen = True
            # A new section starts a fresh interface numbering space.
            interfaces = []
            offset += total
            continue
        if not section_seen:
            raise PcapError("pcapng capture does not start with a section header")
        block_type, total = struct.unpack(endian + "II", data[offset : offset + 8])
        if total < 12 or total % 4 != 0 or offset + total > len(data):
            raise PcapError("invalid pcapng block length")
        trailing = struct.unpack(endian + "I", data[offset + total - 4 : offset + total])[0]
        if trailing != total:
            raise PcapError("pcapng block length mismatch")
        body = data[offset + 8 : offset + total - 4]
        if block_type == 1:
            if len(body) < 8:
                raise PcapError("truncated pcapng interface description")
            linktype, _reserved, snaplen = struct.unpack(endian + "HHI", body[:8])
            if linktype not in LINKTYPE_NAMES:
                raise PcapError(f"unsupported link type {linktype}")
            tsresol = 6
            opt_off = 8
            while opt_off + 4 <= len(body):
                code, olen = struct.unpack(endian + "HH", body[opt_off : opt_off + 4])
                opt_off += 4
                if code == 0:
                    break
                if opt_off + olen > len(body):
                    raise PcapError("truncated pcapng option")
                value = body[opt_off : opt_off + olen]
                opt_off += (olen + 3) & ~3
                if opt_off > len(body):
                    raise PcapError("truncated pcapng option padding")
                if code == 9 and olen >= 1:
                    tsresol = value[0]
            interfaces.append((linktype, tsresol, snaplen))
        elif block_type == 6:
            if len(body) < 20:
                raise PcapError("truncated pcapng packet block")
            interface_id, ts_high, ts_low, cap_len, orig_len = struct.unpack(
                endian + "IIIII", body[:20]
            )
            if interface_id >= len(interfaces):
                raise PcapError("packet references unknown interface")
            if 20 + cap_len > len(body):
                raise PcapError("truncated pcapng packet data")
            linktype, tsresol, _snaplen = interfaces[interface_id]
            ticks = (ts_high << 32) | ts_low
            payload = body[20 : 20 + cap_len]
            packets.append(
                RawPacket(
                    number=len(packets) + 1,
                    timestamp=_pcapng_timestamp(ticks, tsresol),
                    data=payload,
                    original_length=orig_len,
                    linktype=linktype,
                )
            )
        elif block_type == 3:
            if len(body) < 4:
                raise PcapError("truncated pcapng simple packet block")
            if not interfaces:
                raise PcapError("packet references unknown interface")
            orig_len = struct.unpack(endian + "I", body[:4])[0]
            linktype, _tsresol, snaplen = interfaces[0]
            cap_len = min(orig_len, snaplen) if snaplen else orig_len
            if 4 + cap_len > len(body):
                raise PcapError("truncated pcapng packet data")
            packets.append(
                RawPacket(
                    number=len(packets) + 1,
                    timestamp=0.0,
                    data=body[4 : 4 + cap_len],
                    original_length=orig_len,
                    linktype=linktype,
                )
            )
        offset += total
    if not section_seen:
        raise PcapError("pcapng capture does not start with a section header")
    names = tuple(dict.fromkeys(LINKTYPE_NAMES[item[0]] for item in interfaces))
    carried = sum(len(packet.data) for packet in packets)
    return Capture(
        format_name="pcapng",
        endian="little" if section_endian == "<" else "big",
        resolution="pcapng",
        linktypes=names or ("unknown",),
        packets=tuple(packets),
        captured_bytes=carried,
        original_bytes=sum(packet.original_length for packet in packets),
    )


def parse_capture(data: bytes) -> Capture:
    """Parse a classic pcap or pcapng buffer into raw packets."""
    if len(data) < 4:
        raise PcapError("capture is empty or truncated")
    magic = data[:4]
    if magic in PCAP_MAGICS:
        return _parse_classic(data)
    if magic == b"\x0a\x0d\x0d\x0a":
        return _parse_pcapng(data)
    raise PcapError("unrecognized capture format")


def _link_payload(data: bytes, linktype: int) -> tuple[int, bytes] | None:
    if linktype in {0, 108}:
        if len(data) < 4:
            return None
        family = struct.unpack("<I", data[:4])[0]
        if family not in {2, 10, 24, 28, 30}:
            family = struct.unpack(">I", data[:4])[0]
        if family == 2:
            return 0x0800, data[4:]
        if family in {10, 24, 28, 30}:
            return 0x86DD, data[4:]
        return None
    if linktype == 276:
        if len(data) < 20:
            return None
        return struct.unpack("!H", data[:2])[0], data[20:]
    if linktype == 1:
        if len(data) < 14:
            return None
        ethertype = struct.unpack("!H", data[12:14])[0]
        offset = 14
        while ethertype in {0x8100, 0x88A8}:
            if len(data) < offset + 4:
                return None
            ethertype = struct.unpack("!H", data[offset + 2 : offset + 4])[0]
            offset += 4
        return ethertype, data[offset:]
    if linktype == 113:
        if len(data) < 16:
            return None
        return struct.unpack("!H", data[14:16])[0], data[16:]
    if linktype == 101:
        if not data:
            return None
        version = data[0] >> 4
        if version == 4:
            return 0x0800, data
        if version == 6:
            return 0x86DD, data
        return None
    if linktype == 228:
        return 0x0800, data
    if linktype == 229:
        return 0x86DD, data
    return None


def _decode_ipv6_l4(data: bytes, next_header: int) -> tuple[int, bytes, bool]:
    """Walk IPv6 extension headers and return (proto, l4, non_first_fragment)."""

    offset = 40
    fragmented = False
    # Bound the walk so a crafted chain of headers cannot loop.
    for _ in range(16):
        if next_header in IPV6_EXTENSION_HEADERS:
            if offset + 2 > len(data):
                return next_header, b"", False
            following = data[offset]
            header_len = (data[offset + 1] + 1) * 8
            if offset + header_len > len(data):
                return next_header, b"", False
            if next_header == 44:
                if header_len < 8:
                    return following, b"", False
                frag_field = struct.unpack("!H", data[offset + 2 : offset + 4])[0]
                if frag_field & 0xFFF8:
                    return following, b"", True
                fragmented = True
            offset += header_len
            next_header = following
            continue
        if next_header == 51:  # Authentication Header
            if offset + 2 > len(data):
                return next_header, b"", False
            following = data[offset]
            header_len = (data[offset + 1] + 2) * 4
            if offset + header_len > len(data):
                return next_header, b"", False
            offset += header_len
            next_header = following
            continue
        break
    return next_header, data[offset:], fragmented


def _decode_ip(data: bytes, ethertype: int) -> tuple[str, str, int, bytes, bool] | None:
    if ethertype == 0x0800:
        if len(data) < 20 or data[0] >> 4 != 4:
            return None
        ihl = (data[0] & 0x0F) * 4
        if ihl < 20 or len(data) < ihl:
            return None
        total_len = struct.unpack("!H", data[2:4])[0]
        if total_len == 0 or total_len > len(data):
            total_len = len(data)
        if total_len < ihl:
            return None
        flags_frag = struct.unpack("!H", data[6:8])[0]
        frag_offset = flags_frag & 0x1FFF
        more_fragments = bool(flags_frag & 0x2000)
        proto = data[9]
        src = socket.inet_ntop(socket.AF_INET, data[12:16])
        dst = socket.inet_ntop(socket.AF_INET, data[16:20])
        fragmented = frag_offset != 0 or more_fragments
        # Non-first fragments carry no transport header.
        l4 = data[ihl:total_len] if frag_offset == 0 else b""
        return src, dst, proto, l4, fragmented
    if ethertype == 0x86DD:
        if len(data) < 40 or data[0] >> 4 != 6:
            return None
        payload_len = struct.unpack("!H", data[4:6])[0]
        end = min(len(data), 40 + payload_len) if payload_len else len(data)
        src = socket.inet_ntop(socket.AF_INET6, data[8:24])
        dst = socket.inet_ntop(socket.AF_INET6, data[24:40])
        proto, l4, fragmented = _decode_ipv6_l4(data[:end], data[6])
        return src, dst, proto, l4, fragmented
    return None


def _dns_query(payload: bytes) -> str | None:
    if len(payload) < 12:
        return None
    flags = struct.unpack("!H", payload[2:4])[0]
    qdcount = struct.unpack("!H", payload[4:6])[0]
    if flags & 0x8000 or qdcount == 0:
        return None
    labels: list[str] = []
    offset = 12
    consumed = 0
    while offset < len(payload):
        length = payload[offset]
        if length == 0:
            return ".".join(labels) if labels else None
        if length & 0xC0:
            return None
        offset += 1
        if offset + length > len(payload):
            return None
        labels.append(payload[offset : offset + length].decode("ascii", errors="replace").lower())
        offset += length
        consumed += length + 1
        if consumed > 255:
            return None
    return None


def decode_packet(data: bytes, linktype: int) -> DecodedPacket | None:
    """Decode Ethernet, Linux cooked or raw IP into a compact packet view."""
    link = _link_payload(data, linktype)
    if link is None:
        return None
    ethertype, payload = link
    net = _decode_ip(payload, ethertype)
    if net is None:
        return None
    src, dst, proto, l4, fragmented = net
    if proto == 6:
        if len(l4) < 20:
            return DecodedPacket(src, dst, "OTHER", None, None, 0, 0, None, fragmented)
        sport, dport = struct.unpack("!HH", l4[:4])
        doff = (l4[12] >> 4) * 4
        if doff < 20 or doff > len(l4):
            return DecodedPacket(src, dst, "OTHER", None, None, 0, 0, None, fragmented)
        flags = l4[13]
        payload_len = len(l4) - doff
        http_request = l4[doff : doff + 12].startswith(HTTP_METHODS)
        return DecodedPacket(
            src, dst, "TCP", sport, dport, flags, payload_len, None, fragmented, http_request
        )
    if proto == 17:
        if len(l4) < 8:
            return DecodedPacket(src, dst, "OTHER", None, None, 0, 0, None, fragmented)
        sport, dport, udp_len = struct.unpack("!HHH", l4[:6])
        payload = l4[8 : min(len(l4), udp_len)] if udp_len >= 8 else b""
        query = _dns_query(payload) if sport == 53 or dport == 53 else None
        return DecodedPacket(src, dst, "UDP", sport, dport, 0, len(payload), query, fragmented)
    if proto == 1:
        return DecodedPacket(src, dst, "ICMP", None, None, 0, 0, None, fragmented)
    if proto == 58:
        return DecodedPacket(src, dst, "ICMP", None, None, 0, 0, None, fragmented)
    return DecodedPacket(src, dst, "OTHER", None, None, 0, 0, None, fragmented)


def _port_key(port: int | None) -> int:
    return -1 if port is None else port


def analyze(capture: Capture) -> Triage:
    """Build flows, DNS queries and findings from a parsed capture."""
    counts = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
    flows: dict[tuple[str, str, int | None, str, int | None], list[int]] = {}
    dns_queries: set[str] = set()
    syn_ports: dict[tuple[str, str], set[int]] = {}
    sweep_targets: dict[tuple[str, int], set[str]] = {}
    flag_anomalies: dict[tuple[str, str], set[str]] = {}
    fragmented_packets = 0
    cleartext: set[str] = set()
    http_requests = 0
    suspicious_dns: set[str] = set()
    for packet in capture.packets:
        decoded = decode_packet(packet.data, packet.linktype)
        if decoded is None:
            counts["OTHER"] += 1
            continue
        counts[decoded.protocol] += 1
        if decoded.fragmented:
            fragmented_packets += 1
        key = (
            decoded.protocol,
            decoded.src,
            decoded.sport,
            decoded.dst,
            decoded.dport,
        )
        stats = flows.setdefault(key, [0, 0])
        stats[0] += 1
        stats[1] += decoded.payload_len
        if decoded.dns_query:
            dns_queries.add(decoded.dns_query)
            dns_labels = decoded.dns_query.split(".")
            if (
                len(decoded.dns_query) > 120
                or max(map(len, dns_labels), default=0) > 50
                or len(dns_labels) >= 7
            ):
                suspicious_dns.add(decoded.dns_query)
        if decoded.http_request:
            http_requests += 1
        if decoded.protocol == "TCP":
            syn_only = bool(decoded.tcp_flags & 0x02) and not bool(decoded.tcp_flags & 0x10)
            if syn_only and decoded.dport is not None:
                syn_ports.setdefault((decoded.src, decoded.dst), set()).add(decoded.dport)
                if decoded.payload_len == 0:
                    sweep_targets.setdefault((decoded.src, decoded.dport), set()).add(decoded.dst)
            if decoded.payload_len == 0 and decoded.tcp_flags in ANOMALOUS_TCP_FLAGS:
                flag_anomalies.setdefault((decoded.src, decoded.dst), set()).add(
                    ANOMALOUS_TCP_FLAGS[decoded.tcp_flags]
                )
            if decoded.payload_len > 0:
                for port in (decoded.dport, decoded.sport):
                    if port in CLEARTEXT_PORTS:
                        cleartext.add(CLEARTEXT_PORTS[port])
    finding_list: list[Finding] = []
    for (src, dst), ports in sorted(syn_ports.items()):
        if len(ports) < SCAN_PORT_THRESHOLD:
            continue
        severity = "high" if len(ports) >= 20 else "medium"
        port_list = ", ".join(str(port) for port in sorted(ports))
        finding_list.append(
            Finding(
                code="tcp-syn-scan",
                severity=severity,
                message=(
                    f"TCP SYN scan pattern: {src} sent SYN to {len(ports)} ports "
                    f"on {dst} ({port_list})"
                ),
            )
        )
    sweep_items = sorted(
        sweep_targets.items(), key=lambda item: (item[0][0], _port_key(item[0][1]))
    )
    for (src, port), targets in sweep_items:
        if len(targets) < SCAN_HOST_THRESHOLD:
            continue
        severity = "high" if len(targets) >= 20 else "medium"
        finding_list.append(
            Finding(
                code="tcp-host-sweep",
                severity=severity,
                message=(
                    f"TCP host sweep pattern: {src} sent SYN to port {port} on {len(targets)} hosts"
                ),
            )
        )
    for (src, dst), flags in sorted(flag_anomalies.items()):
        labels = ", ".join(sorted(flags))
        finding_list.append(
            Finding(
                code="tcp-flag-anomaly",
                severity="medium",
                message=f"TCP flag anomaly from {src} to {dst}: {labels} packets without payload",
            )
        )
    if fragmented_packets:
        finding_list.append(
            Finding(
                code="ip-fragmentation",
                severity="low",
                message=f"{fragmented_packets} fragmented IP packets observed",
            )
        )
    for service in sorted(cleartext):
        finding_list.append(
            Finding(
                code="cleartext",
                severity="low",
                message=f"cleartext {service} protocol traffic observed",
            )
        )
    if http_requests:
        finding_list.append(
            Finding(
                code="cleartext-http",
                severity="low",
                message=f"{http_requests} cleartext HTTP request(s) observed",
            )
        )
    for query in sorted(suspicious_dns):
        finding_list.append(
            Finding(
                code="dns-suspicious-query",
                severity="medium",
                message=f"DNS query with long or deeply nested labels: {query[:80]}",
            )
        )
    finding_list.sort(key=lambda item: (SEVERITY_RANK[item.severity], item.code, item.message))
    flow_list = [
        Flow(
            protocol=key[0],
            src=key[1],
            sport=key[2],
            dst=key[3],
            dport=key[4],
            packets=value[0],
            payload_bytes=value[1],
        )
        for key, value in flows.items()
    ]
    flow_list.sort(
        key=lambda flow: (
            -flow.packets,
            flow.protocol,
            flow.src,
            _port_key(flow.sport),
            flow.dst,
            _port_key(flow.dport),
        )
    )
    return Triage(
        capture=capture,
        flows=tuple(flow_list),
        dns_queries=tuple(sorted(dns_queries)),
        protocol_counts=counts,
        findings=tuple(finding_list),
    )
