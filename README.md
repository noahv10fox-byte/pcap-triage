# pcap-triage

[![CI](https://github.com/noahv10fox-byte/pcap-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/pcap-triage/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.3.0_

`pcap-triage` reads classic PCAP and PCAPNG captures offline and prints a
compact triage view: format, packet and byte counts, protocol counts, flows,
DNS query names and heuristic findings. It flags TCP SYN scans, TCP host
sweeps, anomalous TCP flag packets, IP fragmentation and traffic to well-known
cleartext ports. It emits text or JSON and uses only the Python standard
library.

## Installation

```sh
python -m pip install -e .
pcap-triage --version
```

## Showcase

Input: a synthetic classic PCAP with seven packets: five TCP SYNs from
`203.0.113.10` to five ports on `198.51.100.20`, one HTTP request to port 80,
and one DNS query for `example.com`.

```console
$ pcap-triage demo.pcap
capture: demo.pcap
format: pcap little-endian microsecond
linktypes: Ethernet
packets: 7 (captured 431 bytes, original 431 bytes)
protocols: tcp=6 udp=1 icmp=0 other=0
flows: 7
dns queries: example.com
findings: 2
  [medium] tcp-syn-scan: TCP SYN scan pattern: 203.0.113.10 sent SYN to 5 ports on 198.51.100.20 (21, 22, 23, 25, 80)
  [low] cleartext: cleartext http protocol traffic observed
flows:
  TCP 203.0.113.10:41000 -> 198.51.100.20:21 packets=1 payload_bytes=0
  TCP 203.0.113.10:41001 -> 198.51.100.20:22 packets=1 payload_bytes=0
  TCP 203.0.113.10:41002 -> 198.51.100.20:23 packets=1 payload_bytes=0
  TCP 203.0.113.10:41003 -> 198.51.100.20:25 packets=1 payload_bytes=0
  TCP 203.0.113.10:41004 -> 198.51.100.20:80 packets=1 payload_bytes=0
  TCP 203.0.113.10:42000 -> 198.51.100.20:80 packets=1 payload_bytes=36
  UDP 192.0.2.53:53000 -> 192.0.2.10:53 packets=1 payload_bytes=29
```

A second capture with a sweep across hosts, NULL/XMAS packets, one fragmented
packet and a Redis banner produces, among others:

```text
  [medium] tcp-flag-anomaly: TCP flag anomaly from 203.0.113.7 to 198.51.100.1: null, xmas packets without payload
  [medium] tcp-host-sweep: TCP host sweep pattern: 203.0.113.7 sent SYN to port 445 on 6 hosts
  [low] cleartext: cleartext redis protocol traffic observed
  [low] ip-fragmentation: 1 fragmented IP packets observed
```

Batch and machine-readable use:

```sh
pcap-triage captures/                       # scans recursively for *.pcap, *.pcapng, *.cap
pcap-triage a.pcap b.pcapng --json          # {"file_count": 2, "finding_count": ..., "files": [...]}
cat demo.pcap | pcap-triage - --strict
```

- One input gives the 0.1 report shape (`file`, `format`, `packets`, ...).
  Multiple inputs or a directory give `file_count`, `finding_count` and
  `files`.
- Errors are printed per input; other inputs still get triaged. Exit code is 1
  when any input fails, 2 with `--strict` when any capture has findings, else
  0.

## What is parsed

- **Classic PCAP**: little- and big-endian files with microsecond or
  nanosecond timestamps, link type 1 (Ethernet), 113 (Linux cooked SLL), 101
  (raw IP), 228 (raw IPv4) and 229 (raw IPv6).
- **PCAPNG**: one or more sections (each section resets the interface list and
  selects its own endianness), Section Header Blocks, Interface Description
  Blocks (`if_tsresol` honored), Enhanced Packet Blocks and Simple Packet
  Blocks. Other block types are skipped after length validation. Block and
  option lengths are checked for truncation and trailing-length mismatch.
- **Link and network layers**: Ethernet with 802.1Q/802.1ad VLAN tags, Linux
  cooked SLL, raw IP, IPv4 and IPv6. IPv6 extension headers (hop-by-hop,
  routing, destination options, mobility, HIP, Shim6 and AH) are walked; the
  IPv6 fragment header is recognized so non-first fragments carry no transport
  header. First IPv4 fragments are decoded as their transport protocol.
- **Transport layers**: TCP ports, flags and payload length, UDP ports and
  payload length, ICMP (IPv4 protocol 1 and IPv6 next-header 58), and a
  generic `OTHER` category.
- **DNS queries**: first question name of UDP port 53 messages with the query
  flag set. Responses, TCP DNS and other records are not parsed.
- **Flows**: per protocol, addresses, ports, packet count and payload bytes.
  Text output shows up to 20 flows; JSON shows all flows.

## Findings

- `tcp-syn-scan` (medium, high at 20 or more distinct ports): one source sends
  SYN-without-ACK packets to at least 5 distinct destination ports on the same
  destination address.
- `tcp-host-sweep` (medium, high at 20 or more hosts): one source sends
  SYN-without-ACK packets without payload to the same destination port on at
  least 5 distinct hosts.
- `tcp-flag-anomaly` (medium): a source/destination pair sends empty packets
  with NULL (no flags), FIN-only, XMAS (FIN+PSH+URG), SYN+FIN, SYN+RST or
  SYN+RST+FIN flags. One finding lists the observed flag types.
- `ip-fragmentation` (low): one or more IPv4 or IPv6 fragmented packets were
  seen.
- `cleartext` (low, one per service): TCP payload is present on port 20, 21,
  23, 25, 80, 110, 143, 389, 3306, 5432, 6379 or 11211 (FTP data, FTP, Telnet,
  SMTP, HTTP, POP3, IMAP, LDAP, MySQL, PostgreSQL, Redis, Memcached).

Findings are sorted by severity, then code, then message.

## 0.3.0 additions

- Link-layer decoding for BSD loopback (`DLT_NULL`, linktype 0 and 108, both
  byte orders) and Linux cooked v2 (`SLL2`, linktype 276) in addition to
  Ethernet, SLL, raw IP, IPv4 and IPv6.
- New finding `cleartext-http` when a TCP payload starts with an HTTP method
  (`GET`, `POST`, `PUT`, `DELETE`, `HEAD`, `OPTIONS`, `PATCH`, `CONNECT`).
- New finding `dns-suspicious-query` when a DNS question name exceeds 120
  characters, has a label longer than 50 characters, or has seven or more
  labels.

```sh
pcap-triage capture.pcapng --json | grep -E 'cleartext-http|dns-suspicious'
```

## Limits

- This is a passive file reader. It does not capture live traffic, follow TCP
  streams, decrypt TLS, or reassemble IP fragments. Non-first fragments carry
  no transport header and are counted as `OTHER` (their `fragmented` flag is
  set).
- IPv6 extension-header walking stops after 16 headers; ICMPv6 error messages
  that embed the original IPv6 packet are not parsed further.
- Only the link types listed above are accepted. Other link types stop the
  parse with an error. Loopback/NULL link types (0, 108) are not supported.
- PCAPNG support covers SHB, IDB, EPB and SPB blocks. Obsolete Packet Blocks
  (type 2), name resolution, interface statistics and custom blocks are
  skipped. SPB packets use interface 0 and get timestamp 0.0 because the block
  has no timestamp.
- DNS parsing reads only the first question name in a UDP query. It does not
  handle DNS compression pointers in the question, TCP DNS, response records
  or malformed DNS messages, and it only returns the name.
- Cleartext findings are port-based and require a non-empty TCP payload. The
  tool does not inspect application content, so any traffic on those ports can
  trigger the finding, and cleartext protocols on other ports are missed.
- SYN scan, host sweep and flag-anomaly detection are simple counters without
  time windows. They do not exclude legitimate load tests, health checks or
  Nmap-style discovery, and do not prove that a scan happened. Distributing
  probes across sources, ports or time can avoid the checks.
- Non-IP Ethernet frames and malformed short packets are ignored or counted as
  `OTHER`; they do not stop the parse. Truncated PCAP headers, packet data and
  PCAPNG blocks do stop that file with an error.
- The whole capture file is read into memory without a size limit. Very large
  captures can use a lot of RAM and take time to process.
- The tool does not resolve hostnames, geolocate addresses, match threat
  intelligence feeds, or score risk beyond the fixed findings above.
- `--strict` returns status 2 for any finding, including low-severity ones.
  It returns 0 for parsed captures with no findings and 1 for input errors.

- - HTTP and DNS checks inspect only the first captured payload bytes; they are
  heuristics, not a full HTTP or DNS parser, and encrypted traffic is not
  inspected.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
