# pcap-triage

[![CI](https://github.com/noahv10fox-byte/pcap-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/pcap-triage/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.1.0_

`pcap-triage` reads classic PCAP and PCAPNG captures offline and prints a
compact triage view: format, packet and byte counts, protocol counts, flows,
DNS query names and heuristic findings. It can flag a TCP SYN scan pattern and
traffic to well-known cleartext ports. It emits text or JSON and uses only the
Python standard library.

## Installation

```sh
python -m pip install -e .
pcap-triage --version
```

Development dependencies:

```sh
python -m pip install -e ".[dev]"
```

## Example

The repository tests build a small synthetic classic PCAP with seven packets:
five TCP SYNs from `203.0.113.10` to five ports on `198.51.100.20`, one HTTP
request to port 80, and one DNS query for `example.com`. Running the tool on
that file prints:

```text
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

Emit JSON:

```sh
pcap-triage demo.pcap --json
```

The JSON object contains `file`, `format`, `packets`, `captured_bytes`,
`original_bytes`, `protocols`, `flows`, `dns_queries` and `findings`.

Use `--strict` to return exit status 2 when the capture has findings:

```sh
pcap-triage demo.pcap --strict
```

## What is parsed

- **Classic PCAP**: little- and big-endian files with microsecond or nanosecond
  timestamps, link type 1 (Ethernet), 113 (Linux cooked SLL), 101 (raw IP),
  228 (raw IPv4) and 229 (raw IPv6).
- **PCAPNG**: one section with a Section Header Block, Interface Description
  Blocks (`if_tsresol` option honored), Enhanced Packet Blocks and Simple
  Packet Blocks. Other block types are skipped after length validation.
- **Link and network layers**: Ethernet with 802.1Q/802.1ad VLAN tags, Linux
  cooked SLL, raw IP, IPv4 and IPv6. IPv4 and IPv6 addresses are decoded with
  the standard library.
- **Transport layers**: TCP ports, flags and payload length, UDP ports and
  payload length, ICMP, and a generic `OTHER` category.
- **DNS queries**: first question name of UDP port 53 messages with the query
  flag set. DNS over TCP, responses and other records are not parsed.
- **Flows**: per protocol, addresses, ports, packet count and payload bytes.
  Text output shows up to 20 flows; JSON shows all flows.
- **Findings**:
  - `tcp-syn-scan` (medium, or high at 20 or more distinct ports): one source
    sends SYN packets without ACK to at least 5 distinct destination ports on
    the same destination address.
  - `cleartext` (low): TCP payload is present on port 21, 23, 25, 80, 110 or
    143 (FTP, Telnet, SMTP, HTTP, POP3 or IMAP).

## Limits

- This is a passive file reader. It does not capture live traffic, follow TCP
  streams, decrypt TLS, or reassemble IP fragments. Non-first IPv4 fragments
  and IPv6 packets with extension headers are counted as `OTHER`.
- Only the link types listed above are accepted. Other link types stop the
  parse with an error.
- PCAPNG support is limited to a single section, SHB, IDB, EPB and SPB
  blocks. Name resolution, interface statistics and custom blocks are skipped.
- DNS parsing reads only the first question name in an UDP query. It does not
  handle DNS compression pointers in the question, TCP DNS, response records
  or malformed DNS messages, and it only returns the name.
- Cleartext findings are port-based and require a non-empty TCP payload. The
  tool does not inspect application content, so any traffic on those ports can
  trigger the finding, and cleartext protocols on other ports are missed.
- SYN scan detection is a simple distinct-port counter for one source and
  destination pair. It does not use time windows, exclude legitimate load
  tests, or prove that a scan happened. Distributing probes across sources or
  destinations can avoid the check.
- Non-IP Ethernet frames and malformed short packets are ignored or counted as
  `OTHER`; they do not stop the parse. Truncated PCAP headers, packet data and
  PCAPNG blocks do stop the parse with an error.
- The whole capture file is read into memory. Very large captures can use a lot
  of RAM and take time to process.
- The tool does not resolve hostnames, geolocate addresses, match threat
  intelligence feeds, or score risk beyond the fixed findings above.
- `--strict` returns status 2 for any finding, including low-severity ones.
  It returns 0 for a parsed capture with no findings and 1 for input errors.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
