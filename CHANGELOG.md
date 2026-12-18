# Changelog

All notable changes to this project are documented in this file.

## [0.3.0] - 2026-12-17

### Added

- Added BSD loopback (linktypes 0 and 108, both byte orders) and Linux cooked
  v2 (`SLL2`, linktype 276) link-layer decoding.
- Added `cleartext-http` for TCP payloads that start with an HTTP method and
  `dns-suspicious-query` for long, deep or oversized-label DNS questions.
- New regression tests for the link types, HTTP detection, DNS heuristic and
  short/truncated inputs.

## [0.2.0] - 2026-12-17

### Added

- IPv6 extension header walking (hop-by-hop, routing, destination options,
  mobility, HIP, Shim6, AH) and IPv6 fragment header handling; first IPv4
  fragments are now decoded instead of being dropped.
- Findings for TCP host sweeps (`tcp-host-sweep`), anomalous TCP flag packets
  (`tcp-flag-anomaly`) and IP fragmentation (`ip-fragmentation`).
- Cleartext port coverage extended to FTP data, LDAP, MySQL, PostgreSQL,
  Redis and Memcached.
- Multiple PCAPNG sections are supported; each section resets the interface
  list.
- Multi-file and directory triage (`*.pcap`, `*.pcapng`, `*.cap`), stdin input
  with `-`, combined JSON output and `python -m pcap_triage`.

### Changed

- Per-input errors no longer stop the run; exit code is 1 when any input
  fails, 2 with `--strict` when any capture has findings.

### Tests

- Added tests for host sweeps, flag anomalies, fragmentation, IPv6 extension
  and fragment headers, multiple PCAPNG sections, directory/stdin/multi-file
  runs and a 600-case mutated-capture and random-byte fuzz loop.

## [0.1.0] - 2026-12-17

### Added

- Classic PCAP and single-section PCAPNG parsing with Ethernet/VLAN, Linux
  cooked, raw IP, IPv4/IPv6, TCP/UDP/ICMP and DNS query extraction.
- Flow, protocol, packet and byte summaries with text and `--json` output.
- Findings for TCP SYN scan patterns and cleartext protocol traffic.
- `--strict` mode, tests with synthetic captures and malformed inputs, CI,
  tag-driven release workflow and MIT license.
