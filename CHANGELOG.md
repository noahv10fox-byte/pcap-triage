# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-17

### Added

- Classic PCAP parser for little- and big-endian captures with microsecond and
  nanosecond timestamps.
- PCAPNG parser for single-section captures with interface timestamps,
  enhanced packet blocks and simple packet blocks.
- Decoding for Ethernet with VLAN tags, Linux cooked SLL, raw IP, IPv4, IPv6,
  TCP, UDP and ICMP, plus DNS question extraction.
- Flow, protocol, packet and byte summaries with text and `--json` output.
- Findings for TCP SYN scan patterns and cleartext protocol traffic.
- `--strict` mode, tests with synthetic captures and malformed inputs, CI,
  tag-driven release workflow and MIT license.
