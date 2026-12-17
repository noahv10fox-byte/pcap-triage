"""Command-line interface for pcap-triage."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .core import PcapError, analyze, parse_capture
from .report import render_text, report_to_dict


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pcap-triage",
        description="Triage classic PCAP and PCAPNG captures offline.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("path", help="capture file in pcap or pcapng format")
    parser.add_argument("--json", action="store_true", help="emit the triage as JSON")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit with status 2 when the capture has findings",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        data = Path(args.path).read_bytes()
    except OSError as exc:
        print(f"error: cannot read {args.path}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    try:
        capture = parse_capture(data)
    except PcapError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    triage = analyze(capture)
    if args.json:
        print(json.dumps(report_to_dict(args.path, triage), indent=2))
    else:
        print(render_text(args.path, triage))
    if args.strict and triage.findings:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
