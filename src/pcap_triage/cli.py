"""Command-line interface for pcap-triage."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .core import PcapError, Triage, analyze, parse_capture
from .report import render_text, report_to_dict

CAPTURE_SUFFIXES = frozenset({".pcap", ".pcapng", ".cap"})


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pcap-triage",
        description="Triage classic PCAP and PCAPNG captures offline.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "paths",
        nargs="+",
        metavar="path",
        help="capture file (pcap or pcapng), directory of captures, or - for stdin",
    )
    parser.add_argument("--json", action="store_true", help="emit the triage as JSON")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit with status 2 when any capture has findings",
    )
    return parser


def _collect_files(
    paths: Sequence[str],
) -> tuple[list[tuple[str, Path | None]], list[str]]:
    inputs: list[tuple[str, Path | None]] = []
    errors: list[str] = []
    for raw in paths:
        if raw == "-":
            inputs.append(("-", None))
            continue
        path = Path(raw)
        if path.is_dir():
            found = sorted(
                item
                for item in path.rglob("*")
                if item.is_file()
                and not item.is_symlink()
                and item.suffix.lower() in CAPTURE_SUFFIXES
            )
            if not found:
                errors.append(f"error: directory {raw} contains no capture files")
            for item in found:
                inputs.append((str(item), item))
        elif path.is_file():
            inputs.append((raw, path))
        else:
            errors.append(f"error: cannot read {raw}: no such file or directory")
    return inputs, errors


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    inputs, errors = _collect_files(args.paths)
    had_error = bool(errors)
    for message in errors:
        print(message, file=sys.stderr)

    single = len(args.paths) == 1 and (args.paths[0] == "-" or Path(args.paths[0]).is_file())
    results: list[tuple[str, Triage]] = []
    for label, path in inputs:
        if path is None:
            buffer = getattr(sys.stdin, "buffer", None)
            data = buffer.read() if buffer is not None else sys.stdin.read().encode()
        else:
            try:
                data = path.read_bytes()
            except OSError as exc:
                print(f"error: cannot read {label}: {exc.strerror or exc}", file=sys.stderr)
                had_error = True
                continue
        try:
            capture = parse_capture(data)
        except PcapError as exc:
            message = f"error: {exc}" if single else f"error: {label}: {exc}"
            print(message, file=sys.stderr)
            had_error = True
            continue
        results.append((label, analyze(capture)))

    total_findings = sum(len(triage.findings) for _, triage in results)

    if args.json:
        if single and len(results) == 1:
            print(json.dumps(report_to_dict(results[0][0], results[0][1]), indent=2))
        else:
            payload = {
                "file_count": len(results),
                "finding_count": total_findings,
                "files": [report_to_dict(label, triage) for label, triage in results],
            }
            print(json.dumps(payload, indent=2))
    elif single and len(results) == 1:
        print(render_text(results[0][0], results[0][1]))
    else:
        for index, (label, triage) in enumerate(results):
            if index:
                print()
            print(f"== {label}")
            print(render_text(label, triage))
        print()
        print(f"total captures: {len(results)}, total findings: {total_findings}")

    if had_error:
        return 1
    if args.strict and total_findings > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
