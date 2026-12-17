"""Human-readable and JSON reports for pcap-triage."""

from __future__ import annotations

from typing import Any

from .core import Flow, Triage

MAX_TEXT_FLOWS = 20


def _endpoint(host: str, port: int | None) -> str:
    if port is None:
        return host
    return f"{host}:{port}"


def _flow_line(flow: Flow) -> str:
    return (
        f"  {flow.protocol} {_endpoint(flow.src, flow.sport)} -> "
        f"{_endpoint(flow.dst, flow.dport)} packets={flow.packets} "
        f"payload_bytes={flow.payload_bytes}"
    )


def render_text(path: str, triage: Triage) -> str:
    capture = triage.capture
    counts = triage.protocol_counts
    lines = [
        f"capture: {path}",
        f"format: {capture.format_name} {capture.endian}-endian {capture.resolution}",
        f"linktypes: {', '.join(capture.linktypes)}",
        (
            f"packets: {len(capture.packets)} "
            f"(captured {capture.captured_bytes} bytes, original {capture.original_bytes} bytes)"
        ),
        (
            f"protocols: tcp={counts['TCP']} udp={counts['UDP']} "
            f"icmp={counts['ICMP']} other={counts['OTHER']}"
        ),
        f"flows: {len(triage.flows)}",
        f"dns queries: {', '.join(triage.dns_queries) if triage.dns_queries else 'none'}",
        f"findings: {len(triage.findings)}",
    ]
    for finding in triage.findings:
        lines.append(f"  [{finding.severity}] {finding.code}: {finding.message}")
    if triage.flows:
        lines.append("flows:")
        for flow in triage.flows[:MAX_TEXT_FLOWS]:
            lines.append(_flow_line(flow))
        if len(triage.flows) > MAX_TEXT_FLOWS:
            remaining = len(triage.flows) - MAX_TEXT_FLOWS
            lines.append(f"  ... {remaining} more flows (use --json for all)")
    return "\n".join(lines)


def report_to_dict(path: str, triage: Triage) -> dict[str, Any]:
    capture = triage.capture
    return {
        "file": path,
        "format": {
            "name": capture.format_name,
            "endian": capture.endian,
            "resolution": capture.resolution,
            "linktypes": list(capture.linktypes),
        },
        "packets": len(capture.packets),
        "captured_bytes": capture.captured_bytes,
        "original_bytes": capture.original_bytes,
        "protocols": dict(triage.protocol_counts),
        "flows": [
            {
                "protocol": flow.protocol,
                "src": flow.src,
                "sport": flow.sport,
                "dst": flow.dst,
                "dport": flow.dport,
                "packets": flow.packets,
                "payload_bytes": flow.payload_bytes,
            }
            for flow in triage.flows
        ],
        "dns_queries": list(triage.dns_queries),
        "findings": [
            {"code": finding.code, "severity": finding.severity, "message": finding.message}
            for finding in triage.findings
        ],
    }
