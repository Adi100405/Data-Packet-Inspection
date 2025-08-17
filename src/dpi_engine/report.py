"""Terminal and JSON report generation for DPI engine results."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any, Final

from dpi_engine.models import AppType, Connection, FiveTuple, PacketAction
from dpi_engine.pipeline import EngineResult

_BAR_WIDTH: Final[int] = 30
_BANNER_WIDTH: Final[int] = 62
_PROTOCOL_NAMES: Final[dict[int, str]] = {1: "ICMP", 6: "TCP", 17: "UDP"}


def build_report_dict(result: EngineResult) -> dict[str, Any]:
    """Build the JSON-serialisable report payload for one engine run."""
    connections = _ordered_connections(result)
    blocked_flows = sum(1 for connection in connections if _is_blocked(connection))
    app_entries = _app_entries(connections)

    return {
        "metadata": {
            "mode": result.mode,
            "duration_ms": round(result.elapsed_sec * 1000.0, 3),
            "packets_per_sec": _packets_per_sec(result),
            "lbs": result.num_lbs,
            "fps": result.fps_per_lb,
            "total_fast_paths": result.num_lbs * result.fps_per_lb,
            "active_rules": list(result.active_rules),
        },
        "summary": {
            "total_packets": result.stats.total_packets,
            "total_bytes": result.stats.total_bytes,
            "tcp_packets": result.stats.tcp_packets,
            "udp_packets": result.stats.udp_packets,
            "other_packets": result.stats.other_packets,
            "malformed_packets": result.stats.malformed_packets,
            "forwarded_packets": result.stats.forwarded_packets,
            "dropped_packets": result.stats.dropped_packets,
            "total_flows": len(connections),
            "blocked_flows": blocked_flows,
        },
        "thread_stats": {
            "lb_dispatched": _indexed_counts(result.thread_stats.lb_dispatched),
            "fp_processed": _indexed_counts(result.thread_stats.fp_processed),
        },
        "app_breakdown": {
            app.value: {"flows": count, "blocked_flows": blocked}
            for app, count, blocked in app_entries
        },
        "detected_domains": {
            connection.domain: connection.app_type.value
            for connection in connections
            if connection.domain is not None
        },
        "flows": [_flow_dict(connection) for connection in connections],
    }


def format_terminal_report(result: EngineResult) -> str:
    """Render one engine run as a plain-ASCII terminal report."""
    connections = _ordered_connections(result)
    app_entries = _app_entries(connections)
    total_flows = len(connections)
    blocked_flows = sum(1 for connection in connections if _is_blocked(connection))
    stats = result.stats

    lines: list[str] = [
        "=" * _BANNER_WIDTH,
        " DPI ENGINE REPORT",
        "=" * _BANNER_WIDTH,
        f"  Mode: {_mode_description(result)}",
        f"  Elapsed: {result.elapsed_sec * 1000.0:,.1f} ms",
        f"  Throughput: {_packets_per_sec(result):,.1f} packets/sec",
        "",
        *_section("Active Rules"),
    ]
    if result.active_rules:
        lines.extend(f"  {rule}" for rule in result.active_rules)
    else:
        lines.append("  (none)")

    flows_line = f"  Flows: {total_flows:,}"
    if blocked_flows:
        flows_line += f" ({blocked_flows:,} blocked)"
    lines.extend(
        [
            "",
            *_section("Traffic Summary"),
            f"  Total packets: {stats.total_packets:,}",
            f"  Total bytes: {stats.total_bytes:,}",
            f"  TCP packets: {stats.tcp_packets:,}",
            f"  UDP packets: {stats.udp_packets:,}",
            f"  Other packets: {stats.other_packets:,}",
            f"  Malformed packets: {stats.malformed_packets:,}",
            f"  Forwarded: {stats.forwarded_packets:,}",
            f"  Dropped: {stats.dropped_packets:,}",
            flows_line,
        ]
    )

    # Per-worker counters only exist in multi-threaded runs.
    thread_stats = result.thread_stats
    if thread_stats.lb_dispatched:
        lines.extend(["", *_section("Thread Statistics")])
        lines.extend(
            f"  LB {index}: {count:,} dispatched"
            for index, count in sorted(thread_stats.lb_dispatched.items())
        )
        lines.extend(
            f"  FP {index}: {count:,} processed"
            for index, count in sorted(thread_stats.fp_processed.items())
        )

    lines.extend(["", *_section("Application Breakdown")])
    if app_entries:
        labels = [
            f"{app.value} (BLOCKED)" if blocked else app.value
            for app, _count, blocked in app_entries
        ]
        label_width = max(len(label) for label in labels)
        for label, (_app, count, _blocked) in zip(labels, app_entries, strict=True):
            share = count / total_flows * 100.0
            filled = round(share / 100.0 * _BAR_WIDTH)
            bar = "#" * filled + " " * (_BAR_WIDTH - filled)
            lines.append(
                f"  {label:<{label_width}}  {bar}  {share:5.1f}%  ({_flow_label(count)})"
            )
    else:
        lines.append("  (no flows)")

    domains = {
        connection.domain: connection.app_type.value
        for connection in connections
        if connection.domain is not None
    }
    if domains:
        domain_width = max(len(domain) for domain in domains)
        lines.extend(["", *_section("Detected Domains")])
        lines.extend(
            f"  {domain:<{domain_width}} -> {app}"
            for domain, app in sorted(domains.items())
        )

    return "\n".join(lines)


def write_json_report(result: EngineResult, path: str | Path) -> None:
    """Write the JSON report for one engine run to disk."""
    target = Path(path)
    payload = build_report_dict(result)
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _ordered_connections(result: EngineResult) -> list[Connection]:
    """Return connections in a deterministic, engine-independent order."""
    return sorted(
        result.connections,
        key=lambda connection: (
            connection.first_seen_us,
            connection.flow_key.src_ip,
            connection.flow_key.dst_ip,
            connection.flow_key.src_port,
            connection.flow_key.dst_port,
            connection.flow_key.protocol,
        ),
    )


def _endpoints(connection: Connection) -> tuple[FiveTuple, FiveTuple]:
    """Return the flow key in (initiator, responder) orientation."""
    if connection.initiator_is_canonical:
        return connection.flow_key, connection.flow_key.reverse()
    return connection.flow_key.reverse(), connection.flow_key


def _app_entries(connections: list[Connection]) -> list[tuple[AppType, int, int]]:
    """Return (app, flow count, blocked flow count) ordered by traffic share."""
    totals: Counter[AppType] = Counter()
    blocked: Counter[AppType] = Counter()
    for connection in connections:
        totals[connection.app_type] += 1
        if _is_blocked(connection):
            blocked[connection.app_type] += 1
    return sorted(
        ((app, count, blocked[app]) for app, count in totals.items()),
        key=lambda entry: (-entry[1], entry[0].value),
    )


def _flow_dict(connection: Connection) -> dict[str, Any]:
    """Summarise one bidirectional flow as a JSON-ready dictionary."""
    initiator, responder = _endpoints(connection)
    return {
        "src_ip": FiveTuple.format_ip(initiator.src_ip),
        "src_port": initiator.src_port,
        "dst_ip": FiveTuple.format_ip(responder.src_ip),
        "dst_port": responder.src_port,
        "protocol": _protocol_name(initiator.protocol),
        "app": connection.app_type.value,
        "domain": connection.domain,
        "state": connection.state.value,
        "action": connection.action.value,
        "packets_out": connection.packets_out,
        "packets_in": connection.packets_in,
        "bytes_out": connection.bytes_out,
        "bytes_in": connection.bytes_in,
        "duration_ms": round(
            (connection.last_seen_us - connection.first_seen_us) / 1000.0,
            3,
        ),
        "block_reason": connection.block_reason,
    }


def _indexed_counts(counts: dict[int, int]) -> dict[str, int]:
    """Render integer worker indexes as JSON-friendly string keys."""
    return {str(index): count for index, count in sorted(counts.items())}


def _packets_per_sec(result: EngineResult) -> float:
    """Throughput of the run, with a zero-duration guard for synthetic results."""
    if result.elapsed_sec <= 0.0:
        return 0.0
    return round(result.stats.total_packets / result.elapsed_sec, 1)


def _is_blocked(connection: Connection) -> bool:
    """Return whether a flow was dropped by a rule."""
    return connection.action == PacketAction.DROP


def _protocol_name(protocol: int) -> str:
    """Return the display name of an IP protocol number."""
    return _PROTOCOL_NAMES.get(protocol, str(protocol))


def _mode_description(result: EngineResult) -> str:
    """Return the human-readable engine mode with its worker topology."""
    if result.mode == "single":
        return "single-threaded"
    return f"multi-threaded ({result.num_lbs} LBs x {result.fps_per_lb} FPs)"


def _flow_label(count: int) -> str:
    """Format a flow count with correct pluralisation."""
    return "1 flow" if count == 1 else f"{count} flows"


def _section(title: str) -> list[str]:
    """Return a section title followed by an underline."""
    return [title, "-" * len(title)]
