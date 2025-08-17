"""Tests for terminal and JSON report generation."""

from __future__ import annotations

import json
from pathlib import Path

from dpi_engine.models import DPIStats, ThreadStats
from dpi_engine.pipeline import (
    EngineResult,
    MultiThreadedEngine,
    SingleThreadedEngine,
)
from dpi_engine.report import (
    build_report_dict,
    format_terminal_report,
    write_json_report,
)
from dpi_engine.rules import RuleManager


def _blocking_rules() -> RuleManager:
    """Block one application and one domain so the report exercises blocked flows."""
    rules = RuleManager()
    rules.add_app("YouTube")
    rules.add_domain("example.com")
    return rules


def _run_multi(tmp_path, build_sample_pcap, run_engine_bounded) -> EngineResult:
    """Run the 2x2 multi-threaded engine over the shared sample capture."""
    in_pcap = tmp_path / "input.pcap"
    build_sample_pcap(in_pcap)
    return run_engine_bounded(
        MultiThreadedEngine(_blocking_rules(), num_lbs=2, fps_per_lb=2, queue_size=64),
        in_pcap,
        tmp_path / "output.pcap",
    )


def test_terminal_report_includes_totals_workers_apps_and_domains(
    tmp_path: Path,
    build_sample_pcap,
    run_engine_bounded,
) -> None:
    """Given a multi-threaded blocked run, the terminal report covers every section."""
    result = _run_multi(tmp_path, build_sample_pcap, run_engine_bounded)
    report = format_terminal_report(result)

    assert "DPI ENGINE REPORT" in report
    assert "Mode: multi-threaded (2 LBs x 2 FPs)" in report
    assert "Blocked App: YouTube" in report
    assert "Blocked Domain: example.com" in report

    assert "Total packets: 13" in report
    assert "Forwarded: 10" in report
    assert "Dropped: 3" in report
    assert "Flows: 4 (2 blocked)" in report

    assert "LB 0: 9 dispatched" in report
    assert "LB 1: 4 dispatched" in report
    assert "FP 0: 5 processed" in report
    assert "FP 3: 2 processed" in report

    assert "YouTube (BLOCKED)" in report
    assert "#" in report
    assert "%" in report

    assert "www.youtube.com" in report
    assert "-> YouTube" in report
    assert "github.com" in report


def test_terminal_report_single_threaded_omits_worker_sections(
    tmp_path: Path,
    build_sample_pcap,
    run_engine_bounded,
) -> None:
    """Given a single-threaded run, the report has no LB/FP section."""
    in_pcap = tmp_path / "input.pcap"
    build_sample_pcap(in_pcap)

    result = run_engine_bounded(
        SingleThreadedEngine(_blocking_rules()),
        in_pcap,
        tmp_path / "output.pcap",
    )
    report = format_terminal_report(result)

    assert "Mode: single-threaded" in report
    assert "LB " not in report
    assert "FP " not in report
    assert "Total packets: 13" in report
    assert "YouTube (BLOCKED)" in report


def test_terminal_report_handles_empty_run() -> None:
    """Given a run without packets, the report renders without dividing by zero."""
    result = EngineResult(
        stats=DPIStats(),
        thread_stats=ThreadStats(),
        connections=[],
        elapsed_sec=0.0,
        mode="single",
        num_lbs=0,
        fps_per_lb=0,
        active_rules=[],
    )
    report = format_terminal_report(result)

    assert "Total packets: 0" in report
    assert "Flows: 0" in report
    assert "(no flows)" in report
    assert "Active Rules\n------------\n  (none)" in report


def test_build_report_dict_schema_and_values(
    tmp_path: Path,
    build_sample_pcap,
    run_engine_bounded,
) -> None:
    """Given a blocked run, the JSON payload matches the documented schema."""
    payload = build_report_dict(_run_multi(tmp_path, build_sample_pcap, run_engine_bounded))

    assert set(payload) == {
        "metadata",
        "summary",
        "thread_stats",
        "app_breakdown",
        "detected_domains",
        "flows",
    }

    metadata = payload["metadata"]
    assert metadata["mode"] == "multi-threaded"
    assert metadata["lbs"] == 2
    assert metadata["fps"] == 2
    assert metadata["duration_ms"] >= 0.0
    assert metadata["packets_per_sec"] > 0.0
    assert metadata["active_rules"] == [
        "Blocked App: YouTube",
        "Blocked Domain: example.com",
    ]

    summary = payload["summary"]
    assert summary["total_packets"] == 13
    assert summary["tcp_packets"] == 10
    assert summary["udp_packets"] == 1
    assert summary["other_packets"] == 2
    assert summary["forwarded_packets"] == 10
    assert summary["dropped_packets"] == 3
    assert summary["total_flows"] == 4
    assert summary["blocked_flows"] == 2

    assert payload["thread_stats"] == {
        "lb_dispatched": {"0": 9, "1": 4},
        "fp_processed": {"0": 5, "1": 4, "2": 2, "3": 2},
    }

    assert payload["app_breakdown"]["YouTube"] == {"flows": 1, "blocked_flows": 1}
    assert payload["app_breakdown"]["GitHub"] == {"flows": 1, "blocked_flows": 0}

    domains = payload["detected_domains"]
    assert domains["www.youtube.com"] == "YouTube"
    assert domains["discord.com"] == "Discord"
    assert len(domains) == 4


def test_flow_summary_uses_initiator_orientation(
    tmp_path: Path,
    build_sample_pcap,
    run_engine_bounded,
) -> None:
    """Given a client-initiated flow, the flow entry keeps the client as source."""
    payload = build_report_dict(_run_multi(tmp_path, build_sample_pcap, run_engine_bounded))
    flows = payload["flows"]
    assert len(flows) == 4

    youtube = next(flow for flow in flows if flow["domain"] == "www.youtube.com")
    assert youtube["src_ip"] == "192.168.1.10"
    assert youtube["src_port"] == 40000
    assert youtube["dst_ip"] == "142.250.185.206"
    assert youtube["dst_port"] == 443
    assert youtube["protocol"] == "TCP"
    assert youtube["app"] == "YouTube"
    assert youtube["state"] == "BLOCKED"
    assert youtube["action"] == "DROP"
    assert youtube["block_reason"] == "app:YouTube"
    assert youtube["packets_out"] == 3
    assert youtube["packets_in"] == 2


def test_write_json_report_round_trips(
    tmp_path: Path,
    build_sample_pcap,
    run_engine_bounded,
) -> None:
    """Given a run, the written file is valid JSON identical to the builder output."""
    result = _run_multi(tmp_path, build_sample_pcap, run_engine_bounded)
    target = tmp_path / "report.json"

    write_json_report(result, target)

    text = target.read_text(encoding="utf-8")
    assert text.endswith("\n")
    assert json.loads(text) == build_report_dict(result)


def test_packets_per_sec_is_zero_for_instant_run() -> None:
    """Given a zero duration, throughput degrades to zero instead of raising."""
    result = EngineResult(
        stats=DPIStats(total_packets=5, total_bytes=100),
        thread_stats=ThreadStats(),
        connections=[],
        elapsed_sec=0.0,
        mode="single",
        num_lbs=0,
        fps_per_lb=0,
        active_rules=[],
    )
    payload = build_report_dict(result)

    assert payload["metadata"]["packets_per_sec"] == 0.0
    assert payload["metadata"]["duration_ms"] == 0.0
