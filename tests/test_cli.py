"""Tests for the dpi-engine command-line entrypoint."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dpi_engine.cli import main
from dpi_engine.pcap import PcapReader


def _sample_capture(tmp_path: Path, build_sample_pcap) -> tuple[Path, Path]:
    """Generate the shared sample capture and return (input, output) paths."""
    in_pcap = tmp_path / "input.pcap"
    build_sample_pcap(in_pcap)
    return in_pcap, tmp_path / "output.pcap"


def test_cli_single_threaded_run_reports_and_filters(
    tmp_path: Path,
    build_sample_pcap,
    capsys,
) -> None:
    """Given blocking flags, the single-threaded CLI filters and prints the report."""
    in_pcap, out_pcap = _sample_capture(tmp_path, build_sample_pcap)

    code = main(
        [
            str(in_pcap),
            str(out_pcap),
            "--single",
            "--block-app",
            "YouTube",
            "--block-domain",
            "example.com",
        ]
    )

    assert code == 0
    stdout = capsys.readouterr().out
    assert "DPI ENGINE REPORT" in stdout
    assert "Mode: single-threaded" in stdout
    assert "YouTube (BLOCKED)" in stdout

    with PcapReader(out_pcap) as reader:
        assert len(list(reader)) == 10


def test_cli_multi_threaded_writes_json_report(
    tmp_path: Path,
    build_sample_pcap,
    capsys,
) -> None:
    """Given --report and --quiet, the JSON report is written and stdout stays silent."""
    in_pcap, out_pcap = _sample_capture(tmp_path, build_sample_pcap)
    report_path = tmp_path / "report.json"

    code = main(
        [
            str(in_pcap),
            str(out_pcap),
            "--lbs",
            "2",
            "--fps",
            "2",
            "--block-ip",
            "142.250.185.206",
            "--report",
            str(report_path),
            "--quiet",
        ]
    )

    assert code == 0
    assert capsys.readouterr().out == ""

    payload = json.loads(report_path.read_text(encoding="utf-8"))
    assert payload["metadata"]["mode"] == "multi-threaded"
    assert payload["metadata"]["lbs"] == 2
    assert payload["metadata"]["fps"] == 2
    assert payload["summary"]["forwarded_packets"] == 8
    assert payload["summary"]["dropped_packets"] == 5
    assert payload["summary"]["blocked_flows"] == 1
    assert set(payload["thread_stats"]) == {"lb_dispatched", "fp_processed"}
    assert len(payload["flows"]) == 4


def test_cli_merges_rules_file_with_command_line_flags(
    tmp_path: Path,
    build_sample_pcap,
) -> None:
    """Given a rules file plus a CLI flag, both rule sources are active."""
    in_pcap, out_pcap = _sample_capture(tmp_path, build_sample_pcap)
    rules_path = tmp_path / "rules.json"
    rules_path.write_text(json.dumps({"blocked_apps": ["YouTube"]}), encoding="utf-8")
    report_path = tmp_path / "report.json"

    code = main(
        [
            str(in_pcap),
            str(out_pcap),
            "--single",
            "--rules",
            str(rules_path),
            "--block-domain",
            "example.com",
            "--report",
            str(report_path),
        ]
    )

    assert code == 0
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    assert payload["summary"]["dropped_packets"] == 3
    assert payload["app_breakdown"]["YouTube"]["blocked_flows"] == 1
    assert "Blocked Domain: example.com" in payload["metadata"]["active_rules"]


def test_cli_rejects_missing_input_capture(tmp_path: Path, capsys) -> None:
    """Given a missing capture, the CLI fails cleanly with a usage error."""
    code = main([str(tmp_path / "missing.pcap"), str(tmp_path / "out.pcap")])

    assert code == 2
    assert "not found" in capsys.readouterr().err


def test_cli_rejects_unknown_block_app(
    tmp_path: Path,
    build_sample_pcap,
    capsys,
) -> None:
    """Given an unknown application name, the CLI reports it and exits non-zero."""
    in_pcap, out_pcap = _sample_capture(tmp_path, build_sample_pcap)

    code = main([str(in_pcap), str(out_pcap), "--block-app", "NotARealApp"])

    assert code == 2
    assert "Unknown application type" in capsys.readouterr().err


def test_cli_rejects_invalid_rules_file(
    tmp_path: Path,
    build_sample_pcap,
    capsys,
) -> None:
    """Given a rules file with an invalid CIDR, the CLI fails cleanly."""
    in_pcap, out_pcap = _sample_capture(tmp_path, build_sample_pcap)
    rules_path = tmp_path / "rules.json"
    rules_path.write_text(json.dumps({"blocked_ips": ["999.1.1.1"]}), encoding="utf-8")

    code = main([str(in_pcap), str(out_pcap), "--rules", str(rules_path)])

    assert code == 2
    assert "Invalid IPv4 address or CIDR" in capsys.readouterr().err


def test_cli_rejects_identical_input_and_output_paths(
    tmp_path: Path,
    build_sample_pcap,
    capsys,
) -> None:
    """Given the same path twice, the CLI refuses to truncate the capture it is reading."""
    in_pcap, _ = _sample_capture(tmp_path, build_sample_pcap)
    original = in_pcap.read_bytes()

    code = main([str(in_pcap), str(in_pcap)])

    assert code == 2
    assert "must be different" in capsys.readouterr().err
    assert in_pcap.read_bytes() == original


@pytest.mark.parametrize(
    ("flag", "message"),
    [("--lbs", "--lbs"), ("--fps", "--fps")],
)
def test_cli_rejects_non_positive_worker_counts(
    tmp_path: Path,
    build_sample_pcap,
    capsys,
    flag: str,
    message: str,
) -> None:
    """Given a zero worker count, the CLI refuses before starting the engine."""
    in_pcap, out_pcap = _sample_capture(tmp_path, build_sample_pcap)

    code = main([str(in_pcap), str(out_pcap), flag, "0"])

    assert code == 2
    assert message in capsys.readouterr().err


def test_cli_reports_runtime_failure_cleanly(
    tmp_path: Path,
    build_sample_pcap,
    capsys,
) -> None:
    """Given an unwritable output path, the CLI exits non-zero without a traceback."""
    in_pcap, _ = _sample_capture(tmp_path, build_sample_pcap)

    code = main([str(in_pcap), str(tmp_path)])

    assert code == 1
    assert "error:" in capsys.readouterr().err


def test_cli_help_exits_zero(capsys) -> None:
    """Given --help, the CLI prints usage and exits successfully."""
    assert main(["--help"]) == 0
    assert "usage:" in capsys.readouterr().out.lower()
