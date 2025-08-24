"""Tests for the portfolio scripts: capture generator and benchmark."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
GENERATOR = REPO_ROOT / "scripts" / "generate_test_pcap.py"
BENCHMARK = REPO_ROOT / "scripts" / "benchmark.py"


def _run(args: list[str], timeout: float = 120.0) -> subprocess.CompletedProcess[str]:
    """Run one child process from the repository root."""
    return subprocess.run(
        [sys.executable, *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def test_generate_test_pcap_is_deterministic(tmp_path: Path) -> None:
    """Given the same seed twice, the generator writes byte-identical captures."""
    first = tmp_path / "first.pcap"
    second = tmp_path / "second.pcap"

    for target in (first, second):
        completed = _run([str(GENERATOR), str(target)])
        assert completed.returncode == 0, completed.stderr
        assert target.is_file()

    assert first.read_bytes() == second.read_bytes()


def test_generated_capture_runs_through_cli_with_blocks(tmp_path: Path) -> None:
    """Given a generated capture, the CLI classifies apps and applies block rules."""
    pcap = tmp_path / "demo.pcap"
    completed = _run([str(GENERATOR), str(pcap), "--flow-repeat", "2"])
    assert completed.returncode == 0, completed.stderr

    forwarded = tmp_path / "forwarded.pcap"
    report = tmp_path / "report.json"
    completed = _run(
        [
            "-m",
            "dpi_engine",
            str(pcap),
            str(forwarded),
            "--single",
            "--block-app",
            "YouTube",
            "--block-domain",
            "netflix",
            "--report",
            str(report),
        ]
    )

    assert completed.returncode == 0, completed.stderr
    payload = json.loads(report.read_text(encoding="utf-8"))
    assert payload["summary"]["total_packets"] > 100
    assert payload["summary"]["blocked_flows"] >= 2
    assert payload["app_breakdown"]["YouTube"]["blocked_flows"] >= 1
    assert payload["detected_domains"]["www.youtube.com"] == "YouTube"
    assert "www.netflix.com" in payload["detected_domains"]
    assert payload["metadata"]["mode"] == "single"
    assert forwarded.is_file()


def test_benchmark_script_compares_engines(tmp_path: Path) -> None:
    """Given a generated capture, the benchmark reports both engines."""
    pcap = tmp_path / "demo.pcap"
    completed = _run([str(GENERATOR), str(pcap), "--flow-repeat", "2"])
    assert completed.returncode == 0, completed.stderr

    completed = _run([str(BENCHMARK), str(pcap), "--repeats", "1"])

    assert completed.returncode == 0, completed.stderr
    output = completed.stdout
    assert "Single-threaded" in output
    assert "Multi-threaded" in output
    assert "packets/sec" in output
    assert "Speedup" in output
