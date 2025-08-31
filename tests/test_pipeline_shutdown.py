"""Tests for pipeline shutdown, backpressure, and corrupt capture handling."""

from __future__ import annotations

import threading
import time
from collections import Counter
from pathlib import Path
from typing import Callable

import pytest

from dpi_engine.models import PacketAction
from dpi_engine.pcap import PcapFormatError, PcapReader, PcapWriter
from dpi_engine.pipeline import (
    EngineResult,
    MultiThreadedEngine,
    SingleThreadedEngine,
)
from dpi_engine.queues import InvalidPipelineConfig, PipelineStage, PipelineStalled
from dpi_engine.rules import RuleManager
from packet_builders import make_raw_tcp_packet, per_flow_payloads


def _live_worker_threads() -> list[str]:
    """Return the names of pipeline worker threads that are still running."""
    return [thread.name for thread in threading.enumerate() if thread.name.startswith("DPI-")]


def test_multi_threaded_engine_propagates_truncated_capture_and_stops_workers(
    tmp_path: Path,
    run_engine_bounded: Callable[..., EngineResult],
) -> None:
    """Given a capture truncated mid record, the reader error surfaces and no worker survives."""
    in_pcap = tmp_path / "truncated.pcap"
    out_pcap = tmp_path / "out.pcap"

    with PcapWriter(in_pcap) as writer:
        writer.write(make_raw_tcp_packet("192.168.1.10", "93.184.216.34", 40000, 80, 0x02))
    with in_pcap.open("ab") as raw_file:
        raw_file.write(b"\x00" * 5)

    engine = MultiThreadedEngine(RuleManager(), num_lbs=2, fps_per_lb=2, queue_size=1)

    workers_before = set(_live_worker_threads())
    with pytest.raises(PcapFormatError, match="truncated packet header"):
        run_engine_bounded(engine, in_pcap, out_pcap)
    assert set(_live_worker_threads()) - workers_before == set()


def test_multi_threaded_engine_preserves_output_under_sustained_backpressure(
    tmp_path: Path,
    build_many_flows_pcap,
) -> None:
    """Given a one slot queue and many flows, every forwarded packet reaches the output."""
    in_pcap = tmp_path / "many.pcap"
    out_mt = tmp_path / "out_mt.pcap"
    out_st = tmp_path / "out_st.pcap"

    packets = build_many_flows_pcap(in_pcap, 100)
    assert len(packets) == 200

    mt_result = MultiThreadedEngine(
        RuleManager(),
        num_lbs=2,
        fps_per_lb=2,
        queue_size=1,
    ).run(in_pcap, out_mt)
    st_result = SingleThreadedEngine(RuleManager()).run(in_pcap, out_st)

    assert mt_result.stats.total_packets == 200
    assert mt_result.stats.forwarded_packets == 200
    assert st_result.stats.forwarded_packets == 200

    with PcapReader(out_mt) as reader:
        mt_packets = list(reader)
    with PcapReader(out_st) as reader:
        st_packets = list(reader)

    assert len(mt_packets) == 200
    assert Counter(p.data for p in mt_packets) == Counter(p.data for p in st_packets)
    assert per_flow_payloads(mt_packets) == per_flow_payloads(st_packets)


def test_multi_threaded_engine_tolerates_a_slow_output_writer(
    tmp_path: Path,
    build_sample_pcap,
    run_engine_bounded: Callable[..., EngineResult],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Given a slow but healthy writer, the run completes instead of reporting a stuck worker."""
    in_pcap = tmp_path / "input.pcap"
    out_pcap = tmp_path / "out.pcap"
    build_sample_pcap(in_pcap)

    original_write = PcapWriter.write
    slow_write_count = 0

    def _slow_write(self, packet) -> None:
        nonlocal slow_write_count
        slow_write_count += 1
        if slow_write_count == 1:
            time.sleep(0.3)
        original_write(self, packet)

    monkeypatch.setattr("dpi_engine.pcap.PcapWriter.write", _slow_write)

    engine = MultiThreadedEngine(
        RuleManager(),
        num_lbs=2,
        fps_per_lb=2,
        queue_size=1,
        stall_timeout=5.0,
    )

    result = run_engine_bounded(engine, in_pcap, out_pcap)
    assert result.stats.total_packets == 13


def test_multi_threaded_engine_explicit_stall_timeout_overrides_the_default(
    tmp_path: Path,
    build_sample_pcap,
    run_engine_bounded: Callable[..., EngineResult],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Given an explicit stall allowance, it governs the run instead of the module default."""
    in_pcap = tmp_path / "input.pcap"
    out_pcap = tmp_path / "out.pcap"
    build_sample_pcap(in_pcap)

    monkeypatch.setattr("dpi_engine.pipeline._STALL_TIMEOUT_SEC", 0.05)
    original_write = PcapWriter.write
    write_count = {"value": 0}

    def _slow_write(self, packet) -> None:
        write_count["value"] += 1
        if write_count["value"] == 1:
            time.sleep(0.3)
        original_write(self, packet)

    monkeypatch.setattr("dpi_engine.pcap.PcapWriter.write", _slow_write)

    engine = MultiThreadedEngine(
        RuleManager(),
        num_lbs=2,
        fps_per_lb=2,
        queue_size=1,
        stall_timeout=10.0,
    )

    result = run_engine_bounded(engine, in_pcap, out_pcap)
    assert result.stats.total_packets == 13


def test_multi_threaded_engine_reports_a_stalled_stage_instead_of_hanging(
    tmp_path: Path,
    build_sample_pcap,
    run_engine_bounded: Callable[..., EngineResult],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Given a worker that stops making progress, the engine reports it instead of hanging."""

    def _stall(self, job) -> int:
        time.sleep(0.5)
        return 0

    in_pcap = tmp_path / "input.pcap"
    out_pcap = tmp_path / "out.pcap"
    build_sample_pcap(in_pcap)

    monkeypatch.setattr("dpi_engine.workers.LoadBalancerWorker.route", _stall)

    engine = MultiThreadedEngine(
        RuleManager(),
        num_lbs=2,
        fps_per_lb=2,
        queue_size=1,
        stall_timeout=0.2,
    )

    # A stalled load balancer stops draining its queue, so the reader is the
    # stage whose hand-off budget expires first and is reported.
    with pytest.raises(PipelineStalled) as exc_info:
        run_engine_bounded(engine, in_pcap, out_pcap)
    assert exc_info.value.stage is PipelineStage.READER_DISPATCH


def test_multi_threaded_engine_reports_a_stalled_output_hand_off(
    tmp_path: Path,
    build_sample_pcap,
    run_engine_bounded: Callable[..., EngineResult],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Given a writer that stops draining, the engine reports it instead of losing packets."""
    in_pcap = tmp_path / "input.pcap"
    out_pcap = tmp_path / "out.pcap"
    build_sample_pcap(in_pcap)

    original_write = PcapWriter.write
    write_count = {"value": 0}

    def _slow_write(self, packet) -> None:
        write_count["value"] += 1
        if write_count["value"] == 1:
            time.sleep(0.3)
        original_write(self, packet)

    monkeypatch.setattr("dpi_engine.pcap.PcapWriter.write", _slow_write)

    engine = MultiThreadedEngine(
        RuleManager(),
        num_lbs=2,
        fps_per_lb=2,
        queue_size=1,
        stall_timeout=0.1,
    )

    with pytest.raises(PipelineStalled):
        run_engine_bounded(engine, in_pcap, out_pcap)


def test_multi_threaded_engine_reports_a_stalled_fast_path_hand_off(
    tmp_path: Path,
    build_sample_pcap,
    run_engine_bounded: Callable[..., EngineResult],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Given a fast path that stops consuming, the engine reports it instead of losing packets."""

    def _stall(self, parsed) -> PacketAction:
        stalled["count"] += 1
        if stalled["count"] == 1:
            time.sleep(0.3)
        return PacketAction.FORWARD

    stalled = {"count": 0}

    in_pcap = tmp_path / "input.pcap"
    out_pcap = tmp_path / "out.pcap"
    build_sample_pcap(in_pcap)

    monkeypatch.setattr("dpi_engine.workers.FastPathWorker.process", _stall)

    engine = MultiThreadedEngine(
        RuleManager(),
        num_lbs=2,
        fps_per_lb=2,
        queue_size=1,
        stall_timeout=0.1,
    )

    with pytest.raises(PipelineStalled):
        run_engine_bounded(engine, in_pcap, out_pcap)


def test_multi_threaded_engine_rejects_a_non_finite_stall_timeout() -> None:
    """Given a nonsense stall allowance, the engine refuses to start."""
    with pytest.raises(InvalidPipelineConfig) as exc_info:
        MultiThreadedEngine(RuleManager(), stall_timeout=float("nan"))
    assert exc_info.value.setting == "stall_timeout"
    with pytest.raises(InvalidPipelineConfig) as exc_info:
        MultiThreadedEngine(RuleManager(), stall_timeout=float("inf"))
    assert exc_info.value.setting == "stall_timeout"
