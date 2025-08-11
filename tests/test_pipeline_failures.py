"""Tests that pipeline worker failures surface instead of deadlocking the engine."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Callable

import pytest

from dpi_engine.pcap import PcapReader, PcapWriter
from dpi_engine.pipeline import (
    EngineResult,
    MultiThreadedEngine,
)
from dpi_engine.rules import RuleManager
from packet_builders import make_raw_tcp_packet


def _live_worker_threads() -> list[str]:
    """Return the names of pipeline worker threads that are still running."""
    return [thread.name for thread in threading.enumerate() if thread.name.startswith("DPI-")]


def test_multi_threaded_engine_propagates_fast_path_failure_without_deadlock(
    tmp_path: Path,
    build_sample_pcap,
    run_engine_bounded: Callable[..., EngineResult],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Given a failing fast path, the original error surfaces instead of deadlocking."""
    boom = RuntimeError("fast path boom")

    def _boom(self, parsed, rules) -> None:
        raise boom

    in_pcap = tmp_path / "input.pcap"
    out_pcap = tmp_path / "out.pcap"
    build_sample_pcap(in_pcap)

    monkeypatch.setattr("dpi_engine.flow_table.FlowTable.process_packet", _boom)

    engine = MultiThreadedEngine(RuleManager(), num_lbs=2, fps_per_lb=2, queue_size=1)

    with pytest.raises(RuntimeError) as exc_info:
        run_engine_bounded(engine, in_pcap, out_pcap)
    assert exc_info.value is boom


def test_multi_threaded_engine_propagates_output_writer_failure_without_deadlock(
    tmp_path: Path,
    build_sample_pcap,
    run_engine_bounded: Callable[..., EngineResult],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Given a failing output writer, the original error surfaces instead of deadlocking."""
    boom = RuntimeError("writer boom")

    def _boom(self, packet) -> None:
        raise boom

    in_pcap = tmp_path / "input.pcap"
    out_pcap = tmp_path / "out.pcap"
    build_sample_pcap(in_pcap)

    monkeypatch.setattr("dpi_engine.pcap.PcapWriter.write", _boom)

    engine = MultiThreadedEngine(RuleManager(), num_lbs=2, fps_per_lb=2, queue_size=1)

    with pytest.raises(RuntimeError) as exc_info:
        run_engine_bounded(engine, in_pcap, out_pcap)
    assert exc_info.value is boom


def test_multi_threaded_engine_propagates_load_balancer_failure_without_deadlock(
    tmp_path: Path,
    build_sample_pcap,
    run_engine_bounded: Callable[..., EngineResult],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Given a failing load balancer, the original error surfaces instead of deadlocking."""
    boom = RuntimeError("load balancer boom")

    def _boom(self, job) -> int:
        raise boom

    in_pcap = tmp_path / "input.pcap"
    out_pcap = tmp_path / "out.pcap"
    build_sample_pcap(in_pcap)

    monkeypatch.setattr("dpi_engine.workers.LoadBalancerWorker.route", _boom)

    engine = MultiThreadedEngine(RuleManager(), num_lbs=2, fps_per_lb=2, queue_size=1)

    with pytest.raises(RuntimeError) as exc_info:
        run_engine_bounded(engine, in_pcap, out_pcap)
    assert exc_info.value is boom


def test_multi_threaded_engine_propagates_base_exception_failure_without_deadlock(
    tmp_path: Path,
    build_sample_pcap,
    run_engine_bounded: Callable[..., EngineResult],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Given a worker raising BaseException, the original error surfaces instead of deadlocking."""
    boom = SystemExit("writer exit")

    def _boom(self, packet) -> None:
        raise boom

    in_pcap = tmp_path / "input.pcap"
    out_pcap = tmp_path / "out.pcap"
    build_sample_pcap(in_pcap)

    monkeypatch.setattr("dpi_engine.pcap.PcapWriter.write", _boom)

    engine = MultiThreadedEngine(RuleManager(), num_lbs=2, fps_per_lb=2, queue_size=1)

    with pytest.raises(SystemExit) as exc_info:
        run_engine_bounded(engine, in_pcap, out_pcap)
    assert exc_info.value is boom


def test_multi_threaded_engine_propagates_reader_base_exception_without_deadlock(
    tmp_path: Path,
    build_sample_pcap,
    run_engine_bounded: Callable[..., EngineResult],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Given a reader raising BaseException, the original error surfaces and no worker survives."""
    boom = SystemExit("reader exit")

    def _boom(packet_id, raw):
        raise boom

    in_pcap = tmp_path / "input.pcap"
    out_pcap = tmp_path / "out.pcap"
    build_sample_pcap(in_pcap)

    monkeypatch.setattr("dpi_engine.parser.PacketParser.parse", _boom)

    engine = MultiThreadedEngine(RuleManager(), num_lbs=2, fps_per_lb=2, queue_size=1)

    workers_before = set(_live_worker_threads())
    with pytest.raises(SystemExit) as exc_info:
        run_engine_bounded(engine, in_pcap, out_pcap)
    assert exc_info.value is boom
    assert set(_live_worker_threads()) - workers_before == set()


def test_multi_threaded_engine_prefers_the_worker_error_over_a_reader_error(
    tmp_path: Path,
    run_engine_bounded: Callable[..., EngineResult],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Given a worker and the reader fail together, the worker error is the one reported."""
    worker_boom = RuntimeError("fast path boom")
    reader_boom = ValueError("reader boom")
    worker_failed = threading.Event()
    first_packet = make_raw_tcp_packet("192.168.1.10", "93.184.216.34", 40000, 80, 0x02)

    def _boom(self, parsed, rules) -> None:
        worker_failed.set()
        raise worker_boom

    def _fake_iter(self):
        yield first_packet
        assert worker_failed.wait(5.0)
        raise reader_boom

    in_pcap = tmp_path / "input.pcap"
    out_pcap = tmp_path / "out.pcap"
    with PcapWriter(in_pcap) as writer:
        writer.write(first_packet)

    monkeypatch.setattr("dpi_engine.flow_table.FlowTable.process_packet", _boom)
    monkeypatch.setattr(PcapReader, "__iter__", _fake_iter)

    engine = MultiThreadedEngine(RuleManager(), num_lbs=2, fps_per_lb=2, queue_size=1)

    with pytest.raises(RuntimeError) as exc_info:
        run_engine_bounded(engine, in_pcap, out_pcap)
    assert exc_info.value is worker_boom


def test_multi_threaded_engine_cleans_up_when_a_worker_thread_fails_to_start(
    tmp_path: Path,
    build_sample_pcap,
    run_engine_bounded: Callable[..., EngineResult],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Given a worker that cannot start, the started workers are stopped and the error surfaces."""
    boom = RuntimeError("thread start boom")
    real_start = threading.Thread.start
    started_workers = {"count": 0}

    def _fake_start(self) -> None:
        if self.name.startswith("DPI-"):
            started_workers["count"] += 1
            if started_workers["count"] == 2:
                raise boom
        real_start(self)

    in_pcap = tmp_path / "input.pcap"
    out_pcap = tmp_path / "out.pcap"
    build_sample_pcap(in_pcap)

    monkeypatch.setattr(threading.Thread, "start", _fake_start)

    engine = MultiThreadedEngine(RuleManager(), num_lbs=2, fps_per_lb=2, queue_size=1)

    workers_before = set(_live_worker_threads())
    with pytest.raises(RuntimeError) as exc_info:
        run_engine_bounded(engine, in_pcap, out_pcap)
    assert exc_info.value is boom
    assert set(_live_worker_threads()) - workers_before == set()


def test_multi_threaded_engine_names_workers_that_survive_a_startup_failure(
    tmp_path: Path,
    build_sample_pcap,
    run_engine_bounded: Callable[..., EngineResult],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Given a worker that refuses to stop, the startup failure names the survivor."""
    boom = RuntimeError("thread start boom")
    real_start = threading.Thread.start
    started_workers = {"count": 0}
    release = threading.Event()

    def _fake_start(self) -> None:
        if self.name.startswith("DPI-"):
            started_workers["count"] += 1
            if started_workers["count"] == 2:
                raise boom
        real_start(self)

    def _stuck_pump(self) -> None:
        release.wait(30.0)

    in_pcap = tmp_path / "input.pcap"
    out_pcap = tmp_path / "out.pcap"
    build_sample_pcap(in_pcap)

    monkeypatch.setattr(threading.Thread, "start", _fake_start)
    monkeypatch.setattr("dpi_engine.workers.OutputWriterWorker.pump", _stuck_pump)
    monkeypatch.setattr("dpi_engine.pipeline._CANCEL_TIMEOUT_SEC", 0.2)

    engine = MultiThreadedEngine(RuleManager(), num_lbs=2, fps_per_lb=2, queue_size=1)

    try:
        with pytest.raises(RuntimeError) as exc_info:
            run_engine_bounded(engine, in_pcap, out_pcap)
    finally:
        release.set()

    assert exc_info.value is boom
    notes = getattr(exc_info.value, "__notes__", [])
    assert any("DPI-OutputWriter" in note for note in notes)
