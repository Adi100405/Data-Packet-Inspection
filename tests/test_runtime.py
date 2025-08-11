"""Tests for the pipeline worker thread lifecycle and its join diagnostics."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Callable

import pytest

from dpi_engine.pcap import PcapWriter
from dpi_engine.pipeline import EngineResult, MultiThreadedEngine
from dpi_engine.queues import PipelineStage, PipelineStalled
from dpi_engine.rules import RuleManager
from dpi_engine.runtime import join_threads, require_stopped
from dpi_engine.workers import WorkerErrors
from packet_builders import make_raw_tcp_packet

JOIN_STAGES = (
    PipelineStage.LOAD_BALANCER_JOIN,
    PipelineStage.FAST_PATH_JOIN,
    PipelineStage.OUTPUT_WRITER_JOIN,
    PipelineStage.WORKER_TEARDOWN,
)


@pytest.mark.parametrize("stage", JOIN_STAGES)
def test_require_stopped_names_the_stage_and_the_worker_that_will_not_stop(
    stage: PipelineStage,
) -> None:
    """Given a worker that refuses to stop, the failure names its stage and the worker."""
    release = threading.Event()
    worker = threading.Thread(target=release.wait, name="DPI-StuckWorker", daemon=True)
    worker.start()
    try:
        with pytest.raises(PipelineStalled) as exc_info:
            require_stopped([worker], time.monotonic() + 0.05, stage)
    finally:
        release.set()
        worker.join(timeout=5.0)

    assert exc_info.value.stage is stage
    assert "DPI-StuckWorker" in str(exc_info.value)


def test_require_stopped_returns_when_every_worker_stops() -> None:
    """Given workers that finish before the deadline, the helper returns without raising."""
    workers = [
        threading.Thread(target=lambda: None, name=f"DPI-Worker-{index}", daemon=True)
        for index in range(3)
    ]
    for worker in workers:
        worker.start()

    require_stopped(workers, time.monotonic() + 5.0, PipelineStage.FAST_PATH_JOIN)


def test_join_threads_reports_the_threads_that_are_still_running() -> None:
    """Given a worker that outlives the deadline, the join reports its name."""
    release = threading.Event()
    worker = threading.Thread(target=release.wait, name="DPI-Survivor", daemon=True)
    worker.start()
    try:
        stuck = join_threads([worker], time.monotonic() + 0.05)
    finally:
        release.set()
        worker.join(timeout=5.0)

    assert stuck == ["DPI-Survivor"]


def test_multi_threaded_engine_reports_a_writer_that_never_returns(
    tmp_path: Path,
    run_engine_bounded: Callable[..., EngineResult],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Given a writer blocked inside the output file, the engine names that stage."""
    release = threading.Event()
    recorded: list[BaseException] = []
    writer_threads: list[threading.Thread] = []
    original_record = WorkerErrors.record

    def _record(self, exc: BaseException) -> None:
        recorded.append(exc)
        original_record(self, exc)

    def _blocked_write(self, packet) -> None:
        # The engine closes the output file while this writer is still blocked,
        # so the released writer returns without touching the closed file.
        writer_threads.append(threading.current_thread())
        release.wait(30.0)

    # One packet keeps the reader from stalling first, so the only stage that
    # can fail is the writer thread refusing to return from its write.
    in_pcap = tmp_path / "input.pcap"
    out_pcap = tmp_path / "out.pcap"
    with PcapWriter(in_pcap) as writer:
        writer.write(make_raw_tcp_packet("192.168.1.10", "93.184.216.34", 40000, 80, 0x02))

    monkeypatch.setattr("dpi_engine.workers.WorkerErrors.record", _record)
    monkeypatch.setattr("dpi_engine.pcap.PcapWriter.write", _blocked_write)
    monkeypatch.setattr("dpi_engine.pipeline._CANCEL_TIMEOUT_SEC", 0.3)

    engine = MultiThreadedEngine(
        RuleManager(),
        num_lbs=2,
        fps_per_lb=2,
        queue_size=1,
        stall_timeout=0.2,
    )

    try:
        with pytest.raises(PipelineStalled) as exc_info:
            run_engine_bounded(engine, in_pcap, out_pcap)
    finally:
        release.set()
        # Join the exact writer thread the engine started, not every thread
        # that happens to carry the same name.
        for writer_thread in writer_threads:
            writer_thread.join(timeout=5.0)

    assert exc_info.value.stage is PipelineStage.OUTPUT_WRITER_JOIN
    assert all(not writer_thread.is_alive() for writer_thread in writer_threads)
    assert recorded == []
