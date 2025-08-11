"""Worker thread lifecycle for the multi-threaded DPI pipeline."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from dpi_engine.queues import PipelineQueues, PipelineStage, PipelineStalled
from dpi_engine.workers import (
    FastPathWorker,
    LoadBalancerWorker,
    OutputWriterWorker,
    PipelineWorker,
    WorkerContext,
)


@dataclass(frozen=True, slots=True)
class PipelineRun:
    """Worker graph and shared state of one multi-threaded run."""

    queues: PipelineQueues
    context: WorkerContext
    writer_worker: OutputWriterWorker
    fast_paths: list[FastPathWorker]
    load_balancers: list[LoadBalancerWorker]
    writer_thread: threading.Thread
    fast_path_threads: list[threading.Thread]
    load_balancer_threads: list[threading.Thread]

    @property
    def threads(self) -> list[threading.Thread]:
        """Return every worker thread of this run."""
        return [
            self.writer_thread,
            *self.fast_path_threads,
            *self.load_balancer_threads,
        ]


def start_worker(worker: PipelineWorker, started: list[threading.Thread]) -> threading.Thread:
    """Start one worker thread and track it for teardown."""
    thread = threading.Thread(
        target=worker.run,
        name=worker.thread_name,
        daemon=True,
    )
    thread.start()
    started.append(thread)
    return thread


def join_threads(threads: list[threading.Thread], deadline: float) -> list[str]:
    """Join worker threads until the deadline and report the ones still running."""
    for thread in threads:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        thread.join(timeout=remaining)
    return [thread.name for thread in threads if thread.is_alive()]


def require_stopped(
    threads: list[threading.Thread],
    deadline: float,
    stage: PipelineStage,
) -> None:
    """Join worker threads and fail when one of them refuses to stop."""
    stuck = join_threads(threads, deadline)
    if stuck:
        raise PipelineStalled(stage, f"workers did not stop: {', '.join(stuck)}")
