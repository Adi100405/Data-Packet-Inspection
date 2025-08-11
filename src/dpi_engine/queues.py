"""Bounded queue graph and cancellation-aware transport for the DPI pipeline."""

from __future__ import annotations

import queue
import threading
import time
from dataclasses import dataclass
from enum import StrEnum
from typing import TypeVar

from dpi_engine.models import RawPacket
from dpi_engine.processing import RoutedPacket

_QUEUE_POLL_SEC = 0.05

ItemT = TypeVar("ItemT")


class PipelineStage(StrEnum):
    """Names the pipeline stage that stopped making progress."""

    READER_DISPATCH = "reader-dispatch"
    LOAD_BALANCER_HAND_OFF = "load-balancer-hand-off"
    LOAD_BALANCER_EOF = "load-balancer-eof"
    FAST_PATH_HAND_OFF = "fast-path-hand-off"
    ORCHESTRATOR_LB_EOF = "orchestrator-lb-eof"
    ORCHESTRATOR_OUTPUT_EOF = "orchestrator-output-eof"
    LOAD_BALANCER_JOIN = "load-balancer-join"
    FAST_PATH_JOIN = "fast-path-join"
    OUTPUT_WRITER_JOIN = "output-writer-join"
    WORKER_TEARDOWN = "worker-teardown"


class PipelineCancelled(Exception):
    """Raised inside a worker when the pipeline is shutting down early."""


class InvalidPipelineConfig(ValueError):
    """Raised when a pipeline setting is outside its supported range."""

    def __init__(self, setting: str, value: int | float, requirement: str) -> None:
        super().__init__(f"{setting} must be {requirement}, got {value}")
        self.setting = setting
        self.value = value
        self.requirement = requirement


class PipelineStalled(RuntimeError):
    """Raised when a pipeline stage stops making progress within its allowance."""

    def __init__(self, stage: PipelineStage, detail: str = "") -> None:
        message = f"{stage} stalled"
        super().__init__(f"{message}: {detail}" if detail else message)
        self.stage = stage


@dataclass(frozen=True, slots=True)
class QueueBudget:
    """The cancellation signal and stall allowance shared by one pipeline run."""

    cancel: threading.Event
    timeout_sec: float

    def with_timeout(self, timeout_sec: float) -> "QueueBudget":
        """Return this budget with a different stall allowance."""
        return QueueBudget(cancel=self.cancel, timeout_sec=timeout_sec)


@dataclass(frozen=True, slots=True)
class PipelineTopology:
    """Worker counts and queue sizing for one multi-threaded run."""

    num_lbs: int
    fps_per_lb: int
    queue_size: int

    def __post_init__(self) -> None:
        """Reject worker counts and queue sizes that cannot describe a pipeline."""
        for setting, value in (
            ("num_lbs", self.num_lbs),
            ("fps_per_lb", self.fps_per_lb),
            ("queue_size", self.queue_size),
        ):
            if value < 1:
                raise InvalidPipelineConfig(setting, value, ">= 1")

    @property
    def total_fps(self) -> int:
        """Return the total number of Fast Path shards."""
        return self.num_lbs * self.fps_per_lb


@dataclass(frozen=True, slots=True)
class PipelineQueues:
    """Bounded queues connecting the reader, load balancers, fast paths, and writer."""

    topology: PipelineTopology
    lb_queues: list[queue.Queue[RoutedPacket | None]]
    fp_queues: list[queue.Queue[RoutedPacket | None]]
    output_queue: queue.Queue[RawPacket | None]

    @classmethod
    def build(cls, topology: PipelineTopology) -> "PipelineQueues":
        """Create the bounded queue graph for the given topology."""
        lb_queues = [
            queue.Queue(maxsize=topology.queue_size) for _ in range(topology.num_lbs)
        ]
        fp_queues = [
            queue.Queue(maxsize=topology.queue_size) for _ in range(topology.total_fps)
        ]
        output_queue: queue.Queue[RawPacket | None] = queue.Queue(
            maxsize=topology.queue_size
        )
        return cls(
            topology=topology,
            lb_queues=lb_queues,
            fp_queues=fp_queues,
            output_queue=output_queue,
        )


def get_with_cancel(
    source: queue.Queue[ItemT | None],
    cancel: threading.Event,
) -> ItemT | None:
    """Return the next queued item, None at EOF; raise PipelineCancelled on shutdown."""
    while True:
        if cancel.is_set():
            raise PipelineCancelled
        try:
            return source.get(timeout=_QUEUE_POLL_SEC)
        except queue.Empty:
            continue


def put_within(
    target: queue.Queue[ItemT | None],
    item: ItemT | None,
    budget: QueueBudget,
) -> bool:
    """Put an item into a bounded queue, giving up after the budget or on shutdown."""
    deadline = time.monotonic() + budget.timeout_sec
    while not budget.cancel.is_set():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        try:
            target.put(item, timeout=min(remaining, _QUEUE_POLL_SEC))
            return True
        except queue.Full:
            continue
    return False


def put_or_stall(
    target: queue.Queue[ItemT | None],
    item: ItemT | None,
    budget: QueueBudget,
    stage: PipelineStage,
) -> bool:
    """Put an item, reporting the stage that stalled; False means the run was cancelled.

    The four parameters are deliberately not bundled: the budget is shared by the
    whole run while the stage differs per hand-off, so a combined object would
    have to be rebuilt at every call site just to carry two fields.
    """
    if put_within(target, item, budget):
        return True
    if budget.cancel.is_set():
        return False
    raise PipelineStalled(stage)
