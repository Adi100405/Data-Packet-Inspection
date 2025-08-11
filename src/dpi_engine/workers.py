"""Worker threads for the DPI pipeline."""

from __future__ import annotations

import queue
import threading
from dataclasses import dataclass

from dpi_engine.models import PacketAction, ParsedPacket, RawPacket
from dpi_engine.pcap import PcapWriter
from dpi_engine.processing import PacketProcessor, RoutedPacket
from dpi_engine.queues import (
    PipelineCancelled,
    PipelineQueues,
    PipelineStage,
    QueueBudget,
    get_with_cancel,
    put_or_stall,
)
from dpi_engine.rules import RuleManager


class WorkerErrors:
    """Records the first exception raised by any pipeline worker."""

    def __init__(self) -> None:
        self.first: BaseException | None = None
        self._lock = threading.Lock()

    def record(self, exc: BaseException) -> None:
        """Keep the first worker exception; later ones are ignored."""
        with self._lock:
            if self.first is None:
                self.first = exc


@dataclass(frozen=True, slots=True)
class WorkerContext:
    """Shared configuration and cancellation state for every pipeline worker."""

    rules: RuleManager
    budget: QueueBudget
    errors: WorkerErrors

    @property
    def cancel(self) -> threading.Event:
        """Return the shared cancellation event of this run."""
        return self.budget.cancel


class PipelineWorker:
    """Base class for pipeline workers with shared failure capture and cancellation."""

    def __init__(self, context: WorkerContext) -> None:
        self.context = context

    @property
    def thread_name(self) -> str:
        """Return the diagnostic thread name of this worker."""
        return "DPI-Worker"

    def run(self) -> None:
        """Run the worker body, capturing any failure for the orchestrator."""
        try:
            self.pump()
        except PipelineCancelled:
            return
        except BaseException as exc:  # noqa: BROAD_EXCEPT_OK - thread boundary
            # A worker must never die silently: without this the producers of the
            # failed worker would keep waiting on a full queue forever.
            self.context.errors.record(exc)
            self.context.cancel.set()

    def pump(self) -> None:
        """Process queued work until EOF or shutdown; implemented by subclasses."""
        raise NotImplementedError


class OutputWriterWorker(PipelineWorker):
    """Streams forwarded raw packets to the output PCAP file."""

    def __init__(
        self,
        writer: PcapWriter,
        queues: PipelineQueues,
        context: WorkerContext,
    ) -> None:
        super().__init__(context)
        self.writer = writer
        self.queues = queues

    @property
    def thread_name(self) -> str:
        """Return the diagnostic thread name of this worker."""
        return "DPI-OutputWriter"

    def pump(self) -> None:
        """Write forwarded packets until the pipeline reaches EOF."""
        while True:
            packet = get_with_cancel(self.queues.output_queue, self.context.cancel)
            if packet is None:
                return
            self.write(packet)

    def write(self, packet: RawPacket) -> None:
        """Write one forwarded packet to the output PCAP."""
        self.writer.write(packet)


class FastPathWorker(PipelineWorker):
    """Processes one Fast Path shard with its own flow table."""

    def __init__(
        self,
        index: int,
        queues: PipelineQueues,
        context: WorkerContext,
    ) -> None:
        super().__init__(context)
        self.index = index
        self.queues = queues
        self.processor = PacketProcessor(context.rules)
        self.processed = 0

    @property
    def thread_name(self) -> str:
        """Return the diagnostic thread name of this worker."""
        return f"DPI-FP-{self.index}"

    def pump(self) -> None:
        """Inspect queued packets until the pipeline reaches EOF."""
        while True:
            job = get_with_cancel(self.queues.fp_queues[self.index], self.context.cancel)
            if job is None:
                return
            action = self.process(job.parsed)
            self.processed += 1
            if action == PacketAction.FORWARD:
                delivered = put_or_stall(
                    self.queues.output_queue,
                    job.parsed.raw,
                    self.context.budget,
                    PipelineStage.FAST_PATH_HAND_OFF,
                )
                if not delivered:
                    return

    def process(self, parsed: ParsedPacket) -> PacketAction:
        """Inspect one packet and return its forwarding action."""
        return self.processor.process(parsed)


class LoadBalancerWorker(PipelineWorker):
    """Routes packets from one Load Balancer queue to its Fast Path shards."""

    def __init__(
        self,
        index: int,
        queues: PipelineQueues,
        context: WorkerContext,
    ) -> None:
        super().__init__(context)
        self.index = index
        self.queues = queues
        self.dispatched = 0

    @property
    def thread_name(self) -> str:
        """Return the diagnostic thread name of this worker."""
        return f"DPI-LB-{self.index}"

    @property
    def owned_fp_queues(self) -> list[queue.Queue[RoutedPacket | None]]:
        """Return the Fast Path queues this load balancer owns."""
        topology = self.queues.topology
        start = self.index * topology.fps_per_lb
        return self.queues.fp_queues[start : start + topology.fps_per_lb]

    def pump(self) -> None:
        """Route queued packets until the pipeline reaches EOF."""
        while True:
            job = get_with_cancel(self.queues.lb_queues[self.index], self.context.cancel)
            if job is None:
                self._forward_eof()
                return
            target = self.owned_fp_queues[self.route(job)]
            dispatched = put_or_stall(
                target,
                job,
                self.context.budget,
                PipelineStage.LOAD_BALANCER_HAND_OFF,
            )
            if not dispatched:
                return
            self.dispatched += 1

    def route(self, job: RoutedPacket) -> int:
        """Return the index of the Fast Path shard that owns this packet's flow."""
        topology = self.queues.topology
        return (job.route_hash // topology.num_lbs) % topology.fps_per_lb

    def _forward_eof(self) -> None:
        """Tell every owned Fast Path shard that no more packets are coming."""
        for target in self.owned_fp_queues:
            delivered = put_or_stall(
                target,
                None,
                self.context.budget,
                PipelineStage.LOAD_BALANCER_EOF,
            )
            if not delivered:
                return
